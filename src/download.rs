//! 下载驱动：走代理设置、可选 GitHub 镜像前缀，下载后核对 SHA-256。

use crate::proxy::Effective;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

/// 镜像前缀校验：要以 `https://` 或 `http://` 开头。
pub fn validate_mirror(m: &str) -> Result<(), String> {
    let m = m.trim();
    if (m.starts_with("https://") || m.starts_with("http://")) && m.len() > "https://".len() {
        return Ok(());
    }
    Err("GitHub 下载镜像前缀要以 https:// 开头，如 https://ghfast.top/".into())
}

/// 带账号的 PyPI 镜像地址被拒绝时的提示（#2014 R2-S2，项目经理定：拒绝，不做打码沿用）。
pub const PYPI_MIRROR_USERINFO: &str =
    "不支持带账号的 PyPI 镜像地址：私有索引请用不带账号的地址，或经本机代理访问";

/// PyPI 镜像（简单索引地址）：要以 https:// 开头、不能有空白、不能带账号（`https://user:token@host/…`，
/// 否则账号会原样出现在设置页和日志里）。
pub fn validate_pypi_mirror(m: &str) -> Result<(), String> {
    let m = m.trim();
    if let Some(rest) = m.strip_prefix("https://") {
        // 主机部分（到第一个 / ? # 为止）里有 @ 就是带了 userinfo
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(PYPI_MIRROR_USERINFO.into());
        }
    }
    if m.starts_with("https://")
        && m.len() > "https://".len()
        && !m.chars().any(|c| c.is_whitespace())
    {
        return Ok(());
    }
    Err("PyPI 镜像要以 https:// 开头，如 https://pypi.tuna.tsinghua.edu.cn/simple".into())
}

/// 只给 `https://github.com/` 的下载地址加镜像前缀。
pub fn apply_mirror(url: &str, mirror: &str) -> String {
    let m = mirror.trim();
    if m.is_empty() || !url.starts_with("https://github.com/") {
        return url.to_string();
    }
    format!("{}/{}", m.trim_end_matches('/'), url)
}

pub fn agent(proxy: &Effective) -> Result<ureq::Agent, String> {
    let mut b = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(60))
        .user_agent(concat!("loki-cua/", env!("CARGO_PKG_VERSION")));
    if let Effective::Url(u) = proxy {
        // ureq 认 http:// 与 socks5://；socks5h 按 socks5（ureq 在代理端解析域名）
        if u.to_ascii_lowercase().starts_with("https://") {
            return Err(format!(
                "代理地址不可用：{}",
                crate::proxy::HTTPS_PROXY_HINT
            ));
        }
        let u = u.replacen("socks5h://", "socks5://", 1);
        let p = ureq::Proxy::new(&u).map_err(|e| format!("代理地址不可用：{e}"))?;
        b = b.proxy(p);
    }
    Ok(b.build())
}

/// `drivers.toml` 没写 `size` 的驱动，下载最多这么多字节（512 MB，#1990）。
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// 下载到 `dest`（先写 `.part`），边下边算 SHA-256；不一致删掉并报错。
/// 已下载的字节数超过 `max_bytes` 立刻中止并删掉 `.part`（不等下载完再校验，防恶意镜像或代理写满磁盘，#1990）。
pub fn download_verified(
    agent: &ureq::Agent,
    url: &str,
    expect_sha256: &str,
    max_bytes: u64,
    dest: &Path,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<(), String> {
    let part = dest.with_extension("part");
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("下载失败：{url}：{e}"))?;
    let total = resp
        .header("content-length")
        .and_then(|v| v.parse::<u64>().ok());
    if let Some(t) = total.filter(|t| *t > max_bytes) {
        return Err(format!(
            "下载大小 {t} 字节超过上限 {max_bytes} 字节，已中止"
        ));
    }
    let mut reader = resp.into_reader();
    let mut f = std::fs::File::create(&part).map_err(|e| format!("写文件失败：{e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Err(format!("下载中断：{e}"));
            }
        };
        if got + n as u64 > max_bytes {
            drop(f);
            let _ = std::fs::remove_file(&part);
            return Err(format!("下载内容超过上限 {max_bytes} 字节，已中止"));
        }
        hasher.update(&buf[..n]);
        if let Err(e) = f.write_all(&buf[..n]) {
            let _ = std::fs::remove_file(&part);
            return Err(format!("写文件失败：{e}"));
        }
        got += n as u64;
        progress(got, total);
    }
    drop(f);
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expect_sha256) {
        let _ = std::fs::remove_file(&part);
        return Err(format!(
            "SHA-256 不一致：期望 {expect_sha256}，实际 {actual}"
        ));
    }
    std::fs::rename(&part, dest).map_err(|e| format!("改名失败：{e}"))
}

/// 文件的 SHA-256。
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

/// 解压 tar.gz 到 `dir`（tar 库会拒绝 `..` 和绝对路径）。
pub fn extract_tar_gz(archive: &Path, dir: &Path) -> Result<(), String> {
    let f = std::fs::File::open(archive).map_err(|e| e.to_string())?;
    let gz = flate2::read::GzDecoder::new(f);
    let mut ar = tar::Archive::new(gz);
    ar.set_preserve_permissions(true);
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for entry in ar.entries().map_err(|e| format!("解压失败：{e}"))? {
        let mut entry = entry.map_err(|e| format!("解压失败：{e}"))?;
        let ok = entry.unpack_in(dir).map_err(|e| format!("解压失败：{e}"))?;
        if !ok {
            return Err("压缩包里有不安全的路径".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R2-S2：带账号的地址一律拒绝；@ 只出现在路径里的不算。
    #[test]
    fn pypi_mirror_rejects_userinfo() {
        for bad in [
            "https://user:token@192.0.2.10/simple",
            "https://token@192.0.2.10/simple",
            "https://user:@192.0.2.10:8443/simple/",
            " https://u:p@127.0.0.1:3141/root/pypi/+simple/ ",
            "https://u:p@192.0.2.10",
            "https://u:p@192.0.2.10?x=1",
        ] {
            assert_eq!(
                validate_pypi_mirror(bad).unwrap_err(),
                PYPI_MIRROR_USERINFO,
                "{bad}"
            );
        }
        assert!(PYPI_MIRROR_USERINFO.contains("不支持带账号的 PyPI 镜像地址"));
        for ok in [
            "https://pypi.tuna.tsinghua.edu.cn/simple",
            "https://192.0.2.10:8443/simple/",
            "https://127.0.0.1:3141/root/pypi/+simple/",
            "https://192.0.2.10/simple/@scope/",
        ] {
            assert!(validate_pypi_mirror(ok).is_ok(), "{ok}");
        }
        // 原有规则不变
        assert!(validate_pypi_mirror("http://192.0.2.10/simple").is_err());
        assert!(validate_pypi_mirror("https://").is_err());
    }

    #[test]
    fn mirror_only_for_github() {
        let u = "https://github.com/vercel-labs/agent-desktop/releases/download/v1/a.tar.gz";
        assert_eq!(apply_mirror(u, ""), u);
        assert_eq!(
            apply_mirror(u, "https://ghfast.top/"),
            format!("https://ghfast.top/{u}")
        );
        assert_eq!(
            apply_mirror(u, "https://ghfast.top"),
            format!("https://ghfast.top/{u}")
        );
        let other = "https://objects.githubusercontent.com/x";
        assert_eq!(apply_mirror(other, "https://ghfast.top/"), other);
        assert!(validate_mirror("https://ghfast.top/").is_ok());
        assert!(validate_mirror("ghfast.top").is_err());
        assert!(validate_mirror("https://").is_err());
    }

    #[test]
    fn tar_extract_and_sha() {
        let dir = tempfile::tempdir().unwrap();
        let tgz = dir.path().join("a.tar.gz");
        {
            let f = std::fs::File::create(&tgz).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut b = tar::Builder::new(gz);
            let data = b"#!/bin/sh\necho hi\n";
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            b.append_data(&mut h, "agent-desktop", &data[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let out = dir.path().join("out");
        extract_tar_gz(&tgz, &out).unwrap();
        assert!(out.join("agent-desktop").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(out.join("agent-desktop"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o111, 0o111);
        }
        assert_eq!(sha256_file(&tgz).unwrap().len(), 64);
    }

    /// 起一个只回固定内容的本地 HTTP 服务，返回地址。
    pub(crate) fn serve_bytes(body: Vec<u8>) -> String {
        use std::io::{BufRead, BufReader};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                while r.read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let mut s = s;
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(&body);
            }
        });
        format!("http://{addr}/driver.tar.gz")
    }

    /// 起一个不带 content-length、一直往外写的本地 HTTP 服务（模拟恶意镜像），返回地址。
    fn serve_endless() -> String {
        use std::io::{BufRead, BufReader};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                while r.read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let mut s = s;
                let _ = write!(s, "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n");
                let chunk = vec![b'z'; 64 * 1024];
                // 最多写 64 MB，客户端中止后写失败即退出
                for _ in 0..1024 {
                    if s.write_all(&chunk).is_err() {
                        break;
                    }
                }
            }
        });
        format!("http://{addr}/driver.tar.gz")
    }

    /// #1990：超过上限立刻中止并删 `.part`，不等下载完；声明的 content-length 超过上限时不开始写。
    #[test]
    fn download_over_limit_aborted() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("driver.tar.gz");
        let agent = agent(&Effective::Direct).unwrap();
        let sha = "0".repeat(64);
        let mut max_seen = 0u64;
        let err = download_verified(&agent, &serve_endless(), &sha, 300_000, &dest, |got, _| {
            max_seen = max_seen.max(got)
        })
        .unwrap_err();
        assert!(err.contains("超过上限 300000 字节"), "{err}");
        assert!(max_seen <= 300_000, "{max_seen}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // 声明的大小就超过上限
        let url = serve_bytes(vec![b'a'; 2048]);
        let err = download_verified(&agent, &url, &sha, 1024, &dest, |_, _| {}).unwrap_err();
        assert!(
            err.contains("下载大小 2048 字节超过上限 1024 字节"),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // 正好等于上限可以下（再由 SHA-256 判定）
        let body = vec![b'b'; 1024];
        let good = hex::encode(Sha256::digest(&body));
        let url = serve_bytes(body.clone());
        download_verified(&agent, &url, &good, 1024, &dest, |_, _| {}).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn sha_mismatch_rejected_and_nothing_left() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"tampered content".to_vec();
        let url = serve_bytes(body.clone());
        let dest = dir.path().join("driver.tar.gz");
        let agent = agent(&Effective::Direct).unwrap();
        let expect = "c23fe4e4".to_string() + &"0".repeat(56);
        let err = download_verified(&agent, &url, &expect, 1 << 20, &dest, |_, _| {}).unwrap_err();
        assert!(err.contains("SHA-256 不一致"), "{err}");
        assert!(!dest.exists());
        assert!(!dest.with_extension("part").exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // 内容对得上时才落盘
        let good = hex::encode(Sha256::digest(&body));
        download_verified(&agent, &url, &good, body.len() as u64, &dest, |_, _| {}).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert!(!dest.with_extension("part").exists());
    }

    #[test]
    fn tar_path_traversal_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let tgz = dir.path().join("evil.tar.gz");
        {
            let f = std::fs::File::create(&tgz).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut b = tar::Builder::new(gz);
            let data = b"pwned";
            let mut h = tar::Header::new_gnu();
            // 直接写条目名，绕过 tar 库自己的 `..` 检查，模拟恶意压缩包
            h.as_gnu_mut().unwrap().name[..4].copy_from_slice(b"../x");
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            b.append(&h, &data[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let out = dir.path().join("out");
        let err = extract_tar_gz(&tgz, &out).unwrap_err();
        assert!(
            err.contains("不安全的路径") || err.contains("解压失败"),
            "{err}"
        );
        assert!(!dir.path().join("x").exists());
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}"); // 只有 evil.tar.gz 和 out
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    }
}
