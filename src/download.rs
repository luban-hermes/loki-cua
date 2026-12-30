//! 下载驱动：走代理设置、可选 GitHub 镜像前缀，下载后核对 SHA-256。

use crate::proxy::Effective;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

/// 镜像前缀校验：要以 `https://` 或 `http://` 开头。
pub fn validate_mirror(m: &str) -> Result<(), String> {
    let m = m.trim();
    if m.starts_with("https://") || m.starts_with("http://") {
        if m.len() > "https://".len() {
            return Ok(());
        }
    }
    Err("GitHub 下载镜像前缀要以 https:// 开头，如 https://ghfast.top/".into())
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
        let u = u.replacen("socks5h://", "socks5://", 1);
        let p = ureq::Proxy::new(&u).map_err(|e| format!("代理地址不可用：{e}"))?;
        b = b.proxy(p);
    }
    Ok(b.build())
}

/// 下载到 `dest`（先写 `.part`），边下边算 SHA-256；不一致删掉并报错。
pub fn download_verified(
    agent: &ureq::Agent,
    url: &str,
    expect_sha256: &str,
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
}
