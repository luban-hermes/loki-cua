//! 生成 Windows 驱动（windows-mcp）的哈希锁定清单 `locks/windows-x64.txt`（#2011）。
//!
//!   cargo run --example lock_windows            # 需要 PATH 里有 uv；按 drivers.toml 重新生成
//!   cargo run --example lock_windows -- <uv>    # 指定 uv 程序
//!
//! 包名、版本、Python 版本、解析截止时间都取自 `drivers.toml` 的 `[windows-x64]`，
//! 解析目标固定为 Windows x64（`x86_64-pc-windows-msvc`），索引固定为官方 PyPI。
//! uv 版本必须与 `[windows-x64.uv].version` 一致（不一致拒绝）；不读 uv 配置文件，
//! 环境里继承的 `UV_*` 全部清掉，生成结果不受生成人环境影响。生成的清单编译进插件，
//! 安装时以 `uv pip install --require-hashes` 强制核对（见 `src/drivers/windows.rs`）。

use loki_cua::drivers::windows::{lock_header, LOCK_PLATFORM};
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

fn main() -> ExitCode {
    let uv = std::env::args().nth(1).unwrap_or_else(|| "uv".into());
    let specs = match loki_cua::driver::parse_drivers(loki_cua::driver::DRIVERS_TOML) {
        Ok(s) => s,
        Err(e) => return fail(&format!("drivers.toml：{e}")),
    };
    let Some(spec) = specs.get("windows-x64").filter(|s| s.is_uv_tool()) else {
        return fail("drivers.toml 里没有 uv-tool 方式的 [windows-x64]");
    };
    let Some(want_uv) = spec.uv.as_ref().map(|u| u.version.as_str()) else {
        return fail("drivers.toml 的 [windows-x64] 没有 [windows-x64.uv]");
    };
    // 输出形如「uv 0.14.0 (aarch64-unknown-linux-gnu)」
    let got_uv = match clean_env(Command::new(&uv).arg("--version")).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string(),
        Ok(o) => return fail(&format!("{uv} --version 失败（{}）", o.status)),
        Err(e) => return fail(&format!("运行 {uv} 失败：{e}")),
    };
    if got_uv != want_uv {
        return fail(&format!(
            "uv 版本是 {got_uv}，drivers.toml [windows-x64.uv] 是 {want_uv}；请用同一版本生成，保证与插件安装时的解析和哈希一致"
        ));
    }
    let mut child = match clean_env(&mut Command::new(&uv))
        .args([
            "pip",
            "compile",
            "-",
            "--generate-hashes",
            "--only-binary",
            ":all:",
            "--python-version",
            &spec.python,
            "--python-platform",
            LOCK_PLATFORM,
            "--exclude-newer",
            &spec.exclude_newer,
            "--default-index",
            PYPI,
            "--no-header",
            "--no-config",
            "--quiet",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return fail(&format!("运行 {uv} 失败：{e}")),
    };
    let req = format!("{}=={}\n", spec.package, spec.version);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(req.as_bytes())
        .unwrap();
    let out = match child.wait_with_output() {
        Ok(o) if o.status.success() => o.stdout,
        Ok(o) => return fail(&format!("uv pip compile 失败（{}）", o.status)),
        Err(e) => return fail(&e.to_string()),
    };
    // 清单里出现的输入文件名（`-`）换成可读的说明
    let body = String::from_utf8_lossy(&out).replace("# via -r -", "# via drivers.toml");
    let text = format!("{}{}", lock_header(spec), body);
    if let Err(e) = loki_cua::drivers::windows::check_lock(spec, &text) {
        return fail(&format!("生成的清单没通过检查：{e}"));
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locks/windows-x64.txt");
    if let Err(e) = std::fs::write(&path, text) {
        return fail(&format!("写 {} 失败：{e}", path.display()));
    }
    println!("已写 {}", path.display());
    ExitCode::SUCCESS
}

const PYPI: &str = "https://pypi.org/simple";

/// 清掉继承的全部 `UV_*`（如 `UV_INDEX`、`UV_FIND_LINKS`、`UV_INDEX_STRATEGY`、`UV_PRERELEASE`），
/// 再设 `UV_NO_CONFIG=1`。代理变量保留（生成人可能要经代理访问 PyPI，不影响解析结果）。
fn clean_env(cmd: &mut Command) -> &mut Command {
    for (k, _) in std::env::vars_os() {
        if k.to_str().is_some_and(|k| k.starts_with("UV_")) {
            cmd.env_remove(k);
        }
    }
    cmd.env("UV_NO_CONFIG", "1")
}

fn fail(m: &str) -> ExitCode {
    eprintln!("错误：{m}");
    ExitCode::FAILURE
}
