//! 生成 Windows 驱动（windows-mcp）的哈希锁定清单 `locks/windows-x64.txt`（#2011）。
//!
//!   cargo run --example lock_windows            # 需要 PATH 里有 uv；按 drivers.toml 重新生成
//!   cargo run --example lock_windows -- <uv>    # 指定 uv 程序
//!
//! 包名、版本、Python 版本、解析截止时间都取自 `drivers.toml` 的 `[windows-x64]`，
//! 解析目标固定为 Windows x64（`x86_64-pc-windows-msvc`）。生成的清单编译进插件，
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
    let mut child = match Command::new(&uv)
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
            "--no-header",
            "--no-config",
            "--quiet",
        ])
        .env_remove("UV_DEFAULT_INDEX")
        .env_remove("UV_INDEX_URL")
        .env_remove("UV_EXTRA_INDEX_URL")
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

fn fail(m: &str) -> ExitCode {
    eprintln!("错误：{m}");
    ExitCode::FAILURE
}
