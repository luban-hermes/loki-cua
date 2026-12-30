//! 发布工具（CI 用）：
//!   cargo run --example release -- manifest <标签>            输出 loki-plugin.json（核对标签与 Cargo 版本一致）
//!   cargo run --example release -- asset-name <标签> <系统-架构>  输出安装包名
//!   cargo run --example release -- sums <文件>...               输出 SHA256SUMS
//!   cargo run --example release -- check <loki-plugin.json>     按 R14-12 校验清单

use loki_cua::manifest;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("manifest") if args.len() == 2 => {
            let version = match manifest::tag_to_version(&args[1]) {
                Ok(v) => v,
                Err(e) => return fail(&e),
            };
            if version != loki_cua::VERSION {
                return fail(&format!(
                    "标签版本 {version} 与 Cargo.toml 版本 {} 不一致",
                    loki_cua::VERSION
                ));
            }
            let m = manifest::manifest(&version, loki_cua::DEFAULT_PORT);
            if let Err(e) = manifest::validate(&m) {
                return fail(&e);
            }
            println!("{}", serde_json::to_string_pretty(&m).unwrap());
            ExitCode::SUCCESS
        }
        Some("asset-name") if args.len() == 3 => {
            if !manifest::PLATFORMS.contains(&args[2].as_str()) {
                return fail(&format!("不认的系统-架构：{}", args[2]));
            }
            println!("{}", manifest::asset_name(&args[1], &args[2]));
            ExitCode::SUCCESS
        }
        Some("sums") if args.len() >= 2 => {
            let mut entries = Vec::new();
            for f in &args[1..] {
                let p = std::path::Path::new(f);
                let hex = match loki_cua::download::sha256_file(p) {
                    Ok(h) => h,
                    Err(e) => return fail(&format!("{f}: {e}")),
                };
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                entries.push((name, hex));
            }
            print!("{}", manifest::sha256sums(&entries));
            ExitCode::SUCCESS
        }
        Some("check") if args.len() == 2 => {
            let text = match std::fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => return fail(&e.to_string()),
            };
            let v: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => return fail(&format!("不是 JSON：{e}")),
            };
            match manifest::validate(&v) {
                Ok(()) => {
                    println!("ok");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        _ => fail("用法见源码注释"),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("错误：{msg}");
    ExitCode::from(1)
}
