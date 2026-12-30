//! 测试用的假驱动：stdio MCP（每行一个 JSON-RPC）。`cargo test` 会编译它，供 tests/http.rs 启动。
//! 工具：echo（原样返回参数）、sleep（睡 ms 毫秒，返回开始 / 结束时间）、shot（返回 3000 字节图片）、
//! fail（返回 agent-desktop 风格的错误信封）、crash（进程退出）。

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn main() {
    eprintln!("mock driver started pid={}", std::process::id());
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            continue;
        };
        let method = msg["method"].as_str().unwrap_or("");
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1"},
                "instructions": "mock instructions"
            }),
            "tools/list" => json!({"tools": [
                {"name": "echo", "description": "echo", "inputSchema": {"type": "object"}},
                {"name": "sleep", "description": "sleep", "inputSchema": {"type": "object"}},
                {"name": "shot", "description": "shot", "inputSchema": {"type": "object"}},
                {"name": "fail", "description": "fail", "inputSchema": {"type": "object"}},
                {"name": "crash", "description": "crash", "inputSchema": {"type": "object"}}
            ]}),
            "tools/call" => {
                let args = msg["params"]["arguments"].clone();
                match msg["params"]["name"].as_str().unwrap_or("") {
                    "echo" => json!({"content": [{"type": "text", "text": args.to_string()}]}),
                    "sleep" => {
                        let start = now_ms();
                        std::thread::sleep(std::time::Duration::from_millis(
                            args["ms"].as_u64().unwrap_or(100),
                        ));
                        json!({"content": [{"type": "text", "text": json!({"start": start, "end": now_ms()}).to_string()}]})
                    }
                    "shot" => {
                        use base64::Engine;
                        let data =
                            base64::engine::general_purpose::STANDARD.encode(vec![7u8; 3000]);
                        json!({"content": [{"type": "image", "mimeType": "image/png", "data": data}]})
                    }
                    "fail" => {
                        json!({"isError": true, "content": [{"type": "text", "text": "{\"ok\":false,\"error\":{\"code\":\"STALE_REF\"}}"}]})
                    }
                    "crash" => {
                        eprintln!("mock driver crashing");
                        std::process::exit(1);
                    }
                    other => {
                        let resp = json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": format!("unknown tool {other}")}});
                        writeln!(out, "{resp}").unwrap();
                        out.flush().unwrap();
                        continue;
                    }
                }
            }
            _ => {
                let resp = json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "nope"}});
                writeln!(out, "{resp}").unwrap();
                out.flush().unwrap();
                continue;
            }
        };
        let resp = json!({"jsonrpc": "2.0", "id": id, "result": result});
        writeln!(out, "{resp}").unwrap();
        out.flush().unwrap();
    }
}
