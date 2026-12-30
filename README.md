# loki-cua

Loki CUA 插件：让外部 AI Agent 通过 **MCP（Streamable HTTP，2025-06-18）** 操作这台电脑的桌面——看窗口、截图、点击、输入。
令牌鉴权、IP 白名单、审计都在插件里完成。插件是一个独立的单文件程序，通常由 Loki 桌面版下载、校验、启动和停止，也可以单独运行。

Loki CUA plugin: lets remote AI agents operate this computer's desktop over MCP (Streamable HTTP, 2025-06-18),
with bearer tokens, an IP allowlist and an audit log. It is a single self-contained binary.

> ⚠️ **安全提示 / Security**
> - 插件**默认监听所有网卡**（`0.0.0.0:18780`）。同一网络里任何拿到令牌的人都能操作这台电脑的桌面（整台电脑，不分应用）。
> - **像保管密码一样保管令牌**；不用的令牌及时删除，怀疑泄露就重置。
> - 驱动的工具能做的事很多：Windows 上 Windows-MCP 还带 `PowerShell`、`FileSystem`、`Registry` 等工具，拿到令牌就能以当前用户身份在这台电脑上执行命令、读写文件。
> - 按需在设置页填写 **IP 白名单**（CIDR，每行一个），或把监听地址改成 `127.0.0.1` 只允许本机。
> - 设置页、`/shutdown` 只接受本机（127.0.0.1 / ::1）访问，不需要令牌。
>
> The plugin listens on **all interfaces** by default. Anyone on the network who holds a token can control this
> desktop. Keep tokens secret, use the IP allowlist, or bind to `127.0.0.1`.

## 三端驱动 / Drivers

插件自己不实现桌面操作，而是从 GitHub 下载各系统锁定版本的开源驱动（版本和 SHA-256 写在 [`drivers.toml`](drivers.toml)），
以 stdio MCP 子进程运行，工具原样透传：

| 系统 | 驱动 | 许可 | 状态 |
|---|---|---|---|
| Linux（Ubuntu 24.04+，X11 / Wayland，x86_64） | [vercel-labs/agent-desktop](https://github.com/vercel-labs/agent-desktop) v1.4.1，`agent-desktop mcp` | Apache-2.0 |
| Windows 10 1809+ / Server 2019+（x64） | [CursorTouch/Windows-MCP](https://github.com/CursorTouch/Windows-MCP) 0.9.1（经 [uv](https://github.com/astral-sh/uv) 0.14.0 安装，Python 3.14），`windows-mcp serve --transport stdio` | MIT（uv：MIT OR Apache-2.0） |
| macOS 13+（Apple Silicon） | [trycua/cua](https://github.com/trycua/cua) 的 Cua Driver 0.89.0（只装核心 `CuaDriver.app`），插件拉起包内 daemon，`cua-driver mcp --socket <私有 socket>` | MIT |

- 首次 `serve` 时下载驱动到数据目录的 `drivers/`，核对 SHA-256，不一致就删掉并报错。
- 多个远程连接同时调用 `tools/call` 时按到达顺序排队、一次只执行一个（桌面只有一套鼠标键盘）；排队超过 120 秒返回 `queue_timeout`（HTTP 503）。
- 驱动进程退出会自动重启一次，再退出则 `/mcp` 返回 `driver_unavailable`（HTTP 503），设置页显示原因并可手动重试。
- 没有桌面会话（Linux 没有 `DISPLAY` 和 `WAYLAND_DISPLAY`；Windows 在 session 0）时不启动驱动，`/mcp` 返回 `no_desktop_session`（HTTP 503）。
- Linux Wayland：遇到系统授权弹窗（portal）时需要在这台电脑上点同意。
- 两个驱动默认开启的匿名使用统计，插件启动驱动时关掉（Windows-MCP `ANONYMIZED_TELEMETRY=false`，Cua Driver `CUA_DRIVER_RS_TELEMETRY_ENABLED=false`，见 `drivers.toml` 的 `env`）。

### Windows

- 首次 `serve`：先下载锁定版本的 uv（`uv-x86_64-pc-windows-msvc.zip`，核对 SHA-256），再用它建 Python 3.14 环境（`uv venv`），
  按插件内置的哈希锁定清单装 windows-mcp 0.9.1 及全部依赖（`uv pip install --require-hashes`，见下文「依赖哈希锁定」）。
  Python 3.14 由 uv 下载管理，首次约百 MB，慢网要几分钟，期间 `driver_state` 为 `downloading`，设置页显示当前步骤和 uv 的输出。
- uv、windows-mcp（`drivers/windows-mcp/<版本>/venv/`）、Python、uv 缓存全部装在数据目录的 `drivers/` 下（`UV_PYTHON_INSTALL_DIR`、`UV_PYTHON_BIN_DIR`、`UV_CACHE_DIR`），
  不改 PATH、不写注册表、不读用户的 uv 配置，不影响这台电脑上已有的 Python / uv。每个包的版本和哈希都由锁定清单写死，每次装出来一样（`drivers.toml` 的 `exclude_newer` 只用于生成清单，安装时不按上传时间过滤，所以只提供 HTML 页面、没有上传时间的镜像也能用）。
- 不继承用户环境里的 `UV_*`（如 `UV_INDEX_URL`、`UV_DEFAULT_INDEX`、`UV_OFFLINE`）和 `NO_PROXY` / `no_proxy`：启动 uv 前全部清掉，只留插件自己设的。
- 可选 **PyPI 镜像**（设置页「下载代理」一节，如 `https://pypi.tuna.tsinghua.edu.cn/simple`、`https://mirrors.aliyun.com/pypi/simple`）：填了就以 `UV_DEFAULT_INDEX` 传给 uv，不填用官方 PyPI。国内网络通常需要填。
- **依赖哈希锁定**：windows-mcp 及全部依赖（83 个包）的版本和 SHA-256 写在 `locks/windows-x64.txt`，编译进插件，Windows 发布包里也附一份（`windows-mcp.lock.txt`）。
  安装时 `uv pip install --require-hashes --only-binary :all: -r <清单>`：每个包都必须在清单里且哈希对得上，只装 wheel、不在本机跑构建脚本。
  用户填的 PyPI 镜像或被劫持的代理返回了不一样的文件时，安装失败，已装的部分整个删掉（不留半装的环境），驱动进入可重试的 `download_failed`，
  错误写明是哪个包以及清单和实际文件的哈希前几位（如「哈希与插件内置锁定清单不符的包：pywin32==312（清单 sha256:1a2b3c4d5e6f…，实际 sha256:0f9e8d7c6b5a…）」）；换镜像或代理后在设置页重试即可。依赖被 PyPI yank 后照样按清单装同一版本。
- 停止插件时 uv 和它拉起的 Python 等子进程一起结束（Job Object），不会留下半装的进程。
- 启动 windows-mcp 时不继承用户环境里的 `PYTHONHOME`、`PYTHONPATH`，并设 `PYTHONNOUSERSITE=1`（不加载用户目录的 site-packages），免得全局 Python 设置（部分 GIS、科研软件会设）让驱动起不来。
- 下载代理（见下文）同样传给 uv（`HTTPS_PROXY`、`HTTP_PROXY`、`ALL_PROXY`），PyPI 下载也走它；GitHub 镜像前缀同时用于 uv 本身和 Python 的下载（`UV_PYTHON_INSTALL_MIRROR`）。
- 插件要在**已登录的桌面会话**里运行。以服务或 SYSTEM 计划任务方式运行时进程在 session 0，没有桌面，`/mcp` 返回 `no_desktop_session`（HTTP 503）。
- **以管理员身份运行的窗口操作不了**：插件和驱动以普通权限运行，Windows 不允许普通权限的程序操作管理员窗口（UIPI，系统限制）。插件不会提权。

### macOS

- 下载 Cua Driver 的核心包（`cua-driver-rs-0.89.0-darwin-arm64-cli.tar.gz`，内含上游签名公证的 `CuaDriver.app`），核对 SHA-256，解到数据目录的 `drivers/` 下。
  不装可选的视觉扩展 `cua-perception`、`cua-som`（AGPL）。
- Cua Driver 在 macOS 上分两层：`cua-driver mcp` 只是代理，干活的是 daemon。插件自己拉起**包内**（核对过的）`CuaDriver.app` 的 daemon：
  `open -n -g <drivers/…/CuaDriver.app> --args serve --socket <私有 socket> --pid-file <私有 pid 文件>`，驱动命令是 `cua-driver mcp --socket <同一 socket>`。
  socket、pid 文件、daemon 输出在数据目录的 `drivers/run/` 下。启动前核对 socket 上的 daemon 是插件这份（进程的可执行文件就是包内的 `cua-driver`），不是就先停掉再拉起。
  插件停止、驱动重启时用 `cua-driver stop --socket … --expected-pid <pid>`（只停插件那份）结束 daemon，不行按 pid 结束（每次发信号前都再核对进程归属）。
  拉起 daemon、等它就绪的途中（首次下载完、首次授权时可能要十几秒）停止插件，也会等 daemon 出现后把它停掉，停止后不残留。
- 不用、也不影响用户自己装的 Cua Driver（`/Applications/CuaDriver.app`、上游默认 socket）：两者互不相干，插件始终只用自己核对过的 0.89.0。
- Cua Driver 需要「辅助功能」和「屏幕录制」两项授权。设置页「macOS 授权」一节显示两项状态（问驱动自己的只读工具 `check_permissions`，不弹窗），
  并有按钮打开「系统设置 › 隐私与安全性」的对应面板。daemon 经 LaunchServices 以 `CuaDriver.app` 的身份运行，授权对象是 **CuaDriver**（`com.trycua.driver`）；
  设置页按驱动报告的归属（`source.attribution`）显示授权对象，万一报告的是启动插件的程序也会照实写。改了授权后要重启插件。
- 暂不做代码签名（插件本身）；macOS 上尚未做实机验收。

### 已知限制 / Known limitations

- 驱动以无头（headless）模式运行（`agent-desktop mcp`）：只走系统无障碍接口，不抢焦点、不移动真实鼠标、不模拟真实键盘。
- **Linux GNOME Wayland 上不能往终端里打字**：终端（ptyxis、GNOME Terminal 等）的文字区不是可编辑控件，`desktop_type` 返回 `ACTION_NOT_SUPPORTED`，`desktop_press` 也因 Wayland 不允许激活别的程序的窗口而失败。可以打开终端、点按钮、截图，也可以往普通输入框、文本编辑器等可编辑控件里输入文字。
- On GNOME Wayland the driver cannot type into terminal emulators (their text area is not an editable accessibility control, and Wayland forbids activating another client's window). Editable controls such as text fields and editors work.

## 运行 / Run

```bash
loki-cua            # 等同 loki-cua serve
loki-cua version
```

首次启动会生成令牌「默认」，**明文只在设置页显示一次**：用浏览器在这台电脑上打开 <http://127.0.0.1:18780/settings> 复制保存。
配置里只存令牌的 SHA-256；忘了就在设置页「重置」。

数据目录 / Data directory：

| 系统 | 位置 |
|---|---|
| Windows | `%APPDATA%\loki-cua\` |
| macOS | `~/Library/Application Support/loki-cua/` |
| Linux | `~/.config/loki-cua/` |

里面有 `config.toml`（配置）、`audit/`（审计，每天一个 `YYYY-MM-DD.jsonl`）、`drivers/`（驱动）、`runtime.json`（运行时写入 `{"port","pid","started_at"}`，退出时删除）、`loki-cua.log`（日志）。

退出码 / Exit codes：`0` 正常退出；`2` 端口被占用（`port_in_use`）；`3` 配置文件损坏（日志写明原因，不会自动覆盖）。

## 配置 Agent / Configure your agent

- MCP 地址：`http://<这台电脑的 IP>:18780/mcp`（设置页「运行状态」列出本机局域网 IP）
- 传输：Streamable HTTP
- 请求头：`Authorization: Bearer <令牌>`

示例（支持 HTTP 传输与自定义请求头的 MCP 客户端）：

```json
{
  "mcpServers": {
    "loki-cua": {
      "type": "http",
      "url": "http://192.0.2.20:18780/mcp",
      "headers": { "Authorization": "Bearer <令牌>" }
    }
  }
}
```

用 MCP Inspector 命令行验证：

```bash
npx @modelcontextprotocol/inspector --cli http://192.0.2.20:18780/mcp --transport http \
  --header "Authorization: Bearer <令牌>" --method tools/list
```

`tools/list` 返回的就是驱动的工具列表（Linux 上为 agent-desktop 的 `desktop_snapshot`、`desktop_screenshot`、`desktop_click`、`desktop_type`、`desktop_launch` 等；
Windows 上为 Windows-MCP 的 `Snapshot`、`Screenshot`、`Click`、`Type`、`App` 等；macOS 上为 Cua Driver 的工具），`tools/call` 原样转给驱动。

## 接口 / Endpoints

| 路径 | 访问 | 说明 |
|---|---|---|
| `GET /healthz` | 任何来源，不要令牌 | `{"ok":true,"version":"…","driver":"agent-desktop","driver_state":"ready\|downloading\|error"}` |
| `POST /mcp` | 要 `Authorization: Bearer <令牌>`；受 IP 白名单限制 | MCP Streamable HTTP。没带或令牌不对 401；来源 IP 不在白名单 403；浏览器带了非本机 `Origin` 403；请求体超过 2 MB 返回 413 |
| `GET /settings` | 只允许本机 | 中文设置页（浏览器 `Origin` 必须是本机且端口等于插件端口） |
| `POST /shutdown` | 只允许本机 | 断开所有连接 → 停驱动 → 退出（退出码 0） |
| `/api/settings/*` | 只允许本机 | 设置页用的接口 |

## 审计 / Audit

每个到达 `/mcp` 的请求（含被 401、403 拒绝的）记一行 JSON 到 `audit/YYYY-MM-DD.jsonl`（本机时区）：

```json
{"time":"2026-12-30T15:04:05+09:00","ip":"192.0.2.30","token":"默认","method":"tools/call","tool":"desktop_type","args":{"ref_id":"@s1:e3","text":"你好"},"result":"ok","duration_ms":412,"result_bytes":233}
```

- 参数里超过 200 字的字符串截断并注明原长度；图片 / 二进制只记大小；截图等返回内容不存原图，只记大小（`result_bytes`）。
- 没通过鉴权或解析的请求（401、403、`parse_error` 等）不记参数，只记大小，如 `"<未认证，参数 1234 字节未记录>"`；`tool`、`method` 同样按 200 字截断。
- 每行最长 4 KB，超出时 `args` 整段换成 `…(原长 N)`；请求体超过 2 MB 返回 413，记一行 `result=payload_too_large`；读请求体时出错（客户端中途断开、读超时等）返回 400，记 `result=body_read_error`。
- 当天文件超过 200 MB 后不再逐条记录，文件末尾只保留一行「已达上限（当天审计 200 MB），丢弃 N 行」（`result=audit_capped`，`dropped` 为丢弃行数，N 随丢弃更新）；次日换新文件后恢复。这是「每个请求一行」的例外，防止同网段的人刷请求写满磁盘。
- Linux / macOS 上数据目录权限 0700，审计和日志文件 0600（审计里可能有 Agent 替用户输入的文字）。
- 默认保留 30 天（设置页可改 1–365 天），每天启动时和零点清理。
- 设置页显示最近 500 条，可按 IP、令牌、工具筛选（每个文件最多从末尾读 8 MB）；可导出当天文件（超过 16 MB 只导出最后 16 MB，完整文件在数据目录 `audit/` 下）。
- 写审计失败不影响请求，只记日志。

## 下载代理 / Download proxy

下载驱动时使用（不影响 Loki 本身；Windows 上同时传给 uv，下载 Python 和 PyPI 包也走它）：

- **自动识别系统代理**（默认）：Windows 读系统代理设置（含 PAC、自动检测）；macOS 读系统网络代理设置；Linux 读 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` 和桌面代理设置（GNOME、KDE）。
- **手动**：HTTP 或 SOCKS5 地址，可带用户名密码，如 `socks5://user:pass@192.0.2.1:1080`。不支持 `https://` 代理地址（到代理本身走 TLS 的那种）；访问 HTTPS 网站的代理也写 `http://`。
- 设置页回显的手动地址里用户名密码打码为 `***`。只改了协议时沿用原账号；改了主机或端口要重新填写用户名密码（返回 422 `proxy_credentials_required`），不会把原账号发给新地址。
- 环境变量方式不处理 `NO_PROXY`（只用来下载 GitHub 上的驱动）。
- **不用代理**。
- 可选 **GitHub 下载镜像前缀**（如 `https://ghfast.top/`），只加在 `github.com` 的下载地址前（Windows 上也用于 uv 下载 Python：`UV_PYTHON_INSTALL_MIRROR`）。
- 可选 **PyPI 镜像**（只用于 Windows 上 uv 安装 windows-mcp），要以 `https://` 开头；空 = 官方 PyPI，填了以 `UV_DEFAULT_INDEX` 传给 uv。
  **不支持带账号的地址**（`https://user:token@…`，返回 422「不支持带账号的 PyPI 镜像地址」，配置文件里手写的也不认）：私有索引请用不带账号就能访问的地址，或经本机代理（如本机上转发并附加凭据的代理）访问。
- 下载大小有上限：`drivers.toml` 里每个驱动写了下载包的 `size`（Windows 上 uv 的 zip 也有），已下载的字节数超过它就立刻中止并删掉临时文件（没写的按 512 MB），不等下完再核对 SHA-256。uv 自己下载的 Python 由 uv 按其内置哈希核对，PyPI 包按插件内置的锁定清单核对（见 Windows 一节）。

## 开发 / Development

```bash
cargo test            # 单元测试 + 进程内 HTTP 测试（用 examples/mock_driver.rs 假驱动）
cargo clippy --all-targets -- -D warnings
```

- 真 uv 的安装测试（本机 PyPI 索引 + 测试 wheel，验证哈希改错时失败且不留残留）需要 `LOKI_CUA_TEST_UV=<uv 程序>`、`LOKI_CUA_TEST_PYTHON=<python 程序>`；CI 三端都设，没设时本机跳过、CI 下失败。
- 环境变量 `LOKI_CUA_DATA_DIR` 可覆盖数据目录（测试、同机多实例）。

### 更新 Windows 依赖锁定清单 / Updating the Windows lock file

`drivers.toml` 里 `[windows-x64]` 的 `version`、`python`、`exclude_newer` 任何一项改了，都要重新生成 `locks/windows-x64.txt`
（单测 `embedded_lock_matches_drivers_toml` 核对清单开头的包名版本、Python、平台、解析截止时间和正文里的本包版本，对不上就失败）：

1. 改 `drivers.toml`（升级 windows-mcp 时一般把 `exclude_newer` 也挪到新版本发布之后的某个时间点）。
2. 装好与 `drivers.toml` 里 `[windows-x64.uv]` 同一版本的 uv（版本不同会拒绝生成），运行 `cargo run --example lock_windows`（或 `-- <uv 程序路径>`）。
   它按 `drivers.toml` 执行 `uv pip compile - --generate-hashes --only-binary :all: --python-version <python> --python-platform x86_64-pc-windows-msvc --exclude-newer <exclude_newer> --default-index https://pypi.org/simple`，
   加上说明行写入 `locks/windows-x64.txt`，并先自检一遍。不读 uv 配置文件，环境里继承的 `UV_*` 全部清掉，固定从官方 PyPI 解析。
3. `cargo test`，把 `drivers.toml` 和 `locks/windows-x64.txt` 一起提交；CI 的 Windows 冒烟会从零按新清单装一遍并核对装上的包与清单一致。
- 开发调试可用 `LOKI_CUA_DRIVER_BIN=<驱动程序>`（参数用 `LOKI_CUA_DRIVER_ARGS`，默认 `mcp`）跳过下载、直接用本地驱动。

发布：推 `v*` 标签，GitHub Actions 在 Windows、Linux、macOS（arm64）上编译并发 Release，附件为
`loki-cua-<标签>-windows-x64.zip`（另含 `windows-mcp.lock.txt`）、`loki-cua-<标签>-linux-x64.tar.gz`、`loki-cua-<标签>-macos-arm64.tar.gz`、
`loki-plugin.json`（Loki 本机组件插件清单，`version` 与标签一致）和 `SHA256SUMS`。标签版本必须与 `Cargo.toml` 的版本一致。暂不做代码签名。

## 许可 / License

MIT，见 [LICENSE](LICENSE)。第三方组件见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
