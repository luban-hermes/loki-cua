# Third-Party Notices / 第三方许可

Loki CUA（本仓库，MIT 许可，见 `LICENSE`）在运行时从各自的 GitHub Release 下载下列 CUA 驱动与工具，
它们**不随本程序打包分发**，各自按其许可证使用。下载的版本和 SHA-256 锁定在 `drivers.toml`。

Loki CUA does not bundle the drivers below; it downloads pinned releases (see `drivers.toml`) from their
GitHub Releases at runtime. Each is used under its own license.

## CUA 驱动与工具 / Drivers and tools

| 组件 | 系统 | 锁定版本 | 仓库 | 许可 | 版权 |
|---|---|---|---|---|---|
| agent-desktop | Linux | v1.4.1 | https://github.com/vercel-labs/agent-desktop | Apache-2.0（[LICENSE](https://github.com/vercel-labs/agent-desktop/blob/main/LICENSE)） | vercel-labs/agent-desktop 的作者与贡献者 |
| Windows-MCP（PyPI `windows-mcp`） | Windows | 0.9.1 | https://github.com/CursorTouch/Windows-MCP | MIT（[LICENSE.md](https://github.com/CursorTouch/Windows-MCP/blob/main/LICENSE.md)） | Copyright (c) 2025 JEOMON GEORGE |
| uv（Windows 上用于安装 Windows-MCP 与其 Python） | Windows | 0.14.0 | https://github.com/astral-sh/uv | MIT OR Apache-2.0（[LICENSE-MIT](https://github.com/astral-sh/uv/blob/main/LICENSE-MIT)、[LICENSE-APACHE](https://github.com/astral-sh/uv/blob/main/LICENSE-APACHE)） | Copyright (c) 2025-2026 Astral Software Inc.; Copyright (c) 2026 OpenAI |
| Cua Driver（trycua/cua 的 `CuaDriver.app` 核心包，不含 AGPL 的 cua-perception、cua-som） | macOS | 0.89.0（标签 `cua-driver-rs-v0.89.0`） | https://github.com/trycua/cua | MIT（[LICENSE.md](https://github.com/trycua/cua/blob/main/LICENSE.md)；包内另附上游的 `THIRD_PARTY_NOTICES.md`） | Copyright (c) 2025 Cua AI, Inc. |

说明：

- Windows 上 uv 还会按 Windows-MCP 的依赖声明从 PyPI 下载其 Python 依赖（如 fastmcp、comtypes、pywin32、pillow 等，只取 `drivers.toml` 中 `exclude_newer`
  之前发布的版本），并从 [astral-sh/python-build-standalone](https://github.com/astral-sh/python-build-standalone) 下载 CPython 3.14
  （Python Software Foundation License）。这些都由 uv 装在插件数据目录的 `drivers/` 下，按各自许可使用，不随本程序分发。
- macOS 的 Cua Driver 核心包是上游发布的已签名应用包，原样下载使用，不作修改。

## 编译进本程序的 Rust 依赖 / Rust crates compiled into the binary

以下 crate 以源码形式编译进 `loki-cua` 可执行文件（三端合计，按 `Cargo.lock`），许可证均为宽松许可；
完整许可证文本见各 crate 的源码包（crates.io）。

| crate | 版本 | 许可 |
|---|---|---|
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| adler32furious | 0.1.2 | MIT OR Apache-2.0 |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT |
| axum | 0.8.9 | MIT |
| axum-core | 0.5.6 | MIT |
| base64 | 0.22.1 | MIT OR Apache-2.0 |
| bitflags | 2.13.3 | MIT OR Apache-2.0 |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 |
| byteorder | 1.5.1 | Unlicense OR MIT |
| bytes | 1.12.2 | MIT |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| chrono | 0.4.46 | MIT OR Apache-2.0 |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 |
| digest | 0.10.7 | MIT OR Apache-2.0 |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 |
| equivalent | 1.0.3 | Apache-2.0 OR MIT |
| errno | 0.3.15 | MIT OR Apache-2.0 |
| filetime | 0.2.30 | MIT/Apache-2.0 |
| flate2 | 1.2.0 | MIT OR Apache-2.0 |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 |
| futures-core | 0.3.34 | MIT OR Apache-2.0 |
| futures-task | 0.3.34 | MIT OR Apache-2.0 |
| futures-util | 0.3.34 | MIT OR Apache-2.0 |
| generic-array | 0.14.7 | MIT |
| getrandom | 0.2.17 | MIT OR Apache-2.0 |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 |
| hex | 0.4.3 | MIT OR Apache-2.0 |
| http | 1.6.0 | MIT OR Apache-2.0 |
| http-body | 1.1.0 | MIT |
| http-body-util | 0.1.5 | MIT |
| httparse | 1.10.1 | MIT OR Apache-2.0 |
| httpdate | 1.0.4 | MIT OR Apache-2.0 |
| hyper | 1.13.1 | MIT |
| hyper-util | 0.1.23 | MIT |
| iana-time-zone | 0.1.65 | MIT OR Apache-2.0 |
| icu_collections | 2.4.0 | Unicode-3.0 |
| icu_locale_core | 2.4.0 | Unicode-3.0 |
| icu_normalizer | 2.4.0 | Unicode-3.0 |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 |
| icu_properties | 2.4.0 | Unicode-3.0 |
| icu_properties_data | 2.4.0 | Unicode-3.0 |
| icu_provider | 2.4.0 | Unicode-3.0 |
| idna | 1.1.0 | MIT OR Apache-2.0 |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT |
| if-addrs | 0.13.4 | MIT OR BSD-3-Clause |
| indexmap | 2.15.0 | Apache-2.0 OR MIT |
| ipnet | 2.12.3 | MIT OR Apache-2.0 |
| itoa | 1.0.19 | MIT OR Apache-2.0 |
| libc | 0.2.192 | MIT OR Apache-2.0 |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| litemap | 0.8.3 | Unicode-3.0 |
| log | 0.4.35 | MIT OR Apache-2.0 |
| matchit | 0.8.4 | MIT AND BSD-3-Clause |
| memchr | 2.8.4 | Unlicense OR MIT |
| mime | 0.3.18 | MIT OR Apache-2.0 |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 |
| mio | 1.2.6 | MIT |
| num-traits | 0.2.19 | MIT OR Apache-2.0 |
| once_cell | 1.21.4 | MIT OR Apache-2.0 |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT |
| potential_utf | 0.1.6 | Unicode-3.0 |
| ppv-lite86 | 0.2.21 | MIT OR Apache-2.0 |
| proc-macro2 | 1.0.113 | MIT OR Apache-2.0 |
| quote | 1.0.47 | MIT OR Apache-2.0 |
| rand | 0.8.8 | MIT OR Apache-2.0 |
| rand_chacha | 0.3.1 | MIT OR Apache-2.0 |
| rand_core | 0.6.4 | MIT OR Apache-2.0 |
| ring | 0.17.14 | Apache-2.0 AND ISC |
| rustix | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| rustls | 0.23.49 | Apache-2.0 OR ISC OR MIT |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 |
| rustls-webpki | 0.103.17 | ISC |
| ryu | 1.0.23 | Apache-2.0 OR BSL-1.0 |
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_core | 1.0.230 | MIT OR Apache-2.0 |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | MIT OR Apache-2.0 |
| serde_path_to_error | 0.1.20 | MIT OR Apache-2.0 |
| serde_spanned | 0.6.9 | MIT OR Apache-2.0 |
| serde_urlencoded | 0.7.1 | MIT/Apache-2.0 |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| signal-hook-registry | 1.4.9 | MIT OR Apache-2.0 |
| simd-adler32 | 0.3.10 | MIT |
| sirocco | 0.4.3 | MIT OR Apache-2.0 |
| slab | 0.4.12 | MIT |
| smallvec | 1.16.7 | MIT OR Apache-2.0 |
| socket2 | 0.6.7 | MIT OR Apache-2.0 |
| socks | 0.3.4 | MIT/Apache-2.0 |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 |
| subtle | 2.6.1 | BSD-3-Clause |
| syn | 3.0.12 | MIT OR Apache-2.0 |
| sync_wrapper | 1.0.3 | Apache-2.0 |
| synstructure | 0.14.0 | MIT |
| tar | 0.4.47 | MIT OR Apache-2.0 |
| tinystr | 0.8.5 | Unicode-3.0 |
| tokio | 1.55.1 | MIT |
| tokio-macros | 2.7.2 | MIT |
| toml | 0.8.23 | MIT OR Apache-2.0 |
| toml_datetime | 0.6.11 | MIT OR Apache-2.0 |
| toml_edit | 0.22.27 | MIT OR Apache-2.0 |
| toml_write | 0.1.2 | MIT OR Apache-2.0 |
| tower | 0.5.3 | MIT |
| tower-layer | 0.3.3 | MIT |
| tower-service | 0.3.3 | MIT |
| typenum | 1.20.1 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| untrusted | 0.9.0 | ISC |
| ureq | 2.12.1 | MIT OR Apache-2.0 |
| url | 2.5.9 | MIT OR Apache-2.0 |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT |
| utf_types | 1.0.0 | Apache-2.0 OR MIT |
| webpki-roots | 0.26.11 | CDLA-Permissive-2.0 |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 |
| winapi | 0.3.9 | MIT/Apache-2.0 |
| windows-link | 0.101.0 | MIT OR Apache-2.0 |
| windows-link | 0.2.1 | MIT OR Apache-2.0 |
| windows-sys | 0.59.0 | MIT OR Apache-2.0 |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 |
| windows_x86_64_msvc | 0.52.6 | MIT OR Apache-2.0 |
| winnow | 0.7.15 | MIT |
| writeable | 0.6.4 | Unicode-3.0 |
| xattr | 1.7.0 | MIT OR Apache-2.0 |
| yoke | 0.8.4 | Unicode-3.0 |
| yoke-derive | 0.8.4 | Unicode-3.0 |
| zerocopy | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| zerofrom | 0.1.8 | Unicode-3.0 |
| zerofrom-derive | 0.1.8 | Unicode-3.0 |
| zeroize | 1.9.2 | Apache-2.0 OR MIT |
| zerotrie | 0.2.5 | Unicode-3.0 |
| zerovec | 0.11.9 | Unicode-3.0 |
| zerovec-derive | 0.11.7 | Unicode-3.0 |
| zlib-rs | 0.6.10 | Zlib |
| zmij | 1.0.23 | MIT |
