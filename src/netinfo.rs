//! 本机局域网 IP 列表：所有非回环 IPv4 / IPv6。

pub fn lan_ips() -> Vec<String> {
    let mut v: Vec<String> = if_addrs::get_if_addrs()
        .map(|list| {
            list.into_iter()
                .filter(|i| !i.is_loopback() && !i.ip().is_loopback())
                .map(|i| i.ip().to_string())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.dedup();
    // IPv4 在前
    v.sort_by_key(|s| s.contains(':'));
    v
}
