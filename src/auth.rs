//! 令牌（R14-16）与 IP 白名单（R14-17）。

use base64::Engine;
use ipnet::IpNet;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use subtle::{Choice, ConstantTimeEq};

/// 生成令牌：32 字节随机，base64url（无填充）。
pub fn generate_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// 令牌的 SHA-256（小写十六进制），配置里只存这个。
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// 从 `Authorization` 头取 Bearer 令牌（方案名不区分大小写）。
pub fn parse_bearer(header: &str) -> Option<&str> {
    let header = header.trim();
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let t = rest.trim();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

/// 核对令牌：算出摘要后与每个已存摘要做常量时间比较，不提前退出；
/// 返回匹配的令牌名。`stored` 为 (名称, sha256 十六进制)。
pub fn verify_token<'a>(
    presented: &str,
    stored: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    let digest = Sha256::digest(presented.as_bytes());
    let mut found: Option<String> = None;
    for (name, hash_hex) in stored {
        let mut want = [0u8; 32];
        let ok_hex = hex::decode_to_slice(hash_hex, &mut want).is_ok();
        let eq: Choice = digest.as_slice().ct_eq(&want[..]);
        if bool::from(eq & Choice::from(ok_hex as u8)) && found.is_none() {
            found = Some(name.to_string());
        }
    }
    found
}

/// 令牌名：去掉首尾空白后 1–30 个字符，不能含控制字符。
pub fn validate_token_name(name: &str) -> Result<String, &'static str> {
    let n = name.trim();
    let len = n.chars().count();
    if len == 0 || len > 30 {
        return Err("令牌名称要 1–30 个字");
    }
    if n.chars().any(|c| c.is_control()) {
        return Err("令牌名称不能含控制字符");
    }
    Ok(n.to_string())
}

/// 把 IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）还原成 IPv4。
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// 是否本机回环地址（127.0.0.0/8、::1，含映射形式）。
pub fn is_loopback(ip: IpAddr) -> bool {
    normalize_ip(ip).is_loopback()
}

/// IP 白名单：CIDR 列表，空表示允许所有来源。
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    nets: Vec<IpNet>,
}

impl Allowlist {
    /// 每行一个 CIDR（IPv4 / IPv6），也接受单个 IP；空行和 `#` 开头的行忽略。
    /// 出错时返回第一处出错的行。
    pub fn parse<S: AsRef<str>>(lines: &[S]) -> Result<Self, String> {
        let mut nets = Vec::new();
        for raw in lines {
            let line = raw.as_ref().trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let net = if line.contains('/') {
                line.parse::<IpNet>().map_err(|_| line.to_string())?
            } else {
                let ip: IpAddr = line.parse().map_err(|_| line.to_string())?;
                IpNet::from(normalize_ip(ip))
            };
            nets.push(normalize_net(net));
        }
        Ok(Self { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        if self.nets.is_empty() {
            return true;
        }
        let ip = normalize_ip(ip);
        self.nets.iter().any(|n| n.contains(&ip))
    }
}

/// `::ffff:192.0.2.0/120` 这类映射网段转成 IPv4 网段，便于与还原后的地址比较。
fn normalize_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net {
        if let Some(v4) = v6.addr().to_ipv4_mapped() {
            if v6.prefix_len() >= 96 {
                if let Ok(n) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96) {
                    return IpNet::V4(n.trunc());
                }
            }
        }
    }
    net.trunc()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_32_bytes_base64url() {
        let t = generate_token();
        assert_eq!(t.len(), 43);
        assert!(t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&t)
            .unwrap();
        assert_eq!(raw.len(), 32);
        assert_ne!(t, generate_token());
    }

    #[test]
    fn hash_is_sha256_hex() {
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn verify_matches_only_exact_token() {
        let a = generate_token();
        let b = generate_token();
        let ha = hash_token(&a);
        let hb = hash_token(&b);
        let stored = [
            ("默认".to_string(), ha.clone()),
            ("同事".to_string(), hb.clone()),
        ];
        let it = || stored.iter().map(|(n, h)| (n.as_str(), h.as_str()));
        assert_eq!(verify_token(&a, it()).as_deref(), Some("默认"));
        assert_eq!(verify_token(&b, it()).as_deref(), Some("同事"));
        assert_eq!(verify_token("", it()), None);
        assert_eq!(verify_token(&a[..42], it()), None);
        assert_eq!(verify_token(&format!("{a}x"), it()), None);
        // 拿摘要本身当令牌不能通过
        assert_eq!(verify_token(&ha, it()), None);
        // 摘要损坏的条目不会误匹配
        let bad = [("坏".to_string(), "zz".to_string())];
        assert_eq!(
            verify_token(&a, bad.iter().map(|(n, h)| (n.as_str(), h.as_str()))),
            None
        );
        // 没有令牌时一律不通过
        assert_eq!(verify_token(&a, std::iter::empty()), None);
    }

    #[test]
    fn bearer_parsing() {
        assert_eq!(parse_bearer("Bearer abc"), Some("abc"));
        assert_eq!(parse_bearer("bearer   abc "), Some("abc"));
        assert_eq!(parse_bearer("BEARER abc"), Some("abc"));
        assert_eq!(parse_bearer("Basic abc"), None);
        assert_eq!(parse_bearer("Bearer"), None);
        assert_eq!(parse_bearer("Bearer "), None);
        assert_eq!(parse_bearer("abc"), None);
    }

    #[test]
    fn token_name_rules() {
        assert_eq!(validate_token_name(" 同事 ").unwrap(), "同事");
        assert!(validate_token_name("").is_err());
        assert!(validate_token_name("   ").is_err());
        assert!(validate_token_name(&"字".repeat(30)).is_ok());
        assert!(validate_token_name(&"字".repeat(31)).is_err());
        assert!(validate_token_name("a\nb").is_err());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_allowlist_allows_all() {
        let a = Allowlist::parse::<&str>(&[]).unwrap();
        assert!(a.is_empty());
        assert!(a.allows(ip("8.8.8.8")));
        assert!(a.allows(ip("2001:db8::1")));
        let a = Allowlist::parse(&["", "  ", "# 注释"]).unwrap();
        assert!(a.is_empty());
    }

    #[test]
    fn ipv4_cidr() {
        let a = Allowlist::parse(&["198.51.100.0/24", "192.0.2.0/24"]).unwrap();
        assert!(a.allows(ip("198.51.100.3")));
        assert!(a.allows(ip("192.0.2.255")));
        assert!(!a.allows(ip("203.0.113.1")));
        assert!(!a.allows(ip("11.0.0.1")));
        assert!(!a.allows(ip("127.0.0.1")));
        // IPv4 映射的 IPv6 来源（双栈监听时）按 IPv4 判断
        assert!(a.allows(ip("::ffff:198.51.100.9")));
        assert!(!a.allows(ip("::ffff:11.9.9.9")));
        // IPv6 来源不匹配 IPv4 网段
        assert!(!a.allows(ip("2001:db8::1")));
    }

    #[test]
    fn ipv6_cidr() {
        let a = Allowlist::parse(&["2001:db8::/32", "fe80::/10"]).unwrap();
        assert!(a.allows(ip("2001:db8:1::5")));
        assert!(a.allows(ip("fe80::1")));
        assert!(!a.allows(ip("2001:db9::1")));
        assert!(!a.allows(ip("::1")));
        assert!(!a.allows(ip("192.0.2.1")));
    }

    #[test]
    fn single_ip_and_host_bits() {
        let a = Allowlist::parse(&["203.0.113.2", "::1", "192.0.2.77/24"]).unwrap();
        assert!(a.allows(ip("203.0.113.2")));
        assert!(!a.allows(ip("203.0.113.3")));
        assert!(a.allows(ip("::1")));
        // 主机位不为零的 CIDR 按网段处理
        assert!(a.allows(ip("192.0.2.1")));
    }

    #[test]
    fn mapped_v6_net_and_all() {
        let a = Allowlist::parse(&["::ffff:192.0.2.0/120"]).unwrap();
        assert!(a.allows(ip("192.0.2.4")));
        assert!(!a.allows(ip("11.2.3.4")));
        let all4 = Allowlist::parse(&["0.0.0.0/0"]).unwrap();
        assert!(all4.allows(ip("1.2.3.4")));
        assert!(!all4.allows(ip("2001:db8::1")));
        let all6 = Allowlist::parse(&["::/0"]).unwrap();
        assert!(all6.allows(ip("2001:db8::1")));
    }

    #[test]
    fn invalid_lines_reported() {
        assert_eq!(
            Allowlist::parse(&["192.0.2.0/24", "192.0.2.0/33"]).unwrap_err(),
            "192.0.2.0/33"
        );
        assert_eq!(Allowlist::parse(&["abc"]).unwrap_err(), "abc");
        assert_eq!(
            Allowlist::parse(&["2001:db8::/129"]).unwrap_err(),
            "2001:db8::/129"
        );
        assert_eq!(Allowlist::parse(&["1.2.3.4/"]).unwrap_err(), "1.2.3.4/");
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback(ip("127.0.0.1")));
        assert!(is_loopback(ip("127.1.2.3")));
        assert!(is_loopback(ip("::1")));
        assert!(is_loopback(ip("::ffff:127.0.0.1")));
        assert!(!is_loopback(ip("192.0.2.1")));
        assert!(!is_loopback(ip("0.0.0.0")));
        assert!(!is_loopback(ip("::ffff:192.0.2.1")));
        assert!(!is_loopback(ip("fe80::1")));
    }
}
