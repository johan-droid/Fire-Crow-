//! OSV scanner egress policy and destination validation (Phase C / H2).
//!
//! OSV-Scanner is the sole scanner granted network access, and since G1
//! (FC-ZT-SEC-001 §4) that access is attachment to the internal
//! `scanners-internal` network ([`NetworkMode::Filtered`]) behind the
//! mandatory filtering-proxy sidecar — never the default bridge.
//! This module defines the strict egress allowlist and validation logic to block
//! access to cloud metadata services, RFC 1918 private networks, loopback,
//! and arbitrary non-OSV external destinations.
//!
//! Two layers, tested separately (see `tests/osv_egress_policy.rs` vs
//! `tests/osv_egress_enforcement.rs`):
//!
//! 1. **Policy functions** ([`evaluate_ip`], [`evaluate_egress_target`]) are the
//!    machine-readable contract a filtering proxy must implement: allowlisted
//!    OSV domains on 443/53 only, everything else blocked — including
//!    alternative IP spellings, smuggled userinfo/ports, and redirect targets.
//! 2. **Runtime enforcement** is the mandatory filtering proxy itself:
//!    [`resolve_osv_egress_proxy`] fails closed when `OSV_EGRESS_PROXY` is
//!    missing or malformed, and the dependency-scan entry point refuses to run
//!    without it. The Docker socket proxy constrains *Docker API* calls, never
//!    container *network* traffic — it must not be mistaken for egress control.

use crate::error::AppError;
use std::net::{IpAddr, Ipv4Addr};

/// Allowlisted domains for OSV vulnerability lookups.
pub const OSV_APPROVED_DOMAINS: &[&str] = &["api.osv.dev", "osv.dev"];

/// Policy decision for an outbound network target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDecision {
    Allow,
    Block(&'static str),
}

/// Evaluates whether an IP address is permitted under the strict egress policy.
pub fn evaluate_ip(ip: IpAddr) -> EgressDecision {
    match ip {
        IpAddr::V4(ipv4) => {
            // Loopback (127.0.0.0/8)
            if ipv4.is_loopback() {
                return EgressDecision::Block("loopback blocked");
            }
            // Cloud metadata / Link-local (169.254.0.0/16)
            if ipv4.is_link_local() || ipv4 == Ipv4Addr::new(169, 254, 169, 254) {
                return EgressDecision::Block("cloud metadata and link-local blocked");
            }
            // RFC 1918 Private networks
            if ipv4.is_private() {
                return EgressDecision::Block("RFC1918 private network blocked");
            }
            // Broadcast & Unspecified
            if ipv4.is_broadcast() || ipv4.is_unspecified() {
                return EgressDecision::Block("broadcast/unspecified blocked");
            }
            // Documentation / benchmark / reserved
            let octets = ipv4.octets();
            // 0.0.0.0/8 "software scope": never a real remote peer.
            if octets[0] == 0 {
                return EgressDecision::Block("software-scope address blocked");
            }
            // TEST-NET-1/2/3 documentation ranges + RFC 2544 benchmark (198.18.0.0/15)
            // + IETF protocol assignments (192.0.0.0/24) + 6to4 anycast (192.88.99.0/24).
            if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
            {
                return EgressDecision::Block("documentation/reserved range blocked");
            }
            if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
                // 100.64.0.0/10 Carrier-grade NAT
                return EgressDecision::Block("carrier-grade NAT blocked");
            }
            if octets[0] >= 224 {
                return EgressDecision::Block("multicast/reserved blocked");
            }
            EgressDecision::Allow
        }
        IpAddr::V6(ipv6) => {
            if ipv6.is_loopback() {
                return EgressDecision::Block("IPv6 loopback blocked");
            }
            if ipv6.is_unspecified() {
                return EgressDecision::Block("IPv6 unspecified blocked");
            }
            // Check for IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
            if let Some(mapped_v4) = ipv6.to_ipv4_mapped() {
                return evaluate_ip(IpAddr::V4(mapped_v4));
            }
            let segs = ipv6.segments();
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
            if segs[0..6] == [0; 6] {
                return evaluate_ip(IpAddr::V4(Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                )));
            }
            // IPv4-translated IPv6 (::ffff:0:0:0/96, RFC 2765)
            if segs[0..5] == [0, 0, 0, 0, 0xffff] && segs[5] == 0 {
                return evaluate_ip(IpAddr::V4(Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                )));
            }
            // NAT64 (64:ff9b::/96, 64:ff9b:1::/48), 6to4 (2002::/16),
            // Teredo (2001::/32), site-local (fec0::/10), discard (100::/64),
            // benchmark (2001:2::/48).
            if (segs[0] == 0x0064 && segs[1] == 0xff9b)
                || segs[0] == 0x2002
                || (segs[0] == 0x2001 && (segs[1] == 0x0000 || segs[1] == 0x0002))
                || (segs[0] & 0xffc0) == 0xfec0
                || (segs[0] == 0x0100 && segs[1..4] == [0; 3])
            {
                return EgressDecision::Block("IPv6 transition/special-use range blocked");
            }
            // Link-local (fe80::/10): same metadata/neighbor role as IPv4
            // link-local; `to_ipv4_mapped` does not cover it.
            if ipv6.is_unicast_link_local() {
                return EgressDecision::Block("IPv6 link-local blocked");
            }
            // Unique-local (fc00::/7): the IPv6 equivalent of RFC 1918.
            if ipv6.is_unique_local() {
                return EgressDecision::Block("IPv6 unique-local blocked");
            }
            // Multicast (ff00::/8), documentation (2001:db8::/32, 3fff::/20),
            // ORCHID/ORCHIDv2 (2001:10::/28, 2001:20::/28), and SRv6 SID (5f00::/16)
            // ranges are never legitimate OSV destinations.
            if ipv6.is_multicast()
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000)
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010)
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020)
                || segs[0] == 0x5f00
            {
                return EgressDecision::Block("IPv6 multicast/documentation/reserved blocked");
            }
            EgressDecision::Allow
        }
    }
}

/// Parse IPv4 spellings Rust's `FromStr` rejects but kernels and resolvers
/// historically accept: full-range decimal (`2130706433`), full hex
/// (`0x7f000001`), and dotted parts in hex (`0x7f.0.0.1`) or octal
/// (`0177.0.0.1`). Without this, `127.0.0.1` written as `2130706433`
/// would fall through to the hostname path and be blocked only by luck of
/// the allowlist; canonicalizing first gives the precise block reason and
/// keeps the policy correct even if the allowlist ever widens.
fn parse_inet_aton_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || hex.len() > 8 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if part.len() > 1 && part.starts_with('0') {
        if !part.chars().all(|c| ('0'..='7').contains(&c)) {
            return None;
        }
        u32::from_str_radix(part, 8).ok()
    } else {
        if !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<u32>().ok()
    }
}

fn parse_alt_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty() {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut vals = [0u32; 4];
    for (i, part) in parts.iter().enumerate() {
        vals[i] = parse_inet_aton_part(part)?;
    }
    // POSIX inet_aton forms:
    // - `a` (32-bit)
    // - `a.b` (8-bit, 24-bit)
    // - `a.b.c` (8-bit, 8-bit, 16-bit)
    // - `a.b.c.d` (four 8-bit octets)
    let addr = match parts.len() {
        1 => vals[0],
        2 => {
            if vals[0] > 0xff || vals[1] > 0x00ff_ffff {
                return None;
            }
            (vals[0] << 24) | vals[1]
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0x0000_ffff {
                return None;
            }
            (vals[0] << 24) | (vals[1] << 16) | vals[2]
        }
        4 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
                return None;
            }
            (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr))
}

/// Evaluates whether a destination host (hostname or IP string) and port are permitted.
pub fn evaluate_egress_target(host: &str, port: u16) -> EgressDecision {
    // Only HTTPS (443) is permitted; the proxy itself handles DNS resolution.
    if port != 443 {
        return EgressDecision::Block("non-443 port blocked; only HTTPS (443) permitted");
    }

    let host_trimmed = host.trim().to_lowercase();
    // A single trailing dot is a semantically identical FQDN spelling
    // (`api.osv.dev.`); normalize it so allowlist and blocklist agree.
    let host_trimmed = host_trimmed.strip_suffix('.').unwrap_or(&host_trimmed);

    // Check if the host is directly an IP literal
    if let Ok(ip) = host_trimmed.parse::<IpAddr>() {
        let ip_dec = evaluate_ip(ip);
        if ip_dec != EgressDecision::Allow {
            return ip_dec;
        }
        // Direct IP connects to arbitrary external IPs without approved hostname are blocked
        return EgressDecision::Block(
            "direct IP connect not permitted; must match approved OSV domain",
        );
    }
    // Alternative IP spellings (hex/octal/decimal) canonicalize to an address
    // first, so `0x7f.0.0.1` is judged as 127.0.0.1 rather than as a hostname.
    if let Some(alt) = parse_alt_ipv4(host_trimmed) {
        let ip_dec = evaluate_ip(IpAddr::V4(alt));
        if ip_dec != EgressDecision::Allow {
            return ip_dec;
        }
        return EgressDecision::Block(
            "direct IP connect not permitted; must match approved OSV domain",
        );
    }

    // Smuggled authority components: `user@host`, `host:port`, `host/path`,
    // or bracketed literals must never reach the allowlist comparison, where
    // a naive suffix match could be fooled (`evil.com@api.osv.dev` style).
    if host_trimmed.contains(['@', '/', ':', '[', ']'])
        || host_trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return EgressDecision::Block("malformed host: authority smuggling blocked");
    }

    // Exact hostname match against approved OSV allowlist (no wildcard subdomains).
    let is_approved = OSV_APPROVED_DOMAINS.contains(&host_trimmed);

    if is_approved {
        EgressDecision::Allow
    } else {
        EgressDecision::Block("domain not in approved OSV allowlist")
    }
}

/// Validate the operator-configured filtering proxy URL (`OSV_EGRESS_PROXY`).
///
/// Shape-only on purpose: the proxy host is operator infrastructure (a
/// sidecar on an internal network is legitimate), so private addresses are
/// *not* blocked here. What is enforced: `http`/`https` scheme only, a real
/// host, a sane port, no credentials (they would land in execution records
/// and `-e` argv — use proxy IP allowlisting instead), and no control
/// characters or paths that could smuggle a second destination. Returns the
/// normalized `scheme://host[:port]` form.
pub fn validate_osv_proxy_url(raw: &str) -> Result<String, &'static str> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("proxy URL is empty");
    }
    if value.len() > 512 {
        return Err("proxy URL exceeds 512 characters");
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("proxy URL contains control characters or whitespace");
    }
    let parsed = url::Url::parse(value).map_err(|_| "proxy URL is unparseable")?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("proxy scheme must be http or https"),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("proxy URL must not embed credentials");
    }
    let host = parsed.host_str().ok_or("proxy URL has no host")?;
    if host.is_empty() {
        return Err("proxy URL has no host");
    }
    if let Some(port) = parsed.port() {
        if port == 0 {
            return Err("proxy port is invalid");
        }
    }
    // A CONNECT proxy address has no path, query, or fragment. Their
    // presence signals a misconfigured or smuggled value; normalize-away
    // would hide the operator's mistake, so fail closed instead.
    if (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("proxy URL must be scheme://host[:port] with no path");
    }
    let port_part = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    Ok(format!("{}://{host}{port_part}", parsed.scheme()))
}

/// Resolve the mandatory OSV egress proxy. Fails closed: a missing or
/// malformed `OSV_EGRESS_PROXY` means the dependency scanner must not run
/// with unfettered bridge egress, so the caller reports unknown coverage
/// instead of scanning. This reads the same process environment the
/// `config` crate maps onto `Settings::osv_egress_proxy` (prefix-less
/// source), so there is one operator knob, not two.
pub fn resolve_osv_egress_proxy() -> Result<String, AppError> {
    let raw = std::env::var("OSV_EGRESS_PROXY").unwrap_or_default();
    if raw.trim().is_empty() {
        return Err(AppError::Internal(
            "OSV egress proxy is not configured (OSV_EGRESS_PROXY): refusing \
             unfettered bridge egress; dependency coverage is unknown until a \
             filtering proxy is provided"
                .into(),
        ));
    }
    validate_osv_proxy_url(&raw).map_err(|reason| {
        AppError::Internal(format!(
            "OSV egress proxy is misconfigured ({reason}): refusing to run the \
             dependency scanner without a valid filtering proxy"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_approved_destinations_allowed() {
        assert_eq!(
            evaluate_egress_target("api.osv.dev", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress_target("osv.dev", 443),
            EgressDecision::Allow
        );
    }

    #[test]
    fn test_metadata_blocked() {
        assert_eq!(
            evaluate_egress_target("169.254.169.254", 443),
            EgressDecision::Block("cloud metadata and link-local blocked")
        );
    }

    #[test]
    fn test_loopback_blocked() {
        assert_eq!(
            evaluate_egress_target("127.0.0.1", 443),
            EgressDecision::Block("loopback blocked")
        );
        assert_eq!(
            evaluate_egress_target("localhost", 443),
            EgressDecision::Block("domain not in approved OSV allowlist")
        );
    }

    #[test]
    fn test_private_networks_blocked() {
        assert_eq!(
            evaluate_egress_target("10.0.0.1", 443),
            EgressDecision::Block("RFC1918 private network blocked")
        );
        assert_eq!(
            evaluate_egress_target("192.168.1.1", 443),
            EgressDecision::Block("RFC1918 private network blocked")
        );
        assert_eq!(
            evaluate_egress_target("172.16.0.5", 443),
            EgressDecision::Block("RFC1918 private network blocked")
        );
    }

    #[test]
    fn test_arbitrary_domains_blocked() {
        assert_eq!(
            evaluate_egress_target("google.com", 443),
            EgressDecision::Block("domain not in approved OSV allowlist")
        );
        assert_eq!(
            evaluate_egress_target("evil.attacker.com", 443),
            EgressDecision::Block("domain not in approved OSV allowlist")
        );
    }

    #[test]
    fn test_unauthorized_ports_blocked() {
        assert_eq!(
            evaluate_egress_target("api.osv.dev", 80),
            EgressDecision::Block("non-443 port blocked; only HTTPS (443) permitted")
        );
        assert_eq!(
            evaluate_egress_target("api.osv.dev", 22),
            EgressDecision::Block("non-443 port blocked; only HTTPS (443) permitted")
        );
        assert_eq!(
            evaluate_egress_target("api.osv.dev", 53),
            EgressDecision::Block("non-443 port blocked; only HTTPS (443) permitted")
        );
    }

    #[test]
    fn test_ipv4_translated_ipv6_blocked() {
        for addr in [
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:10.0.0.1",
            "::ffff:0:192.168.1.1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                matches!(evaluate_ip(ip), EgressDecision::Block(_)),
                "IPv4-translated IPv6 {addr} must be blocked"
            );
        }
        let public_translated: IpAddr = "::ffff:0:93.184.216.34".parse().unwrap();
        assert_eq!(evaluate_ip(public_translated), EgressDecision::Allow);
        assert!(matches!(
            evaluate_egress_target("::ffff:0:93.184.216.34", 443),
            EgressDecision::Block(_)
        ));
    }

    #[test]
    fn test_inet_aton_short_forms_and_new_ipv6_reserved_ranges_blocked() {
        assert_eq!(parse_alt_ipv4("127.1"), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_alt_ipv4("127.0.1"), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_alt_ipv4("0x7f.1"), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(
            parse_alt_ipv4("169.254.43518"),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(
            parse_alt_ipv4("017700000001"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert!(matches!(
            evaluate_egress_target("127.1", 443),
            EgressDecision::Block("loopback blocked")
        ));
        assert!(matches!(
            evaluate_egress_target("169.254.43518", 443),
            EgressDecision::Block("cloud metadata and link-local blocked")
        ));
        for addr in [
            "3fff::1",
            "3fff:fff::1",
            "2001:10::1",
            "2001:20::1",
            "5f00::1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                matches!(evaluate_ip(ip), EgressDecision::Block(_)),
                "reserved IPv6 {addr} must be blocked"
            );
        }
        // Adjacent non-reserved address stays allowed.
        let allowed_v6: IpAddr = "3fff:1000::1".parse().unwrap();
        assert_eq!(evaluate_ip(allowed_v6), EgressDecision::Allow);
    }
}
