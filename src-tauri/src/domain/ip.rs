//! Clasificacion de direcciones IP y allowlist.
//!
//! Solo se usa para ENRIQUECER y FILTRAR alertas (por ejemplo, un fallo de login
//! desde la LAN pesa menos que uno desde internet). La app no modifica el firewall.

use serde::Serialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IpClass {
    Unspecified,
    Loopback,
    /// RFC 1918, ULA IPv6 y CGNAT (100.64.0.0/10)
    Private,
    LinkLocal,
    Multicast,
    Public,
}

pub fn classify(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let o = ip.octets();
    if ip.is_unspecified() || ip.is_broadcast() {
        IpClass::Unspecified
    } else if ip.is_loopback() {
        IpClass::Loopback
    } else if ip.is_link_local() {
        IpClass::LinkLocal
    } else if ip.is_multicast() {
        IpClass::Multicast
    } else if ip.is_private() || (o[0] == 100 && (64..=127).contains(&o[1])) {
        IpClass::Private
    } else {
        IpClass::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    // Las direcciones IPv4 mapeadas (::ffff:a.b.c.d) se clasifican como su IPv4.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if ip.is_unspecified() {
        IpClass::Unspecified
    } else if ip.is_loopback() {
        IpClass::Loopback
    } else if ip.is_unicast_link_local() {
        IpClass::LinkLocal
    } else if ip.is_multicast() {
        IpClass::Multicast
    } else if ip.is_unique_local() {
        IpClass::Private
    } else {
        IpClass::Public
    }
}

/// Parsea una IP desde texto no confiable. Rechaza todo lo que no sea una IP literal
/// (nada de nombres de host, mascaras, espacios ni sufijos).
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let t = text.trim();
    if t.is_empty() || t == "-" || t.len() > 45 {
        return None;
    }
    // Los eventos de Windows pueden traer zona (`fe80::1%12`): no es una IP portable.
    t.parse::<IpAddr>().ok()
}

/// IPs conocidas y confiables cuyas alertas se silencian.
#[derive(Debug, Default, Clone)]
pub struct Allowlist {
    ips: HashSet<IpAddr>,
}

impl Allowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, ip: IpAddr) -> bool {
        self.ips.insert(normalize(ip))
    }

    pub fn remove(&mut self, ip: IpAddr) -> bool {
        self.ips.remove(&normalize(ip))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.ips.contains(&normalize(ip))
    }

    pub fn len(&self) -> usize {
        self.ips.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
    }
}

/// `::ffff:1.2.3.4` y `1.2.3.4` son la misma maquina.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_ipv4() {
        assert_eq!(classify(ip("0.0.0.0")), IpClass::Unspecified);
        assert_eq!(classify(ip("255.255.255.255")), IpClass::Unspecified);
        assert_eq!(classify(ip("127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify(ip("10.1.2.3")), IpClass::Private);
        assert_eq!(classify(ip("172.16.0.1")), IpClass::Private);
        assert_eq!(classify(ip("172.32.0.1")), IpClass::Public);
        assert_eq!(classify(ip("192.168.1.10")), IpClass::Private);
        assert_eq!(classify(ip("100.64.0.1")), IpClass::Private);
        assert_eq!(classify(ip("100.128.0.1")), IpClass::Public);
        assert_eq!(classify(ip("169.254.10.1")), IpClass::LinkLocal);
        assert_eq!(classify(ip("224.0.0.251")), IpClass::Multicast);
        assert_eq!(classify(ip("8.8.8.8")), IpClass::Public);
    }

    #[test]
    fn classifies_ipv6() {
        assert_eq!(classify(ip("::")), IpClass::Unspecified);
        assert_eq!(classify(ip("::1")), IpClass::Loopback);
        assert_eq!(classify(ip("fe80::1")), IpClass::LinkLocal);
        assert_eq!(classify(ip("fd00::1")), IpClass::Private);
        assert_eq!(classify(ip("ff02::1")), IpClass::Multicast);
        assert_eq!(classify(ip("2001:4860:4860::8888")), IpClass::Public);
    }

    #[test]
    fn mapped_ipv6_is_classified_as_its_ipv4() {
        assert_eq!(classify(ip("::ffff:127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify(ip("::ffff:192.168.0.5")), IpClass::Private);
        assert_eq!(classify(ip("::ffff:8.8.8.8")), IpClass::Public);
    }

    #[test]
    fn parse_ip_accepts_only_literal_ips() {
        assert_eq!(parse_ip(" 203.0.113.7 "), Some(ip("203.0.113.7")));
        assert_eq!(parse_ip("2001:db8::1"), Some(ip("2001:db8::1")));
        assert_eq!(parse_ip("-"), None);
        assert_eq!(parse_ip(""), None);
        assert_eq!(parse_ip("example.com"), None);
        assert_eq!(parse_ip("1.2.3.4/24"), None);
        assert_eq!(parse_ip("1.2.3.4; calc"), None);
        assert_eq!(parse_ip("fe80::1%12"), None);
        assert_eq!(parse_ip(&"1".repeat(100)), None);
    }

    #[test]
    fn allowlist_add_remove_contains() {
        let mut a = Allowlist::new();
        assert!(a.is_empty());
        assert!(a.add(ip("203.0.113.7")));
        assert!(!a.add(ip("203.0.113.7")));
        assert!(a.contains(ip("203.0.113.7")));
        assert_eq!(a.len(), 1);
        assert!(a.remove(ip("203.0.113.7")));
        assert!(!a.contains(ip("203.0.113.7")));
    }

    #[test]
    fn allowlist_treats_mapped_and_plain_ipv4_as_equal() {
        let mut a = Allowlist::new();
        a.add(ip("203.0.113.7"));
        assert!(a.contains(ip("::ffff:203.0.113.7")));
    }
}
