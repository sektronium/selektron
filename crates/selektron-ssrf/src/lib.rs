//! Deterministic IANA special-purpose IPv4/IPv6 classification.
//!
//! ECO-01 (single source): the implementation lives in `netlatch-ip`; this
//! crate is a thin re-export so existing `selektron_ssrf::` paths keep
//! working unchanged. There is no local copy of the classification tables
//! or parsers anymore — a fix in `netlatch-ip` is the fix here.
//!
//! `netlatch-ip` is itself `#![no_std]` with zero dependencies and no heap
//! allocation, so this crate's `#![no_std]` property is preserved. The
//! re-exported API is exactly the former local API (`classify`,
//! `classify_v4`, `classify_v6`, `is_public`, `parse_ip`,
//! `parse_ip_lenient`, `classify_str`, `Cidr`, `parse_cidr`,
//! `classify_cidr`, `is_cidr_public`, `classify_ip_or_cidr`,
//! `classify_ip_or_cidr_lenient`, `IpClass`, `ParseIpError`); the unit
//! tests that used to live here now live once, in `netlatch-ip`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unit tests may use unwrap/expect/panic (production code may not).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub use netlatch_ip::*;

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr};

    /// ECO-01 wiring check: the re-exported classifier is the netlatch-ip
    /// one (loopback is not public, a public address is, and the lenient
    /// parser still recognizes inet_aton forms). The exhaustive tables are
    /// tested once in netlatch-ip, not duplicated here.
    #[test]
    fn eco01_reexport_classifies_via_netlatch_ip() {
        assert_eq!(
            classify(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            IpClass::Loopback
        );
        assert!(is_public(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert_eq!(
            parse_ip_lenient("0x7f.1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
    }
}
