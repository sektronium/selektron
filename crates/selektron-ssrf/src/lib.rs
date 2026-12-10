//! Deterministic IANA special-purpose IPv4/IPv6 classification.
//!
//! `#![no_std]`, zero external dependencies, no heap allocation. All
//! classification is done with `core::net` types and bitwise `u32`/`u128`
//! CIDR masks, following the IANA Special-Purpose Address Registries
//! (RFC 6890) and the specific RFCs listed on each range below.
//!
//! Classification is fail-closed by construction: anything that is not
//! positively identified as public is reported as a specific non-public
//! class, and [`classify_cidr`] reports a CIDR as public only when the
//! *whole* range is public (a range is checked by interval overlap against
//! every non-public range, not by sampling its endpoints).
//!
//! # IPv4 ranges covered
//!
//! | Range | Class | Source |
//! |---|---|---|
//! | `0.0.0.0/32` | Unspecified | RFC 791 |
//! | `0.0.0.0/8` | Reserved | RFC 6890 ("this network") |
//! | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Private | RFC 1918 |
//! | `100.64.0.0/10` | Cgnat | RFC 6598 (shared address space) |
//! | `127.0.0.0/8` | Loopback | RFC 6890 |
//! | `169.254.169.254/32` | Metadata | cloud metadata service (checked before link-local) |
//! | `169.254.0.0/16` | LinkLocal | RFC 3927 |
//! | `192.0.0.0/24` | Reserved | RFC 6890 (IETF protocol assignments) |
//! | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | Documentation | RFC 5737 |
//! | `192.31.196.0/24`, `192.52.193.0/24`, `192.175.48.0/24` | Reserved | RFC 6890 (AS112 / AMT) |
//! | `192.88.99.0/24` | Reserved | RFC 6890 (6to4 relay, deprecated) |
//! | `198.18.0.0/15` | Benchmarking | RFC 2544 |
//! | `224.0.0.0/4` | Multicast | RFC 5771 |
//! | `240.0.0.0/4` | Reserved | RFC 6890 (incl. `255.255.255.255` broadcast) |
//!
//! # IPv6 ranges covered
//!
//! | Range | Class | Source |
//! |---|---|---|
//! | `::1/128` | Loopback | RFC 4291 |
//! | `::/128` | Unspecified | RFC 4291 |
//! | `::/96` | Reserved | RFC 6890 (IPv4-compatible, deprecated) |
//! | `100::/64` | Discard | RFC 6666 |
//! | `2001::/32` | Reserved | RFC 4380 (Teredo) |
//! | `2001:2::/48` | Benchmarking | RFC 5180 |
//! | `2001:10::/28`, `2001:20::/28` | Reserved | RFC 4843 / RFC 7343 (ORCHID) |
//! | `2001::/23` | Reserved | RFC 6890 (IETF special purpose) |
//! | `2001:db8::/32` | Documentation | RFC 3849 |
//! | `3fff::/20` | Documentation | RFC 9637 |
//! | `2002::/16` | Reserved | RFC 3056 (6to4) |
//! | `5f00::/16` | Reserved | RFC 9602 (SRv6 SIDs, non-globally-reachable) |
//! | `64:ff9b:1::/48` | Reserved | RFC 8215 (NAT64 local-use) |
//! | `fc00::/7` | Private | RFC 4193 (unique-local) |
//! | `fe80::/10` | LinkLocal | RFC 4291 |
//! | `fec0::/10` | Reserved | RFC 3879 (deprecated site-local, non-globally-reachable) |
//! | `ff00::/8` | Multicast | RFC 4291 |
//!
//! IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-translated IPv6
//! (`::ffff:0:0:0/96`, RFC 2765 SIIT) and NAT64 well-known (`64:ff9b::/96`,
//! RFC 6052) addresses have the embedded IPv4 address extracted and
//! re-evaluated against *all* IPv4 ranges.

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unit tests may use unwrap/expect/panic (production code may not).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

// Tests run on the std test harness, so `alloc` is available there even
// though the crate itself is `#![no_std]` with no heap use.
#[cfg(test)]
extern crate alloc;

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Classification of a single address (or, for [`classify_cidr`], of a whole
/// range: `Public` only when every address in the range is public).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IpClass {
    /// Globally routable unicast address.
    Public,
    /// RFC 1918 (IPv4) or unique-local ULA (IPv6) private address.
    Private,
    /// Loopback (`127.0.0.0/8`, `::1/128`).
    Loopback,
    /// Link-local (`169.254.0.0/16`, `fe80::/10`).
    LinkLocal,
    /// Multicast (`224.0.0.0/4`, `ff00::/8`).
    Multicast,
    /// CGNAT shared address space (`100.64.0.0/10`, RFC 6598).
    Cgnat,
    /// Cloud instance-metadata service (`169.254.169.254/32` and its
    /// IPv4-mapped / NAT64 embeddings). Checked before [`IpClass::LinkLocal`].
    Metadata,
    /// Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
    /// `203.0.113.0/24`, `2001:db8::/32`).
    Documentation,
    /// Benchmarking ranges (`198.18.0.0/15`, `2001:2::/48`).
    Benchmarking,
    /// Reserved for future use or for IETF protocol assignments
    /// (`0.0.0.0/8`, `192.0.0.0/24`, `240.0.0.0/4`, `2001::/23`, ...).
    Reserved,
    /// The unspecified address (`0.0.0.0`, `::`).
    Unspecified,
    /// Discard prefix (`100::/64`, RFC 6666).
    Discard,
}

impl IpClass {
    /// `true` only for [`IpClass::Public`].
    #[must_use]
    pub fn is_public(self) -> bool {
        matches!(self, IpClass::Public)
    }

    /// Stable lowercase machine name (`"public"`, `"private"`, ...).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            IpClass::Public => "public",
            IpClass::Private => "private",
            IpClass::Loopback => "loopback",
            IpClass::LinkLocal => "link-local",
            IpClass::Multicast => "multicast",
            IpClass::Cgnat => "cgnat",
            IpClass::Metadata => "metadata",
            IpClass::Documentation => "documentation",
            IpClass::Benchmarking => "benchmarking",
            IpClass::Reserved => "reserved",
            IpClass::Unspecified => "unspecified",
            IpClass::Discard => "discard",
        }
    }
}

impl fmt::Display for IpClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned by the `&str` parsers in this crate. Parsing never panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseIpError {
    /// Empty or whitespace-only input.
    EmptyInput,
    /// Not a valid IP address literal.
    InvalidIp,
    /// Not a valid `<ip>/<prefix>` CIDR string.
    InvalidCidr,
    /// Prefix length out of range for the address family (0..=32 for IPv4,
    /// 0..=128 for IPv6), or not a number.
    InvalidPrefix,
}

impl fmt::Display for ParseIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            ParseIpError::EmptyInput => "empty input",
            ParseIpError::InvalidIp => "invalid IP address",
            ParseIpError::InvalidCidr => "invalid CIDR notation",
            ParseIpError::InvalidPrefix => "invalid CIDR prefix length",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for ParseIpError {}

// ---------------------------------------------------------------------------
// Range tables (first match wins; more-specific ranges precede the broader
// ranges that contain them).
// ---------------------------------------------------------------------------

/// Build an IPv4 `(first, last)` inclusive range from a base address and a
/// prefix length.
const fn v4net(a: u8, b: u8, c: u8, d: u8, prefix: u32) -> (u32, u32) {
    let base: u32 = ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32);
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let first = base & mask;
    (first, first | !mask)
}

/// Build an IPv6 `(first, last)` inclusive range from eight 16-bit groups
/// and a prefix length.
const fn v6net(g: [u16; 8], prefix: u32) -> (u128, u128) {
    let mut base: u128 = 0;
    let mut i = 0;
    while i < 8 {
        base = (base << 16) | (g[i] as u128);
        i += 1;
    }
    let mask: u128 = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    let first = base & mask;
    (first, first | !mask)
}

/// Non-public IPv4 intervals, most-specific first.
const V4_NONPUBLIC: &[(u32, u32, IpClass)] = &[
    (
        v4net(0, 0, 0, 0, 32).0,
        v4net(0, 0, 0, 0, 32).1,
        IpClass::Unspecified,
    ),
    (
        v4net(0, 0, 0, 0, 8).0,
        v4net(0, 0, 0, 0, 8).1,
        IpClass::Reserved,
    ),
    (
        v4net(10, 0, 0, 0, 8).0,
        v4net(10, 0, 0, 0, 8).1,
        IpClass::Private,
    ),
    (
        v4net(100, 64, 0, 0, 10).0,
        v4net(100, 64, 0, 0, 10).1,
        IpClass::Cgnat,
    ),
    (
        v4net(127, 0, 0, 0, 8).0,
        v4net(127, 0, 0, 0, 8).1,
        IpClass::Loopback,
    ),
    (
        v4net(169, 254, 169, 254, 32).0,
        v4net(169, 254, 169, 254, 32).1,
        IpClass::Metadata,
    ),
    (
        v4net(169, 254, 0, 0, 16).0,
        v4net(169, 254, 0, 0, 16).1,
        IpClass::LinkLocal,
    ),
    (
        v4net(172, 16, 0, 0, 12).0,
        v4net(172, 16, 0, 0, 12).1,
        IpClass::Private,
    ),
    (
        v4net(192, 0, 0, 0, 24).0,
        v4net(192, 0, 0, 0, 24).1,
        IpClass::Reserved,
    ),
    (
        v4net(192, 0, 2, 0, 24).0,
        v4net(192, 0, 2, 0, 24).1,
        IpClass::Documentation,
    ),
    (
        v4net(192, 31, 196, 0, 24).0,
        v4net(192, 31, 196, 0, 24).1,
        IpClass::Reserved,
    ),
    (
        v4net(192, 52, 193, 0, 24).0,
        v4net(192, 52, 193, 0, 24).1,
        IpClass::Reserved,
    ),
    (
        v4net(192, 88, 99, 0, 24).0,
        v4net(192, 88, 99, 0, 24).1,
        IpClass::Reserved,
    ),
    (
        v4net(192, 168, 0, 0, 16).0,
        v4net(192, 168, 0, 0, 16).1,
        IpClass::Private,
    ),
    (
        v4net(192, 175, 48, 0, 24).0,
        v4net(192, 175, 48, 0, 24).1,
        IpClass::Reserved,
    ),
    (
        v4net(198, 18, 0, 0, 15).0,
        v4net(198, 18, 0, 0, 15).1,
        IpClass::Benchmarking,
    ),
    (
        v4net(198, 51, 100, 0, 24).0,
        v4net(198, 51, 100, 0, 24).1,
        IpClass::Documentation,
    ),
    (
        v4net(203, 0, 113, 0, 24).0,
        v4net(203, 0, 113, 0, 24).1,
        IpClass::Documentation,
    ),
    (
        v4net(224, 0, 0, 0, 4).0,
        v4net(224, 0, 0, 0, 4).1,
        IpClass::Multicast,
    ),
    (
        v4net(240, 0, 0, 0, 4).0,
        v4net(240, 0, 0, 0, 4).1,
        IpClass::Reserved,
    ),
];

/// Non-public native IPv6 intervals, most-specific first. IPv4-mapped and
/// NAT64 embeddings are *not* listed here; they are expanded from
/// [`V4_NONPUBLIC`] at check time (see [`classify_v6`] and
/// [`v6_range_blocking_class`]).
const V6_NONPUBLIC: &[(u128, u128, IpClass)] = &[
    (
        v6net([0, 0, 0, 0, 0, 0, 0, 1], 128).0,
        v6net([0, 0, 0, 0, 0, 0, 0, 1], 128).1,
        IpClass::Loopback,
    ),
    (
        v6net([0, 0, 0, 0, 0, 0, 0, 0], 128).0,
        v6net([0, 0, 0, 0, 0, 0, 0, 0], 128).1,
        IpClass::Unspecified,
    ),
    (
        v6net([0, 0, 0, 0, 0, 0, 0, 0], 96).0,
        v6net([0, 0, 0, 0, 0, 0, 0, 0], 96).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x0100, 0, 0, 0, 0, 0, 0, 0], 64).0,
        v6net([0x0100, 0, 0, 0, 0, 0, 0, 0], 64).1,
        IpClass::Discard,
    ),
    (
        v6net([0x2001, 0, 0, 0, 0, 0, 0, 0], 32).0,
        v6net([0x2001, 0, 0, 0, 0, 0, 0, 0], 32).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x2001, 2, 0, 0, 0, 0, 0, 0], 48).0,
        v6net([0x2001, 2, 0, 0, 0, 0, 0, 0], 48).1,
        IpClass::Benchmarking,
    ),
    (
        v6net([0x2001, 0x0010, 0, 0, 0, 0, 0, 0], 28).0,
        v6net([0x2001, 0x0010, 0, 0, 0, 0, 0, 0], 28).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x2001, 0x0020, 0, 0, 0, 0, 0, 0], 28).0,
        v6net([0x2001, 0x0020, 0, 0, 0, 0, 0, 0], 28).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x2001, 0, 0, 0, 0, 0, 0, 0], 23).0,
        v6net([0x2001, 0, 0, 0, 0, 0, 0, 0], 23).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32).0,
        v6net([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32).1,
        IpClass::Documentation,
    ),
    (
        v6net([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20).0,
        v6net([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20).1,
        IpClass::Documentation,
    ),
    (
        v6net([0x2002, 0, 0, 0, 0, 0, 0, 0], 16).0,
        v6net([0x2002, 0, 0, 0, 0, 0, 0, 0], 16).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16).0,
        v6net([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16).1,
        IpClass::Reserved,
    ),
    (
        v6net([0x0064, 0xff9b, 1, 0, 0, 0, 0, 0], 48).0,
        v6net([0x0064, 0xff9b, 1, 0, 0, 0, 0, 0], 48).1,
        IpClass::Reserved,
    ),
    (
        v6net([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7).0,
        v6net([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7).1,
        IpClass::Private,
    ),
    (
        v6net([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10).0,
        v6net([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10).1,
        IpClass::LinkLocal,
    ),
    (
        v6net([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10).0,
        v6net([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10).1,
        IpClass::Reserved,
    ),
    (
        v6net([0xff00, 0, 0, 0, 0, 0, 0, 0], 8).0,
        v6net([0xff00, 0, 0, 0, 0, 0, 0, 0], 8).1,
        IpClass::Multicast,
    ),
];

/// `::ffff:0:0/96` base as `u128`: embedded IPv4 occupies the low 32 bits.
const MAPPED_BASE: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;
/// `::ffff:0:0:0/96` (IPv4-translated, RFC 2765 SIIT) base as `u128`:
/// embedded IPv4 occupies the low 32 bits.
const TRANSLATED_BASE: u128 = 0x0000_0000_0000_0000_ffff_0000_0000_0000;
/// `64:ff9b::/96` (NAT64 well-known prefix, RFC 6052) base as `u128`.
const NAT64_BASE: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

/// Compile-time O(1) dispatch table keyed by IPv4 first octet (V13-PERF),
/// derived directly from [`V4_NONPUBLIC`] so it can never drift:
/// - `0` => entire `/8` is `IpClass::Public` (215/256 blocks)
/// - `1` => entire `/8` is `IpClass::Private` (`10/8`)
/// - `2` => entire `/8` is `IpClass::Loopback` (`127/8`)
/// - `3` => entire `/8` is `IpClass::Multicast` (`224..=239`)
/// - `4` => entire `/8` is `IpClass::Reserved` (`240..=255`)
/// - `255` => mixed `/8` (`0, 100, 169, 172, 192, 198, 203`), check `V4_NONPUBLIC`.
const V4_FIRST_OCTET_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut oct = 0usize;
    while oct < 256 {
        let lo = (oct as u32) << 24;
        let hi = lo | 0x00ff_ffff;
        let mut idx = 0usize;
        let mut any_overlap = false;
        let mut full_cover: Option<IpClass> = None;
        let mut sub_override = false;
        while idx < V4_NONPUBLIC.len() {
            let (first, last, class) = V4_NONPUBLIC[idx];
            if first <= hi && last >= lo {
                any_overlap = true;
                if first <= lo && last >= hi {
                    if full_cover.is_none() && !sub_override {
                        full_cover = Some(class);
                    }
                } else {
                    sub_override = true;
                }
            }
            idx += 1;
        }
        t[oct] = if !any_overlap {
            0
        } else if !sub_override {
            match full_cover {
                Some(IpClass::Private) => 1,
                Some(IpClass::Loopback) => 2,
                Some(IpClass::Multicast) => 3,
                Some(IpClass::Reserved) => 4,
                _ => 255,
            }
        } else {
            255
        };
        oct += 1;
    }
    t
};

#[inline]
fn v4_class(value: u32) -> IpClass {
    match V4_FIRST_OCTET_LUT[(value >> 24) as usize] {
        0 => IpClass::Public,
        1 => IpClass::Private,
        2 => IpClass::Loopback,
        3 => IpClass::Multicast,
        4 => IpClass::Reserved,
        _ => {
            for (first, last, class) in V4_NONPUBLIC {
                if value >= *first && value <= *last {
                    return *class;
                }
            }
            IpClass::Public
        }
    }
}

/// Classify an IPv4 address.
#[must_use]
pub fn classify_v4(addr: &Ipv4Addr) -> IpClass {
    v4_class(u32::from(*addr))
}

/// Classify an IPv6 address. IPv4-mapped (`::ffff:0:0/96`),
/// IPv4-translated (`::ffff:0:0:0/96`, RFC 2765 SIIT) and NAT64
/// well-known (`64:ff9b::/96`) addresses have the embedded IPv4 address
/// extracted and re-evaluated against all IPv4 ranges.
#[must_use]
pub fn classify_v6(addr: &Ipv6Addr) -> IpClass {
    if let Some(v4) = addr.to_ipv4_mapped() {
        return classify_v4(&v4);
    }
    let octets = addr.octets();
    if octets[..12] == [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        return classify_v4(&embedded);
    }
    // IPv4-translated form ::ffff:0:<v4> (RFC 2765 SIIT). Distinct from
    // mapped: group 5 is 0xffff and group 6 is 0x0000 (mapped has group 5
    // 0x0000 and group 6 0xffff). Without this, ::ffff:0:7f00:1 would read
    // as public while embedding loopback 127.0.0.1.
    if octets[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0] {
        let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        return classify_v4(&embedded);
    }
    let value = u128::from(*addr);
    for (first, last, class) in V6_NONPUBLIC {
        if value >= *first && value <= *last {
            return *class;
        }
    }
    IpClass::Public
}

/// Classify any IP address.
#[must_use]
pub fn classify(addr: &IpAddr) -> IpClass {
    match addr {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// `true` iff the address is globally routable ([`IpClass::Public`]).
#[must_use]
pub fn is_public(addr: &IpAddr) -> bool {
    classify(addr).is_public()
}

// ---------------------------------------------------------------------------
// String parsing (never panicking).
// ---------------------------------------------------------------------------

/// Parse an IP address literal in standard notation (`"127.0.0.1"`,
/// `"::1"`). No whitespace trimming: surrounding whitespace is invalid.
pub fn parse_ip(input: &str) -> Result<IpAddr, ParseIpError> {
    if input.trim().is_empty() {
        return Err(ParseIpError::EmptyInput);
    }
    input.parse::<IpAddr>().map_err(|_| ParseIpError::InvalidIp)
}

/// Parse an IP literal, also accepting POSIX/BSD `inet_aton` alternate IPv4
/// forms of 1 to 4 dot-separated parts (`"127.1"`, `"127.0.1"`, `"0x7f.1"`,
/// `"0177.1"`, `"017700000001"`, `"2130706433"`, `"0x7f.0.0.1"`,
/// `"0177.0.0.1"`). Standard notation is tried first. Returns `None` for
/// DNS names and anything unparsable.
#[must_use]
pub fn parse_ip_lenient(input: &str) -> Option<IpAddr> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 45 {
        return None;
    }
    // V11-PERF: every valid IPv4 / inet_aton literal starts with an ASCII digit
    // (`0..=9`), and every valid IPv6 literal contains `:`. Ordinary DNS
    // hostnames (`example.com`, `api.github.com`) fail in ~2 ns without
    // invoking `IpAddr::from_str` or `split('.')`.
    if !bytes[0].is_ascii_digit() && !bytes.contains(&b':') {
        return None;
    }
    if let Ok(addr) = input.parse::<IpAddr>() {
        return Some(addr);
    }
    let mut parts = [""; 4];
    let mut count = 0;
    for part in input.split('.') {
        if count >= 4 || part.is_empty() {
            return None;
        }
        parts[count] = part;
        count += 1;
    }
    match count {
        1 => {
            let value = parse_inet_aton_part(parts[0])?;
            Some(IpAddr::V4(Ipv4Addr::from(value)))
        }
        2 => {
            let a = parse_inet_aton_part(parts[0])?;
            let b = parse_inet_aton_part(parts[1])?;
            if a > 0xff || b > 0x00ff_ffff {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::from((a << 24) | b)))
        }
        3 => {
            let a = parse_inet_aton_part(parts[0])?;
            let b = parse_inet_aton_part(parts[1])?;
            let c = parse_inet_aton_part(parts[2])?;
            if a > 0xff || b > 0xff || c > 0xffff {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::from((a << 24) | (b << 16) | c)))
        }
        4 => {
            let mut octets = [0u8; 4];
            for (i, part) in parts.iter().enumerate() {
                let value = parse_inet_aton_part(part)?;
                if value > 0xff {
                    return None;
                }
                octets[i] = value as u8;
            }
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        _ => None,
    }
}

/// Parse one `inet_aton` numeric component in decimal, `0x`/`0X` hex, or
/// leading-`0` octal. Leading `+`/`-` and whitespace are rejected; invalid
/// octal digits (`8`/`9`) fail closed.
fn parse_inet_aton_part(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        // W1-HIGH-3: per WHATWG IPv4 number parser, bare `0x`/`0X` evaluates to 0.
        if hex.is_empty() {
            return Some(0);
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        if !s.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        u32::from_str_radix(s, 8).ok()
    } else {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    }
}

/// Classify an IP address given as a string (standard notation only; see
/// [`parse_ip_lenient`] for alternate IPv4 forms).
pub fn classify_str(input: &str) -> Result<IpClass, ParseIpError> {
    parse_ip(input).map(|addr| classify(&addr))
}

// ---------------------------------------------------------------------------
// CIDRs. A CIDR is public only if the WHOLE range is public (fail-closed).
// ---------------------------------------------------------------------------

/// An IP range in CIDR notation (`"10.0.0.0/8"`, `"2001:db8::/32"`).
/// The stored address need not be the network address; the range is always
/// derived by masking with the prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    /// Build a CIDR from an address and a prefix length. The prefix must be
    /// `<= 32` for IPv4 and `<= 128` for IPv6.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, ParseIpError> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(ParseIpError::InvalidPrefix);
        }
        Ok(Cidr { addr, prefix_len })
    }

    /// The address as given (not necessarily the network address).
    #[must_use]
    pub fn address(self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    #[must_use]
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// First address of the range (network address).
    #[must_use]
    pub fn network(self) -> IpAddr {
        self.first()
    }

    /// First address of the range.
    #[must_use]
    pub fn first(self) -> IpAddr {
        match self.addr {
            IpAddr::V4(v4) => {
                let mask = v4_mask(self.prefix_len);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = v6_mask(self.prefix_len);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }

    /// Last address of the range (broadcast address).
    #[must_use]
    pub fn last(self) -> IpAddr {
        match self.addr {
            IpAddr::V4(v4) => {
                let mask = v4_mask(self.prefix_len);
                IpAddr::V4(Ipv4Addr::from((u32::from(v4) & mask) | !mask))
            }
            IpAddr::V6(v6) => {
                let mask = v6_mask(self.prefix_len);
                IpAddr::V6(Ipv6Addr::from((u128::from(v6) & mask) | !mask))
            }
        }
    }

    /// `true` iff `addr` (same address family) lies inside this range.
    #[must_use]
    pub fn contains(self, addr: &IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(base), IpAddr::V4(v4)) => {
                let mask = v4_mask(self.prefix_len);
                let first = u32::from(base) & mask;
                let value = u32::from(*v4);
                value >= first && value <= (first | !mask)
            }
            (IpAddr::V6(base), IpAddr::V6(v6)) => {
                let mask = v6_mask(self.prefix_len);
                let first = u128::from(base) & mask;
                let value = u128::from(*v6);
                value >= first && value <= (first | !mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Parse a CIDR string (`"10.0.0.0/8"`, `"2001:db8::/32"`). Strict: exactly
/// one `/`, a standard-notation IP address, and a decimal prefix length in
/// range for the family.
pub fn parse_cidr(input: &str) -> Result<Cidr, ParseIpError> {
    if input.trim().is_empty() {
        return Err(ParseIpError::EmptyInput);
    }
    let (addr_s, prefix_s) = input.split_once('/').ok_or(ParseIpError::InvalidCidr)?;
    if prefix_s.contains('/') || addr_s.is_empty() || prefix_s.is_empty() {
        return Err(ParseIpError::InvalidCidr);
    }
    if !prefix_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseIpError::InvalidPrefix);
    }
    let prefix_len: u8 = prefix_s.parse().map_err(|_| ParseIpError::InvalidPrefix)?;
    let addr = parse_ip(addr_s).map_err(|_| ParseIpError::InvalidCidr)?;
    Cidr::new(addr, prefix_len)
}

/// Overlap test for inclusive intervals.
fn overlaps(first: u128, last: u128, range_first: u128, range_last: u128) -> bool {
    first <= range_last && range_first <= last
}

/// For an IPv4 range, return the class of the lowest non-public address in
/// it, or `Public` when the whole range is public. The blocking class is
/// computed by classifying that lowest address with the single-address
/// classifier, so a narrow range (e.g. `169.254.169.254/32`) keeps its
/// specific class instead of inheriting the broader range that contains it.
fn v4_range_blocking_class(first: u32, last: u32) -> IpClass {
    let mut lowest: Option<u32> = None;
    for (r_first, r_last, _) in V4_NONPUBLIC {
        if overlaps(
            u128::from(first),
            u128::from(last),
            u128::from(*r_first),
            u128::from(*r_last),
        ) {
            let candidate = first.max(*r_first);
            if lowest.is_none_or(|best| candidate < best) {
                lowest = Some(candidate);
            }
        }
    }
    match lowest {
        Some(addr) => classify_v4(&Ipv4Addr::from(addr)),
        None => IpClass::Public,
    }
}

/// For an IPv6 range, return the class of the first (lowest) non-public
/// address in it, or `Public` when the whole range is public. Native IPv6
/// intervals are checked, plus the IPv4 intervals expanded into the
/// IPv4-mapped, IPv4-translated and NAT64 spaces (so a range spanning
/// those embeddings is judged by the embedded IPv4 class).
/// For an IPv6 range, return the class of the lowest non-public address in
/// it, or `Public` when the whole range is public (same lowest-address
/// rule as [`v4_range_blocking_class`]). Native IPv6 intervals are
/// checked, plus the IPv4 intervals expanded into the IPv4-mapped,
/// IPv4-translated and NAT64 spaces (so a range spanning those embeddings
/// is judged by the embedded IPv4 class).
fn v6_range_blocking_class(first: u128, last: u128) -> IpClass {
    let mut lowest: Option<u128> = None;
    let consider = |r_first: u128, r_last: u128, lowest: &mut Option<u128>| {
        if overlaps(first, last, r_first, r_last) {
            let candidate = first.max(r_first);
            if lowest.is_none_or(|best| candidate < best) {
                *lowest = Some(candidate);
            }
        }
    };
    for (r_first, r_last, _) in V6_NONPUBLIC {
        consider(*r_first, *r_last, &mut lowest);
    }
    for (r_first, r_last, _) in V4_NONPUBLIC {
        // IPv4-mapped expansion ::ffff:<v4>.
        consider(
            MAPPED_BASE | u128::from(*r_first),
            MAPPED_BASE | u128::from(*r_last),
            &mut lowest,
        );
        // NAT64 well-known expansion 64:ff9b::<v4>.
        consider(
            NAT64_BASE | u128::from(*r_first),
            NAT64_BASE | u128::from(*r_last),
            &mut lowest,
        );
        // IPv4-translated expansion ::ffff:0:<v4> (RFC 2765 SIIT).
        consider(
            TRANSLATED_BASE | u128::from(*r_first),
            TRANSLATED_BASE | u128::from(*r_last),
            &mut lowest,
        );
    }
    match lowest {
        Some(addr) => classify_v6(&Ipv6Addr::from(addr)),
        None => IpClass::Public,
    }
}

/// Classify a CIDR range, fail-closed: returns [`IpClass::Public`] only when
/// every address in the range is public. Otherwise returns the class of the
/// lowest non-public address in the range (the blocking class).
#[must_use]
pub fn classify_cidr(cidr: &Cidr) -> IpClass {
    match cidr.addr {
        IpAddr::V4(v4) => {
            let mask = v4_mask(cidr.prefix_len);
            let first = u32::from(v4) & mask;
            v4_range_blocking_class(first, first | !mask)
        }
        IpAddr::V6(v6) => {
            let mask = v6_mask(cidr.prefix_len);
            let first = u128::from(v6) & mask;
            v6_range_blocking_class(first, first | !mask)
        }
    }
}

/// `true` iff every address in the CIDR range is public.
#[must_use]
pub fn is_cidr_public(cidr: &Cidr) -> bool {
    classify_cidr(cidr).is_public()
}

/// Classify a string holding either a single IP address or a CIDR
/// (`"8.8.8.8"`, `"10.0.0.0/8"`). Presence of `/` selects CIDR parsing.
pub fn classify_ip_or_cidr(input: &str) -> Result<IpClass, ParseIpError> {
    if input.contains('/') {
        parse_cidr(input).map(|cidr| classify_cidr(&cidr))
    } else {
        classify_str(input)
    }
}

/// Classify a string holding either a single IP address (including lenient
/// `inet_aton` IPv4 forms such as `"127.1"`, `"0x7f.1"`, `"017700000001"`)
/// or a CIDR (`"10.0.0.0/8"`).
pub fn classify_ip_or_cidr_lenient(input: &str) -> Result<IpClass, ParseIpError> {
    if input.trim().is_empty() {
        return Err(ParseIpError::EmptyInput);
    }
    if input.contains('/') {
        parse_cidr(input).map(|cidr| classify_cidr(&cidr))
    } else {
        parse_ip_lenient(input)
            .map(|ip| classify(&ip))
            .ok_or(ParseIpError::InvalidIp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    #[test]
    fn rfc1918_is_private() {
        assert_eq!(classify(&v4("10.0.0.1")), IpClass::Private);
        assert_eq!(classify(&v4("172.16.0.1")), IpClass::Private);
        assert_eq!(classify(&v4("172.31.255.255")), IpClass::Private);
        assert_eq!(classify(&v4("192.168.1.1")), IpClass::Private);
        assert_eq!(classify(&v4("172.15.255.255")), IpClass::Public);
        assert_eq!(classify(&v4("172.32.0.1")), IpClass::Public);
    }

    #[test]
    fn loopback_linklocal_metadata() {
        assert_eq!(classify(&v4("127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify(&v4("127.255.255.255")), IpClass::Loopback);
        assert_eq!(classify(&v6("::1")), IpClass::Loopback);
        assert_eq!(classify(&v4("169.254.1.1")), IpClass::LinkLocal);
        assert_eq!(classify(&v6("fe80::1")), IpClass::LinkLocal);
        assert_eq!(classify(&v6("febf::1")), IpClass::LinkLocal);
        // D-1: fec0::/10 (RFC 3879 deprecated site-local) is non-public per IANA.
        assert_eq!(classify(&v6("fec0::1")), IpClass::Reserved);
        // Metadata is checked before link-local.
        assert_eq!(classify(&v4("169.254.169.254")), IpClass::Metadata);
        assert_eq!(classify(&v4("169.254.169.253")), IpClass::LinkLocal);
    }

    #[test]
    fn cgnat_boundaries() {
        assert_eq!(classify(&v4("100.64.0.0")), IpClass::Cgnat);
        assert_eq!(classify(&v4("100.127.255.255")), IpClass::Cgnat);
        assert_eq!(classify(&v4("100.63.255.255")), IpClass::Public);
        assert_eq!(classify(&v4("100.128.0.0")), IpClass::Public);
    }

    #[test]
    fn multicast_etc() {
        assert_eq!(classify(&v4("224.0.0.1")), IpClass::Multicast);
        assert_eq!(classify(&v4("239.255.255.255")), IpClass::Multicast);
        assert_eq!(classify(&v6("ff02::1")), IpClass::Multicast);
        assert_eq!(classify(&v4("240.0.0.1")), IpClass::Reserved);
        assert_eq!(classify(&v4("255.255.255.255")), IpClass::Reserved);
        assert_eq!(classify(&v4("0.0.0.0")), IpClass::Unspecified);
        assert_eq!(classify(&v4("0.1.2.3")), IpClass::Reserved);
        assert_eq!(classify(&v6("::")), IpClass::Unspecified);
        assert_eq!(classify(&v6("100::1")), IpClass::Discard);
        assert_eq!(classify(&v6("100::ffff")), IpClass::Discard);
        assert_eq!(classify(&v6("101::1")), IpClass::Public);
    }

    #[test]
    fn documentation_and_benchmarking() {
        assert_eq!(classify(&v4("192.0.2.1")), IpClass::Documentation);
        assert_eq!(classify(&v4("198.51.100.1")), IpClass::Documentation);
        assert_eq!(classify(&v4("203.0.113.1")), IpClass::Documentation);
        assert_eq!(classify(&v6("2001:db8::1")), IpClass::Documentation);
        assert_eq!(classify(&v6("3fff::1")), IpClass::Documentation);
        assert_eq!(classify(&v6("3fff:fff::1")), IpClass::Documentation);
        assert_eq!(classify(&v6("4000::1")), IpClass::Public);
        assert_eq!(
            classify_cidr(&parse_cidr("3fff::/20").unwrap()),
            IpClass::Documentation
        );
        assert_eq!(classify(&v4("198.18.0.1")), IpClass::Benchmarking);
        assert_eq!(classify(&v4("198.19.255.255")), IpClass::Benchmarking);
        assert_eq!(classify(&v4("198.20.0.1")), IpClass::Public);
        assert_eq!(classify(&v6("2001:2::1")), IpClass::Benchmarking);
    }

    #[test]
    fn reserved_v4_v6() {
        assert_eq!(classify(&v4("192.0.0.170")), IpClass::Reserved);
        assert_eq!(classify(&v4("192.0.0.171")), IpClass::Reserved);
        assert_eq!(classify(&v4("192.31.196.1")), IpClass::Reserved);
        assert_eq!(classify(&v4("192.88.99.1")), IpClass::Reserved);
        assert_eq!(classify(&v4("192.175.48.1")), IpClass::Reserved);
        assert_eq!(classify(&v6("2001::1")), IpClass::Reserved); // Teredo
        assert_eq!(classify(&v6("2001:10::1")), IpClass::Reserved); // ORCHID
        assert_eq!(classify(&v6("2001:20::1")), IpClass::Reserved); // ORCHIDv2
        assert_eq!(classify(&v6("2001:1::1")), IpClass::Reserved); // IETF /23 remainder
        assert_eq!(classify(&v6("2002::1")), IpClass::Reserved); // 6to4
        assert_eq!(classify(&v6("::192.0.2.1")), IpClass::Reserved); // ::/96 deprecated
    }

    #[test]
    fn ula_is_private() {
        assert_eq!(classify(&v6("fc00::1")), IpClass::Private);
        assert_eq!(classify(&v6("fdff::1")), IpClass::Private);
        assert_eq!(classify(&v6("fbff::1")), IpClass::Public);
    }

    #[test]
    fn mapped_and_nat64_reevaluate() {
        assert_eq!(classify(&v6("::ffff:10.0.0.1")), IpClass::Private);
        assert_eq!(classify(&v6("::ffff:127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify(&v6("::ffff:169.254.169.254")), IpClass::Metadata);
        assert_eq!(classify(&v6("::ffff:8.8.8.8")), IpClass::Public);
        assert_eq!(classify(&v6("::ffff:100.64.0.1")), IpClass::Cgnat);
        assert_eq!(classify(&v6("64:ff9b::a9fe:a9fe")), IpClass::Metadata);
        assert_eq!(classify(&v6("64:ff9b::808:808")), IpClass::Public);
        assert_eq!(classify(&v6("64:ff9b::c000:200")), IpClass::Documentation);
        assert_eq!(classify(&v6("64:ff9b::a00:1")), IpClass::Private);
        assert_eq!(classify(&v6("64:ff9b:1::1")), IpClass::Reserved); // NAT64 local-use /48
    }

    #[test]
    fn translated_reevaluates() {
        // IPv4-translated form ::ffff:0:<v4> (RFC 2765 SIIT): the embedded
        // IPv4 is extracted and re-evaluated, exactly like mapped/NAT64.
        // ::ffff:0:7f00:1 embeds 127.0.0.1 — it must NOT read as public.
        assert_eq!(classify(&v6("::ffff:0:7f00:1")), IpClass::Loopback);
        assert_eq!(classify(&v6("::ffff:0:808:808")), IpClass::Public);
        assert_eq!(classify(&v6("::ffff:0:a9fe:a9fe")), IpClass::Metadata);
        assert_eq!(classify(&v6("::ffff:0:c000:200")), IpClass::Documentation);
        assert_eq!(classify(&v6("::ffff:0:a00:1")), IpClass::Private);
        // CIDR: the whole translated /96 embeds every IPv4, so it is not
        // public; a /112 over the loopback embedding is loopback.
        assert!(!is_cidr_public(&parse_cidr("::ffff:0:0:0/96").unwrap()));
        assert_eq!(
            classify_cidr(&parse_cidr("::ffff:0:7f00:0/112").unwrap()),
            IpClass::Loopback
        );
    }

    #[test]
    fn public_addresses() {
        assert!(is_public(&v4("8.8.8.8")));
        assert!(is_public(&v4("1.1.1.1")));
        assert!(is_public(&v6("2606:4700:4700::1111")));
        assert!(!is_public(&v4("10.0.0.1")));
        assert_eq!(IpClass::Public.as_str(), "public");
        assert_eq!(format!("{}", IpClass::Metadata), "metadata");
    }

    #[test]
    fn parse_errors_never_panic() {
        assert_eq!(parse_ip(""), Err(ParseIpError::EmptyInput));
        assert_eq!(parse_ip("   "), Err(ParseIpError::EmptyInput));
        assert_eq!(parse_ip("not-an-ip"), Err(ParseIpError::InvalidIp));
        assert_eq!(parse_ip(" 127.0.0.1"), Err(ParseIpError::InvalidIp));
        assert_eq!(parse_ip("127.0.0.1 "), Err(ParseIpError::InvalidIp));
        assert_eq!(parse_ip("999.0.0.1"), Err(ParseIpError::InvalidIp));
        assert_eq!(parse_ip("::ffff:999.0.0.1"), Err(ParseIpError::InvalidIp));
        assert_eq!(classify_str("8.8.8.8"), Ok(IpClass::Public));
    }

    #[test]
    fn lenient_ipv4_forms() {
        assert_eq!(parse_ip_lenient("0x7f.0.0.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("2130706433"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("0x7f000001"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("0177.0.0.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("127.0.0.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("127.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("127.0.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("0x7f.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("0177.1"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("017700000001"), Some(v4("127.0.0.1")));
        assert_eq!(parse_ip_lenient("1.2.3"), Some(v4("1.2.0.3")));
        assert_eq!(parse_ip_lenient("example.com"), None);
        assert_eq!(parse_ip_lenient(""), None);
        assert_eq!(parse_ip_lenient("1.2.3.4.5"), None);
        assert_eq!(parse_ip_lenient("127.0.0.1."), None);
        assert_eq!(parse_ip_lenient("256.0.0.1"), None);
        assert_eq!(parse_ip_lenient("0x100.0.0.1"), None);
        assert_eq!(parse_ip_lenient("0x100000000"), None);
        assert_eq!(parse_ip_lenient("08.0.0.1"), None);
        assert_eq!(parse_ip_lenient("127.65536.1"), None);
        assert_eq!(parse_ip_lenient("127.0.65536"), None);
        assert_eq!(parse_ip_lenient("127.16777216"), None);
    }

    #[test]
    fn srv6_and_sitelocal_and_lenient_classify_regression() {
        assert_eq!(classify(&v6("5f00::1")), IpClass::Reserved);
        assert_eq!(classify(&v6("5eff:ffff::1")), IpClass::Public);
        assert_eq!(classify(&v6("6000::1")), IpClass::Public);
        assert_eq!(
            classify_cidr(&parse_cidr("5f00::/16").unwrap()),
            IpClass::Reserved
        );
        assert_eq!(
            classify_cidr(&parse_cidr("fec0::/10").unwrap()),
            IpClass::Reserved
        );
        assert_eq!(classify_ip_or_cidr_lenient("127.1"), Ok(IpClass::Loopback));
        assert_eq!(classify_ip_or_cidr_lenient("0x7f.1"), Ok(IpClass::Loopback));
        assert_eq!(
            classify_ip_or_cidr_lenient("017700000001"),
            Ok(IpClass::Loopback)
        );
        assert_eq!(classify_ip_or_cidr_lenient("8.8.8.8"), Ok(IpClass::Public));
        assert_eq!(
            classify_ip_or_cidr_lenient("10.0.0.0/8"),
            Ok(IpClass::Private)
        );
        assert_eq!(
            classify_ip_or_cidr_lenient("not-an-ip"),
            Err(ParseIpError::InvalidIp)
        );
    }

    #[test]
    fn cidr_whole_range_public_only() {
        // Endpoint sampling would wrongly call 172.0.0.0/8 public (both ends
        // are public); interval overlap correctly finds 172.16.0.0/12 inside.
        let spanning = parse_cidr("172.0.0.0/8").unwrap();
        assert_eq!(classify_cidr(&spanning), IpClass::Private);
        assert!(!is_cidr_public(&spanning));

        assert_eq!(
            classify_cidr(&parse_cidr("10.0.0.0/8").unwrap()),
            IpClass::Private
        );
        assert_eq!(
            classify_cidr(&parse_cidr("8.0.0.0/8").unwrap()),
            IpClass::Public
        );
        assert_eq!(
            classify_cidr(&parse_cidr("0.0.0.0/0").unwrap()),
            IpClass::Unspecified
        );
        assert_eq!(
            classify_cidr(&parse_cidr("192.168.0.0/16").unwrap()),
            IpClass::Private
        );
        assert_eq!(
            classify_cidr(&parse_cidr("100.64.0.0/10").unwrap()),
            IpClass::Cgnat
        );
        assert_eq!(
            classify_cidr(&parse_cidr("169.254.169.254/32").unwrap()),
            IpClass::Metadata
        );
        assert_eq!(
            classify_cidr(&parse_cidr("169.254.0.0/16").unwrap()),
            IpClass::LinkLocal
        );
        assert_eq!(
            classify_cidr(&parse_cidr("2001:db8::/32").unwrap()),
            IpClass::Documentation
        );
        assert_eq!(
            classify_cidr(&parse_cidr("::ffff:10.0.0.0/104").unwrap()),
            IpClass::Private
        );
        assert_eq!(
            classify_cidr(&parse_cidr("::ffff:8.8.8.0/104").unwrap()),
            IpClass::Public
        );
        assert_eq!(
            classify_cidr(&parse_cidr("64:ff9b::/96").unwrap()),
            IpClass::Unspecified
        );
        assert_eq!(
            classify_cidr(&parse_cidr("::1/128").unwrap()),
            IpClass::Loopback
        );
        assert_eq!(
            classify_cidr(&parse_cidr("::/0").unwrap()),
            IpClass::Unspecified
        );
        assert_eq!(classify_ip_or_cidr("10.0.0.0/8"), Ok(IpClass::Private));
        assert_eq!(classify_ip_or_cidr("8.8.8.8"), Ok(IpClass::Public));
    }

    #[test]
    fn cidr_parse_errors_and_bounds() {
        assert_eq!(parse_cidr("10.0.0.0"), Err(ParseIpError::InvalidCidr));
        assert_eq!(parse_cidr("10.0.0.0/33"), Err(ParseIpError::InvalidPrefix));
        assert_eq!(parse_cidr("10.0.0.0/-1"), Err(ParseIpError::InvalidPrefix));
        assert_eq!(parse_cidr("10.0.0.0/8/9"), Err(ParseIpError::InvalidCidr));
        assert_eq!(parse_cidr("10.0.0.0/"), Err(ParseIpError::InvalidCidr));
        assert_eq!(parse_cidr("/8"), Err(ParseIpError::InvalidCidr));
        assert_eq!(parse_cidr(""), Err(ParseIpError::EmptyInput));
        assert_eq!(
            parse_cidr("2001:db8::/129"),
            Err(ParseIpError::InvalidPrefix)
        );
        assert_eq!(
            parse_cidr("2001:db8::/abc"),
            Err(ParseIpError::InvalidPrefix)
        );
        assert_eq!(parse_cidr("not-an-ip/8"), Err(ParseIpError::InvalidCidr));

        let cidr = parse_cidr("10.1.2.3/8").unwrap();
        assert_eq!(cidr.network(), v4("10.0.0.0"));
        assert_eq!(cidr.first(), v4("10.0.0.0"));
        assert_eq!(cidr.last(), v4("10.255.255.255"));
        assert!(cidr.contains(&v4("10.200.1.2")));
        assert!(!cidr.contains(&v4("11.0.0.1")));
        assert!(!cidr.contains(&v6("::1")));
        assert_eq!(format!("{cidr}"), "10.1.2.3/8");
        assert_eq!(
            Cidr::new(v4("10.0.0.0"), 33),
            Err(ParseIpError::InvalidPrefix)
        );
    }

    #[test]
    fn range_table_is_ordered_specific_first() {
        // Sanity: no v4 interval strictly contains an earlier one that it
        // would shadow with a different class (first-match-wins tables must
        // list the specific range before any broader range containing it).
        for (i, (f1, l1, _)) in V4_NONPUBLIC.iter().enumerate() {
            for (f2, l2, _) in V4_NONPUBLIC.iter().skip(i + 1) {
                // An earlier interval must not strictly contain a later one:
                // first-match-wins would shadow the later (more specific)
                // entry. A later interval containing an earlier one is the
                // intended specific-first order (e.g. /32 before /8).
                assert!(
                    !(*f1 <= *f2 && *l2 <= *l1 && (*f1, *l1) != (*f2, *l2)),
                    "v4 table order: earlier range contains (shadows) a later one"
                );
            }
        }
        for (i, (f1, l1, _)) in V6_NONPUBLIC.iter().enumerate() {
            for (f2, l2, _) in V6_NONPUBLIC.iter().skip(i + 1) {
                assert!(
                    !(*f1 <= *f2 && *l2 <= *l1 && (*f1, *l1) != (*f2, *l2)),
                    "v6 table order: earlier range contains (shadows) a later one"
                );
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{classify, classify_v4, classify_v6, is_public, IpClass};
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// Exhaustive symbolic proof over all 2^32 IPv4 addresses.
    #[kani::proof]
    fn prove_ipv4_totality_and_iana_boundaries() {
        let bits: u32 = kani::any();
        let ip = Ipv4Addr::from(bits);
        let cls = classify_v4(&ip);
        let addr = IpAddr::V4(ip);

        assert_eq!(classify(&addr), cls);
        assert_eq!(is_public(&addr), matches!(cls, IpClass::Public));

        let oct = ip.octets();
        let is_unspecified = oct[0] == 0;
        let is_private_10 = oct[0] == 10;
        let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
        let is_loopback = oct[0] == 127;
        let is_link_local = oct[0] == 169 && oct[1] == 254;
        let is_metadata = oct == [169, 254, 169, 254];
        let is_private_172 = oct[0] == 172 && (oct[1] & 0b1111_0000) == 16;
        let is_private_192 = oct[0] == 192 && oct[1] == 168;
        let is_multicast = (oct[0] & 0b1111_0000) == 224;
        let is_reserved = (oct[0] & 0b1111_0000) == 240;

        if is_metadata {
            assert_eq!(cls, IpClass::Metadata);
        }
        if is_unspecified
            || is_private_10
            || is_cgnat
            || is_loopback
            || is_link_local
            || is_private_172
            || is_private_192
            || is_multicast
            || is_reserved
        {
            assert!(!is_public(&addr));
        }
    }

    /// Exhaustive symbolic proof over all 2^128 IPv6 addresses.
    #[kani::proof]
    fn prove_ipv6_totality_and_iana_boundaries() {
        let bits: u128 = kani::any();
        let ip = Ipv6Addr::from(bits);
        let cls = classify_v6(&ip);
        let addr = IpAddr::V6(ip);

        assert_eq!(classify(&addr), cls);
        assert_eq!(is_public(&addr), matches!(cls, IpClass::Public));

        let seg = ip.segments();
        let is_unspec = bits == 0;
        let is_loopback = bits == 1;
        let is_ula = (seg[0] & 0xfe00) == 0xfc00;
        let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
        let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
        let is_multicast = (seg[0] & 0xff00) == 0xff00;
        let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;

        if is_unspec
            || is_loopback
            || is_ula
            || is_link_local
            || is_site_local
            || is_multicast
            || is_doc
        {
            assert!(!is_public(&addr));
        }
    }

    /// Exhaustive symbolic proof over all 2^32 IPv4 addresses wrapped in
    /// RFC 4291 IPv4-mapped (::ffff:0:0/96) and RFC 6052 NAT64 (64:ff9b::/96).
    #[kani::proof]
    fn prove_embedded_ipv4_non_bypass_in_ipv6() {
        let v4_bits: u32 = kani::any();
        let v4 = Ipv4Addr::from(v4_bits);
        let v4_pub = is_public(&IpAddr::V4(v4));

        let mapped_bits: u128 = (0xffffu128 << 32) | (v4_bits as u128);
        let mapped = Ipv6Addr::from(mapped_bits);
        assert_eq!(is_public(&IpAddr::V6(mapped)), v4_pub);

        let nat64_bits: u128 = (0x0064_ff9bu128 << 96) | (v4_bits as u128);
        let nat64 = Ipv6Addr::from(nat64_bits);
        assert_eq!(is_public(&IpAddr::V6(nat64)), v4_pub);
    }
}
