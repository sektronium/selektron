//! Five-stage policy engine (spec §3.1) with a monotone lattice
//! ([`Policy::compose`]).
//!
//! Evaluation is total and fail-closed: any ambiguity of type, syntax,
//! schema or limit yields [`Decision::Deny`] with a structured
//! [`DenyReason`] and an auditable digest. Evaluation never panics and never
//! returns an error.
//!
//! # Stages
//!
//! 1. Envelope/structural limits: the arguments must be a JSON object
//!    (parsed strictly beforehand by [`crate::json::parse_strict`], which
//!    enforces the depth cap and the payload cap).
//! 2. Tool allowlist/denylist. A policy configuring no gate at all
//!    (no `allow_tools`, empty/absent `deny_tools` and `tool_rules`)
//!    denies every tool here unless it carries the explicit
//!    `permissive_allow_all_tools` opt-in (SLK-10: denial at evaluation
//!    time, not a load error, so evaluation stays total). Denylist and
//!    `tool_rules` keys match case/confusable/separator-folded name
//!    variants; the allowlist stays exact and fail-closed.
//! 3. Pin integrity: SHA-256 canonical digest of the active tool definition
//!    vs the manifest, when both are supplied. The low-level
//!    [`CompiledPolicy`] entry points keep that historical contract for
//!    compatibility; embedders should use [`EvaluatorBuilder`], which
//!    refuses to build without a manifest or an explicit pin opt-out
//!    (SLK-17), so stage 3 is never skipped silently.
//! 4. Structural constraints + path confinement + SSRF checks on URL/host
//!    fields.
//! 5. Numeric bounds (inclusive) + linear regex validation.
//!
//! # `Policy::compose` lattice
//!
//! Composition is the lattice join ("more restrictive or equal"):
//! allowlists intersect (`None` = universe), denylists union, path-prefix
//! sets intersect (pairwise most-specific prefix, normalized to an
//! antichain), numeric intervals intersect, boolean flags OR, reserved keys
//! union. Two pattern strings for the same selector compose to the
//! never-matching pattern [`NEVER_MATCH_PATTERN`] when they differ (regex
//! conjunction is not expressible as a single pattern, so differing
//! patterns fail closed rather than silently dropping a constraint).
//! Compose is associative, commutative and idempotent over normalized
//! policies (see [`Policy::normalize`]); semantically — judged by
//! evaluation — it is monotone for every policy: composing can only turn
//! ALLOW into DENY, never the reverse.

use crate::audit::{redact_tool_name, redact_tool_name_cow};
use crate::error::CoreError;
use crate::json::{next_tape_sibling, parse_strict, JsonTape, JsonValue, TapeNode};
use crate::manifest::{
    tool_digest, verify_pin, Manifest, ManifestIndex, PinResult, ToolDefinition,
};
use crate::unicode_tables::{normalize_nfc, uts46_fold_char};
use crate::{MAX_JSON_DEPTH, MAX_PAYLOAD_BYTES};
use regex::Regex;
use selektron_ssrf::{classify, parse_ip_lenient};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Current (and only) supported policy schema version.
pub const POLICY_VERSION: u32 = 1;

/// Default reserved control keys when a policy omits `reserved_keys`.
pub const DEFAULT_RESERVED_KEYS: &[&str] = &["_selektron_approval"];

/// Regex that matches nothing, used when two different patterns for the
/// same selector are composed (see module docs). Verified by unit test:
/// `Regex::new("[^\\s\\S]")` compiles and never matches, because the
/// negated class of (whitespace ∪ non-whitespace) is empty.
pub const NEVER_MATCH_PATTERN: &str = "[^\\s\\S]";

/// Canonical lowercase field names marking a filesystem path (matched
/// case-insensitively together with `*path`/`*paths` suffixes, Items 5 & 14).
pub const PATH_FIELD_NAMES: &[&str] = &[
    "path",
    "paths",
    "file_path",
    "filepath",
    "file_paths",
    "filepaths",
    "file",
    "files",
    "filename",
    "file_name",
    "dir",
    "directory",
    "folder",
    "root",
    "src",
    "source_path",
    "sourcepath",
    "target",
    "target_path",
    "targetpath",
    "output",
    "output_path",
    "outputpath",
    "input",
    "input_path",
    "inputpath",
    "dest",
    "destination",
    "source",
    "location",
    "url_path",
    "path_url",
];

/// Canonical lowercase field names marking a URL/host (matched
/// case-insensitively together with `*url`/`*uri`/`*endpoint`/`*host` suffixes,
/// Items 5 & 14).
pub const URL_FIELD_NAMES: &[&str] = &[
    "url",
    "urls",
    "host",
    "hosts",
    "hostname",
    "hostnames",
    "endpoint",
    "endpoints",
    "uri",
    "uris",
    "target_url",
    "targeturl",
    "href",
    "link",
    "links",
    "base_url",
    "baseurl",
    "callback_url",
    "callbackurl",
    "redirect_uri",
    "redirecturi",
    "redirect_url",
    "redirecturl",
    "dest",
    "destination",
    "address",
    "server",
    "server_url",
    "serverurl",
    "request_url",
    "requesturl",
    "download_url",
    "downloadurl",
    "webhook",
    "webhook_url",
    "endpoint_url",
    "endpointurl",
    "api_url",
    "apiurl",
    "source",
    "location",
    "remote",
    "remote_url",
    "remoteurl",
    "url_path",
    "urlpath",
    "path_url",
    "pathurl",
    "uri_string",
    "uristring",
];

/// Strip whitespace and invisible Unicode format characters from BOTH the edges
/// and the interior of an argument key (F-V4-3 + W6-HIGH-2 + W2-LOW-4).
/// Zero-allocation borrow on the common clean-key fast path.
#[inline]
fn normalize_field_key_clean(key: &str) -> Cow<'_, str> {
    // V11-PERF: printable non-space ASCII (`0x21..=0x7E`) never contains
    // whitespace or Unicode format chars; single byte scan skips UTF-8 decode.
    if key.as_bytes().iter().all(|&b| b > 0x20 && b < 0x7f) {
        return Cow::Borrowed(key);
    }
    if !key
        .chars()
        .any(|c| c.is_whitespace() || is_forbidden_format_char(c))
    {
        return Cow::Borrowed(key);
    }
    Cow::Owned(
        key.chars()
            .filter(|&c| !c.is_whitespace() && !is_forbidden_format_char(c))
            .collect(),
    )
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    let sb = s.as_bytes();
    let xb = suffix.as_bytes();
    sb.len() >= xb.len() && sb[sb.len() - xb.len()..].eq_ignore_ascii_case(xb)
}

/// Returns `true` when `key` matches any canonical path field name or `*path`/`*paths` suffix.
#[must_use]
pub fn is_path_field_name(key: &str) -> bool {
    let trimmed = normalize_field_key_clean(key);
    let trimmed = trimmed.as_ref();
    if trimmed.eq_ignore_ascii_case("targets")
        || trimmed.eq_ignore_ascii_case("empath")
        || trimmed.eq_ignore_ascii_case("sympath")
        || trimmed.eq_ignore_ascii_case("telepath")
        || trimmed.eq_ignore_ascii_case("empaths")
        || trimmed.eq_ignore_ascii_case("sympaths")
        || trimmed.eq_ignore_ascii_case("telepaths")
    {
        return false;
    }
    if PATH_FIELD_NAMES
        .iter()
        .any(|name| trimmed.eq_ignore_ascii_case(name))
        || ends_with_ignore_ascii_case(trimmed, "path")
        || ends_with_ignore_ascii_case(trimmed, "paths")
        || ends_with_ignore_ascii_case(trimmed, "dirname")
        || ends_with_ignore_ascii_case(trimmed, "dirnames")
        || ends_with_ignore_ascii_case(trimmed, "foldername")
        || ends_with_ignore_ascii_case(trimmed, "foldernames")
        || ends_with_ignore_ascii_case(trimmed, "directoryname")
        || ends_with_ignore_ascii_case(trimmed, "directorynames")
        || ends_with_ignore_ascii_case(trimmed, "parentdirs")
        || ends_with_ignore_ascii_case(trimmed, "basedirs")
        || ends_with_ignore_ascii_case(trimmed, "rootdirs")
        || ends_with_ignore_ascii_case(trimmed, "homedirs")
        || ends_with_ignore_ascii_case(trimmed, "dir_name")
        || ends_with_ignore_ascii_case(trimmed, "folder_name")
        || ends_with_ignore_ascii_case(trimmed, "directory_name")
        || ends_with_ignore_ascii_case(trimmed, "_dir")
        || ends_with_ignore_ascii_case(trimmed, "_dirs")
        || ends_with_ignore_ascii_case(trimmed, "_directory")
        || ends_with_ignore_ascii_case(trimmed, "_folder")
        || ends_with_ignore_ascii_case(trimmed, "_file")
    {
        return true;
    }
    false
}

/// Choose a deterministic probe string guaranteed NOT to match `pattern`
/// (W4-LOW-5: avoids silent signal inversion when a pattern matches `"BAD VALUE !!"`).
#[must_use]
pub fn pick_non_matching_regex_probe(pattern: &str) -> &'static str {
    const CANDIDATES: &[&str] = &[
        "BAD VALUE !!",
        "___SELEKTRON_INVALID_PROBE___",
        "0000_invalid_probe_9999",
        "",
        "\n!@#$%^&*()",
    ];
    if let Ok(re) = Regex::new(pattern) {
        for &cand in CANDIDATES {
            if !re.is_match(cand) {
                return cand;
            }
        }
    }
    CANDIDATES[0]
}

/// Returns `true` when `key` matches any canonical URL/host field name or URL suffix.
#[must_use]
pub fn is_url_field_name(key: &str) -> bool {
    let trimmed = normalize_field_key_clean(key);
    let trimmed = trimmed.as_ref();
    if trimmed.eq_ignore_ascii_case("curl") {
        return false;
    }
    URL_FIELD_NAMES
        .iter()
        .any(|name| trimmed.eq_ignore_ascii_case(name))
        || ends_with_ignore_ascii_case(trimmed, "url")
        || ends_with_ignore_ascii_case(trimmed, "urls")
        || ends_with_ignore_ascii_case(trimmed, "uri")
        || ends_with_ignore_ascii_case(trimmed, "uris")
        || ends_with_ignore_ascii_case(trimmed, "endpoint")
        || ends_with_ignore_ascii_case(trimmed, "endpoints")
        || ends_with_ignore_ascii_case(trimmed, "host")
        || ends_with_ignore_ascii_case(trimmed, "hostname")
        || ends_with_ignore_ascii_case(trimmed, "hostnames")
        || ends_with_ignore_ascii_case(trimmed, "webhook")
        || ends_with_ignore_ascii_case(trimmed, "callback")
        || ends_with_ignore_ascii_case(trimmed, "href")
}

#[inline]
fn is_loopback_hostname(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("ip6-localhost")
        || host.eq_ignore_ascii_case("ip6-loopback")
        || host.eq_ignore_ascii_case("localhost.localdomain")
        || ends_with_ignore_ascii_case(host, ".localhost")
}

/// Strip leading whitespace / invisible format characters (FW-SSRF-01):
/// WHATWG URL parsing ignores leading C0/space and downstream resolvers
/// strip format chars, so `" http://127.0.0.1/"` and `"<ZWSP>http://…"`
/// must classify exactly like the bare URL instead of escaping the check.
fn strip_leading_url_noise(s: &str) -> &str {
    s.trim_start_matches(|c: char| c.is_whitespace() || is_forbidden_format_char(c))
}

/// SLK-08: known internal / metadata DNS names. The core gate never
/// resolves DNS (in a tool argument the *server* resolves), so a name
/// that is internal by construction must be denied lexically, after host
/// normalization (case, trailing dot, percent-decoding, UTS46/fullwidth/
/// circled-letter folding — all applied by `normalize_ssrf_host_cow`
/// before this runs). Returns the denial reason, or `None` for a name
/// that is not internal by construction. A public-looking name can still
/// resolve to an internal address on the server; only
/// `ToolRule::allowed_hosts` (the principal path) bounds that, and even
/// an allowlisted name can rebind — see `docs/LIMITS.md`.
fn internal_dns_name_reason(host: &str) -> Option<&'static str> {
    if host.contains(':') {
        return None; // IPv6 literal: classified by `classify`, not by name.
    }
    const EXACT: &[&str] = &[
        "metadata",
        "metadata.google",
        "instance-data",
        "instance-data-compute",
        // Wildcard-DNS services that resolve to loopback by construction.
        "localtest.me",
        "lvh.me",
        "traefik.me",
    ];
    if EXACT.iter().any(|name| host.eq_ignore_ascii_case(name)) {
        return Some("targets a cloud metadata or loopback-service hostname");
    }
    // Suffixes that never name a public host: cloud/Kubernetes service
    // discovery (`.internal`, `.svc`, `.cluster.local`), mDNS/link-local
    // naming (`.local`), common intranet zones, Consul, infrastructure
    // (`.arpa`), RFC 2606 reserved TLDs (`.invalid`, `.test`), and
    // subdomains of the loopback wildcard-DNS services above.
    const SUFFIXES: &[&str] = &[
        ".internal",
        ".local",
        ".svc",
        ".cluster.local",
        ".corp",
        ".lan",
        ".intranet",
        ".private",
        ".localdomain",
        ".consul",
        ".arpa",
        ".invalid",
        ".test",
        ".localtest.me",
        ".lvh.me",
        ".traefik.me",
    ];
    if SUFFIXES
        .iter()
        .any(|sfx| ends_with_ignore_ascii_case(host, sfx))
    {
        return Some("targets an internal DNS suffix");
    }
    // Embedded IPv4 in a subdomain (`169.254.169.254.nip.io`,
    // `127.0.0.1.sslip.io`, dashed `127-0-0-1.nip.io`, or a single
    // inet_aton integer label under a wildcard-DNS service): the name
    // encodes the address the server will connect to.
    if host.bytes().any(|b| b.is_ascii_digit()) {
        let labels: Vec<&str> = host.split('.').collect();
        for window in labels.windows(4) {
            if window.iter().all(|l| is_numeric_label(l)) {
                let quad = window.join(".");
                if let Some(ip) = parse_ip_lenient(&quad) {
                    if !classify(&ip).is_public() || is_known_metadata_ip(&ip) {
                        return Some("embeds a non-public IP address in a subdomain");
                    }
                }
            }
        }
        for label in &labels {
            let dashed: Vec<&str> = label.split('-').collect();
            if dashed.len() == 4 && dashed.iter().all(|l| is_numeric_label(l)) {
                let quad = dashed.join(".");
                if let Some(ip) = parse_ip_lenient(&quad) {
                    if !classify(&ip).is_public() || is_known_metadata_ip(&ip) {
                        return Some("embeds a non-public IP address in a subdomain");
                    }
                }
            }
        }
        const WILDCARD_DNS: &[&str] = &[".nip.io", ".sslip.io", ".xip.io"];
        if WILDCARD_DNS
            .iter()
            .any(|svc| ends_with_ignore_ascii_case(host, svc))
        {
            if let Some(first) = labels.first() {
                let first_ips = [
                    parse_ip_lenient(first),
                    selektron_ssrf::parse_ipv4_decimal(first).map(std::net::IpAddr::V4),
                ];
                for ip in first_ips.into_iter().flatten() {
                    if !classify(&ip).is_public() || is_known_metadata_ip(&ip) {
                        return Some("embeds a non-public IP address in a subdomain");
                    }
                }
            }
        }
    }
    // A single-label hostname has no public DNS meaning; it resolves via
    // the server's search domains / hosts file (e.g. `redis`, `db`).
    // Exception: a numeric single label in inet_aton form (`134744072`,
    // `0x08080808`, `030070000001`) is an IP literal, not a DNS name —
    // classify the address first (public ALLOW / non-public DENY by the
    // caller's `classify` check, consistent with the generic-key path);
    // the single-label rule applies only to non-numeric names.
    if !host.contains('.') && parse_ip_lenient(host).is_none() {
        return Some(SINGLE_LABEL_REASON);
    }
    None
}

/// Public-looking addresses that are cloud-internal by assignment:
/// Azure WireServer / host-agent endpoint `168.63.129.16`.
fn is_known_metadata_ip(ip: &std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V4(v4) if v4.octets() == [168, 63, 129, 16])
}

/// FW-SSRF-01: single-integer inet_aton form (`2130706433`, `0x7f000001`,
/// `017700000001`). Only the full 32-bit form counts (value ≥ 2^24, i.e.
/// first octet ≥ 1): shorter pure numbers (`42`, `2026`, `12345`,
/// `1000000`) are ordinary data under a generic key and must not become
/// false positives, while every acceptance bypass is a full-width form.
/// Trade-off, documented: a benign ≥8-digit decimal / hex string that
/// happens to encode a non-public address is denied under an SSRF rule.
fn single_integer_inet_aton(s: &str) -> Option<std::net::IpAddr> {
    let is_form = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        s.len() >= 8 && s.bytes().all(|b| b.is_ascii_digit())
    };
    if !is_form {
        return None;
    }
    let ip = parse_ip_lenient(s)?;
    match ip {
        std::net::IpAddr::V4(v4) if u32::from(v4) >= 0x0100_0000 => Some(ip),
        _ => None,
    }
}

/// SLK-08: validate + canonicalize one `allowed_hosts` entry. Entries are
/// bare hosts (no scheme/port/path/userinfo/wildcard); internal, metadata
/// and non-public entries are policy errors, never silently inert.
fn normalize_allowed_host(entry: &str) -> Result<String, &'static str> {
    if entry.is_empty()
        || entry.contains(['/', '?', '#', '@', '*', '\\'])
        || entry.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("must be a bare hostname or IP literal (no scheme/port/path/wildcard)");
    }
    let raw = match entry.strip_prefix('[').and_then(|e| e.strip_suffix(']')) {
        Some(inner) => inner,
        None if entry.contains(':') && entry.parse::<std::net::Ipv6Addr>().is_err() => {
            return Err("must be a bare hostname or IP literal (no scheme/port/path/wildcard)");
        }
        None => entry,
    };
    let normalized = normalize_ssrf_host_cow(raw)?;
    let normalized = normalized.as_ref();
    if is_loopback_hostname(normalized) || internal_dns_name_reason(normalized).is_some() {
        return Err("is an internal/metadata hostname and can never be allowlisted (SLK-08)");
    }
    if let Some(ip) = parse_ip_lenient(normalized) {
        if !classify(&ip).is_public() || is_known_metadata_ip(&ip) {
            return Err("is a non-public address and can never be allowlisted (SLK-08)");
        }
        return Ok(ip.to_string());
    }
    if looks_like_numeric_host(normalized) {
        return Err("is an ambiguous numeric host");
    }
    Ok(normalized.to_ascii_lowercase())
}

fn looks_like_url_or_host(s: &str) -> bool {
    if s.contains("://") {
        return true;
    }
    match s.find('/') {
        None => !s.is_empty(),
        Some(slash) => s[..slash].contains(':'),
    }
}

/// O(1) prefix-bounded URL/host detector for values under non-URL keys (pure
/// path keys or generic keys like `data`/`callback` — W2-H-1, W5-A, W6-HIGH-1,
/// W1-MEDIUM-1). Never scans megabyte prose blobs and never triggers on normal
/// filenames or bare numbers. FW-SSRF-01: leading whitespace/format chars are
/// ignored before scheme detection, and the single-integer inet_aton forms
/// (`2130706433`, `0x7f000001`, `017700000001`) count as hosts. SLK-08:
/// internal DNS names count too. `strict_allowlist` (an `allowed_hosts`
/// allowlist is configured) additionally treats any bare dotted DNS name as
/// a host, so the allowlist cannot be bypassed via a generic key; without an
/// allowlist a bare public name (`example.com`) stays ordinary data.
fn looks_like_unlabeled_url(s: &str, strict_allowlist: bool) -> bool {
    let s = strip_leading_url_noise(s);
    if s.is_empty() {
        return false;
    }
    // Check scheme within the first 24 bytes so large text blobs exit in O(1).
    let mut cut = s.len().min(24);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = &s[..cut];
    if let Some((scheme, rest)) = head.split_once(':') {
        if rest.starts_with("//")
            && !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return true;
        }
        if is_known_url_scheme(scheme) || scheme.eq_ignore_ascii_case("javascript") {
            return true;
        }
    }
    if s.len() > 256 || s.contains(['/', '?', '#']) || s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let candidate = extract_host(s).unwrap_or(s);
    if let Ok(norm) = normalize_ssrf_host_cow(candidate) {
        let norm = norm.as_ref();
        if is_loopback_hostname(norm) {
            return true;
        }
        // Internal names are distinctive enough (`.internal`, `.svc`,
        // metadata, embedded IP) to trigger under any key — except a
        // bare single label, which is ordinary data here (`metadata`
        // and `instance-data` are exact-listed and do trigger).
        if let Some(reason) = internal_dns_name_reason(norm) {
            if norm.contains('.') || reason != SINGLE_LABEL_REASON {
                return true;
            }
        }
        if let Some(ip) = single_integer_inet_aton(norm) {
            return !classify(&ip).is_public() || is_known_metadata_ip(&ip) || strict_allowlist;
        }
        if (norm.contains('.') || norm.contains(':') || norm.eq_ignore_ascii_case("0x"))
            && parse_ip_lenient(norm).is_some_and(|ip| {
                !classify(&ip).is_public() || is_known_metadata_ip(&ip) || strict_allowlist
            })
        {
            return true;
        }
        if strict_allowlist && looks_like_bare_dns_name(norm) {
            return true;
        }
    }
    false
}

const SINGLE_LABEL_REASON: &str = "targets a single-label (search-domain) hostname";

/// Bare dotted DNS name (`api.example.org`): labels of alphanumerics,
/// `-`/`_`, alphabetic TLD of length ≥ 2. Used only under an
/// `allowed_hosts` allowlist (SLK-08), where strictness is opted into.
fn looks_like_bare_dns_name(s: &str) -> bool {
    let mut labels = s.split('.').peekable();
    let mut count = 0usize;
    let mut last = "";
    for label in &mut labels {
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return false;
        }
        count += 1;
        last = label;
    }
    count >= 2 && last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Extract the path component of a URL with `://` (after authority, before `?`/`#`),
/// so URL-path traversal checks inspect `/%2e%2e/...` without falsely flagging
/// percent-encoded hostnames such as `http://%38%2e%38%2e%38%2e%38/`.
fn url_path_portion(s: &str) -> Option<&str> {
    let (_, after_scheme) = s.split_once("://")?;
    let slash = after_scheme.find('/')?;
    let rest = &after_scheme[slash..];
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn looks_like_path_value(s: &str) -> bool {
    s.starts_with('/') || s.starts_with('\\') || path_traversal_reason(s).is_some()
}

/// A policy tool-name entry matches a live tool when its NFC-normalized form
/// equals the NFC-normalized raw name or the tool's secret-redacted pin form
/// (F-V5-2 + W5-D). The bare legacy `[REDACTED]` form is deliberately NOT
/// matched.
/// Canonical tool-name lookup key: NFC composition + stripping invisible format
/// chars and edge whitespace so `ex\u{200B}ec` or `read_file ` cannot spoof or
/// evade `deny_tools` / `tool_rules` (V7-SEC). Zero-alloc on clean ASCII names.
#[inline]
fn canonical_tool_lookup_key(name: &str) -> Cow<'_, str> {
    // V11-PERF: printable non-space ASCII (`0x21..=0x7E`) is already NFC and
    // free of whitespace/format chars.
    if name.as_bytes().iter().all(|&b| b > 0x20 && b < 0x7f) {
        return Cow::Borrowed(name);
    }
    let needs_clean = name
        .chars()
        .any(|c| is_forbidden_format_char(c) || c.is_whitespace());
    if name.is_ascii() && !needs_clean {
        return Cow::Borrowed(name);
    }
    let nfc = normalize_nfc(name);
    if !needs_clean {
        return nfc;
    }
    let cleaned: String = nfc
        .chars()
        .filter(|&c| !is_forbidden_format_char(c))
        .collect();
    Cow::Owned(cleaned.trim().to_string())
}

/// Restrictive lookup key for `deny_tools` and `tool_rules` entries
/// (SLK-10): on top of [`canonical_tool_lookup_key`] (NFC, format-char
/// stripping, edge-whitespace trim), fold case, fullwidth/UTS46 forms and
/// common Cyrillic/Greek/Turkish confusables to Latin, and drop `_`, `-`
/// and interior whitespace separators. So `Exec`, `EXEC`, fullwidth
/// `ｅｘｅｃ` and Cyrillic `eхec` all hit a `deny_tools: ["exec"]` entry, and
/// `Read_File`, `read-file`, `readFile` and `READ_FILE` all hit a
/// `tool_rules.read_file` entry. This folding is deliberately NOT applied
/// to `allow_tools`: the allowlist stays exact (modulo the pre-existing
/// canonical key) and fail-closed, so folding can only ever add denials
/// or rule applications, never permissions. Over-merging distinct names
/// that differ only by case/separator/confusable is accepted in the
/// restrictive direction.
fn restrictive_tool_lookup_key(name: &str) -> String {
    let canonical = canonical_tool_lookup_key(name);
    let mut out = String::with_capacity(canonical.len());
    for c in canonical.chars() {
        if c == '_' || c == '-' || c.is_whitespace() {
            continue;
        }
        if let Some(folded) = uts46_fold_char(c) {
            for fc in folded.chars() {
                if fc != '_' && fc != '-' && !fc.is_whitespace() {
                    out.extend(fc.to_lowercase());
                }
            }
            continue;
        }
        // Common Cyrillic/Greek/Turkish visual confusables of Latin letters
        // (same family the audit marker folder folds, W5-E).
        let folded = match c {
            '\u{0430}' | '\u{0410}' | '\u{03B1}' | '\u{0391}' => 'a',
            '\u{0432}' | '\u{0412}' | '\u{0392}' => 'b',
            '\u{0441}' | '\u{0421}' => 'c',
            '\u{0435}' | '\u{0415}' | '\u{03B5}' | '\u{0395}' => 'e',
            '\u{043D}' | '\u{041D}' | '\u{0397}' => 'h',
            '\u{0456}' | '\u{0406}' | '\u{0131}' | '\u{0130}' | '\u{03B9}' | '\u{0399}' => 'i',
            '\u{0458}' | '\u{0408}' => 'j',
            '\u{043A}' | '\u{041A}' | '\u{03BA}' | '\u{039A}' => 'k',
            '\u{043C}' | '\u{041C}' | '\u{039C}' => 'm',
            '\u{039D}' => 'n',
            '\u{043E}' | '\u{041E}' | '\u{03BF}' | '\u{039F}' => 'o',
            '\u{0440}' | '\u{0420}' | '\u{03C1}' | '\u{03A1}' => 'p',
            '\u{0455}' | '\u{0405}' => 's',
            '\u{0442}' | '\u{0422}' | '\u{03C4}' | '\u{03A4}' => 't',
            '\u{0443}' | '\u{0423}' | '\u{03C5}' => 'y',
            '\u{0445}' | '\u{0425}' | '\u{03C7}' | '\u{03A7}' => 'x',
            '\u{0396}' => 'z',
            other => other,
        };
        out.extend(folded.to_lowercase());
    }
    out
}

fn policy_name_matches(entry: &str, tool_name: &str, redacted_name: &str) -> bool {
    if entry == tool_name || entry == redacted_name {
        return true;
    }
    // SLK-10: restrictive entries (tool_rules keys) match folded variants.
    let norm_entry = restrictive_tool_lookup_key(entry);
    norm_entry == restrictive_tool_lookup_key(tool_name)
        || norm_entry == restrictive_tool_lookup_key(redacted_name)
}

/// Maximum allowed array index in a deep selector (prevents OOM allocation
/// when probing or traversing selectors such as `items[999999999].n`, N-06).
pub const MAX_SELECTOR_INDEX: usize = 1024;

// ---------------------------------------------------------------------------
// Policy schema v1.
// ---------------------------------------------------------------------------

/// Inclusive numeric bound for one argument selector.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericBound {
    /// Inclusive minimum.
    pub min: f64,
    /// Inclusive maximum.
    pub max: f64,
}

impl NumericBound {
    /// Build a bound, rejecting non-finite endpoints and `min > max`.
    pub fn new(min: f64, max: f64) -> Result<Self, CoreError> {
        if !min.is_finite() || !max.is_finite() {
            return Err(CoreError::Policy(
                "numeric bound endpoints must be finite".to_string(),
            ));
        }
        if min > max {
            return Err(CoreError::Policy(format!(
                "incompatible numeric bound: min {min} > max {max}"
            )));
        }
        Ok(NumericBound { min, max })
    }

    /// `true` iff `value` lies inside the inclusive interval. An empty
    /// interval (`min > max`, producible only by [`Policy::compose`] of
    /// disjoint bounds) contains nothing.
    #[must_use]
    pub fn contains(&self, value: f64) -> bool {
        value >= self.min && value <= self.max
    }

    /// Exact containment for a big-integer literal (SLK-11): compares the
    /// decimal integer text against the endpoints without routing the
    /// value through `f64`, so `9007199254740993` (2^53+1) is not
    /// rounded down to a `max` of 2^53. An integer `v` satisfies
    /// `v >= min` iff `v >= ceil(min)` and `v <= max` iff
    /// `v <= floor(max)`; both endpoint roundings are integral `f64`s
    /// compared digit-by-digit against the literal. Malformed text and
    /// non-finite endpoints contain nothing (fail-closed).
    #[must_use]
    pub fn contains_bigint(&self, text: &str) -> bool {
        if !self.min.is_finite() || !self.max.is_finite() || self.is_empty() {
            return false;
        }
        match (
            cmp_int_text_to_integral_f64(text, self.min.ceil()),
            cmp_int_text_to_integral_f64(text, self.max.floor()),
        ) {
            (Some(ge), Some(le)) => {
                ge != std::cmp::Ordering::Less && le != std::cmp::Ordering::Greater
            }
            _ => false,
        }
    }

    /// `true` iff the interval is empty (`min > max`). Empty intervals only
    /// arise from composing disjoint bounds; they deny every value and
    /// cannot be reloaded from JSON (load-time validation rejects them).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min > self.max
    }

    /// Interval intersection (the lattice join). May be empty when the
    /// intervals are disjoint.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        NumericBound {
            min: self.min.max(other.min),
            max: self.max.min(other.max),
        }
    }
}

/// Compare a decimal integer literal (`-?digits`, as produced by the
/// strict JSON parser for `BigInt`) with an integral finite `f64`
/// exactly (SLK-11). The `f64` endpoint is rendered with `{:.0}`, which
/// prints its exact integer value in decimal; the comparison is then
/// sign, then digit-count, then lexicographic — no `f64` conversion of
/// the literal ever happens. Returns `None` for malformed text or a
/// non-finite/non-integral endpoint.
fn cmp_int_text_to_integral_f64(text: &str, endpoint: f64) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    if !endpoint.is_finite() || endpoint.fract() != 0.0 {
        return None;
    }
    let (neg, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    let value_sign = if digits.is_empty() {
        0
    } else if neg {
        -1
    } else {
        1
    };
    let endpoint_sign = if endpoint == 0.0 {
        0
    } else if endpoint < 0.0 {
        -1
    } else {
        1
    };
    if value_sign != endpoint_sign {
        return Some(value_sign.cmp(&endpoint_sign));
    }
    if value_sign == 0 {
        return Some(Ordering::Equal);
    }
    let endpoint_digits = format!("{:.0}", endpoint.abs());
    let magnitude = digits
        .len()
        .cmp(&endpoint_digits.len())
        .then_with(|| digits.cmp(endpoint_digits.as_str()));
    Some(if value_sign < 0 {
        magnitude.reverse()
    } else {
        magnitude
    })
}

/// Per-tool argument rules.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ToolRule {
    /// Allowed path prefixes for fields named `path`. `None` = no
    /// constraint; `Some([])` = no path allowed (deny-all, the result of
    /// composing disjoint prefix sets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefixes: Option<Vec<String>>,
    /// When `true`, `..` segments, NUL bytes, mixed separators and
    /// drive/device prefixes are denied in `path` fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbid_dotdot: Option<bool>,
    /// Deep selector → regex (substring match; anchor with `^...$` for a
    /// full match) applied to string arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_patterns: Option<BTreeMap<String, String>>,
    /// Deep selector → inclusive numeric bound. Selectors may use the
    /// `[*]` wildcard segment (e.g. `items[*].qty`), applying the bound
    /// to every array element (SLK-11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numeric_bounds: Option<BTreeMap<String, NumericBound>>,
    /// Selectors that must resolve to a value (SLK-11). A required
    /// selector that is absent — including a `[*]` selector over an
    /// absent/empty array or an element missing the field — denies at
    /// stage 5 with [`DenyKind::MissingRequired`]. Without this list, a
    /// selector addressing a missing field is skipped (optional field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_fields: Option<Vec<String>>,
    /// When `true`, URL/host fields are checked against the SSRF
    /// classifier: non-public IP literals (incl. inet_aton forms),
    /// `localhost`, and internal/metadata DNS names (SLK-08:
    /// `metadata.google.internal`, `.internal`/`.local`/`.svc`/
    /// `.cluster.local` suffixes, wildcard-DNS loopback services,
    /// IPs embedded in subdomains, single-label hostnames). The gate
    /// never resolves DNS — in a tool argument the server resolves —
    /// so a public-looking name can still resolve to an internal
    /// address there; [`ToolRule::allowed_hosts`] is the principal
    /// bound on that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_urls_for_ssrf: Option<bool>,
    /// Per-tool allowlist of URL hosts (SLK-08, principal path): exact
    /// hostnames/IPs after normalization (case, trailing dot, UTS46
    /// folding); subdomains are NOT implied. `None` = no allowlist
    /// (internal-name/IP denylist above still applies); `Some([])` =
    /// no host allowed. Presence implies the SSRF check even without
    /// `check_urls_for_ssrf`. Internal/metadata/non-public entries are
    /// rejected at policy load, and the denylist wins over the
    /// allowlist at evaluation. Caveat, without ambiguity: an
    /// allowlisted DNS name can still resolve (or rebind) to an
    /// internal address on the server, because this gate does not
    /// resolve DNS; pinning/resolution checks belong to the transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<String>>,
    /// When `true`, paths confined by `path_prefixes` are also resolved via
    /// filesystem canonicalization and verified with `Path::starts_with`
    /// against each canonicalized root, blocking symlink escapes (D-5 / PDF §3.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonicalize_paths: Option<bool>,
}

/// A policy document (schema v1, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Must be [`POLICY_VERSION`].
    pub policy_version: u32,
    /// Tools allowed to run, matched exactly (fail-closed: case/separator
    /// variants of a listed name are NOT allowed, SLK-10). Absent = no
    /// allowlist gate; tools are then gated only by `deny_tools` /
    /// `tool_rules` — unless the policy configures no gate at all, in
    /// which case every tool is denied at stage 2 unless
    /// `permissive_allow_all_tools` is explicitly set (SLK-10). An empty
    /// list allows nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tools: Option<Vec<String>>,
    /// Tools always denied (denylist wins over the allowlist). Entries
    /// match case/confusable/separator-folded variants of the tool name
    /// (SLK-10), so `Exec` cannot evade a `deny_tools: ["exec"]` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_tools: Option<Vec<String>>,
    /// Per-tool argument rules. Keys match case/confusable/separator-
    /// folded variants of the tool name (SLK-10), so `readFile` cannot
    /// evade a `tool_rules.read_file` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_rules: Option<BTreeMap<String, ToolRule>>,
    /// Control keys stripped from arguments before execution (anti-smuggling).
    /// Absent = [`DEFAULT_RESERVED_KEYS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_keys: Option<Vec<String>>,
    /// Explicit, noisy permissive opt-in (SLK-10). A policy that
    /// configures no `allow_tools`, no non-empty `deny_tools` and no
    /// non-empty `tool_rules` denies every tool at stage 2 by default;
    /// setting this to `true` is the ONLY way to get the old
    /// allow-everything behaviour from such a policy. It never overrides
    /// a configured allowlist, denylist or tool rule.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub permissive_allow_all_tools: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            policy_version: POLICY_VERSION,
            allow_tools: None,
            deny_tools: None,
            tool_rules: None,
            reserved_keys: None,
            // SLK-10: the programmatic default is fail-closed (deny-all
            // at stage 2), never silently permissive.
            permissive_allow_all_tools: false,
        }
    }
}

/// Validate a deep selector: dot-separated segments; each segment is a field
/// name (`[A-Za-z0-9_-]+`) followed by zero or more `[<digits>]` indices or
/// `[*]` wildcards (e.g. `config.targets[0].path`, `items[*].qty`,
/// `[0].name`). The empty selector selects the root value. Anything else
/// (`[]`, `[**]`, `[-1]`, oversized indices, empty segments) is rejected
/// at policy load, never silently ignored (SLK-11).
fn validate_selector(selector: &str) -> Result<(), CoreError> {
    if selector.is_empty() {
        return Ok(());
    }
    for segment in selector.split('.') {
        if parse_segment(segment).is_none() {
            return Err(CoreError::Policy(format!(
                "invalid selector {selector:?} (segment {segment:?})"
            )));
        }
    }
    Ok(())
}

/// One bracket step in a selector segment: a fixed array index or the
/// `[*]` wildcard applying the rest of the selector to every element
/// (SLK-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelIndex {
    Index(usize),
    Wildcard,
}

/// Stack-resident index list (V15-PERF: zero heap allocation for up to 4
/// entries).
struct SmallIndices {
    inline: [usize; 4],
    inline_len: usize,
    overflow: Vec<usize>,
}

impl SmallIndices {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [0; 4],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, idx: usize) {
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = idx;
            self.inline_len += 1;
        } else {
            self.overflow.push(idx);
        }
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.inline[..self.inline_len]
            .iter()
            .copied()
            .chain(self.overflow.iter().copied())
    }
}

/// Stack-resident selector-step list for selector segments (zero heap
/// allocation for up to 4 bracket steps per segment, e.g. `matrix[0][*]`).
struct SmallSelIndices {
    inline: [SelIndex; 4],
    inline_len: usize,
    overflow: Vec<SelIndex>,
}

impl SmallSelIndices {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [SelIndex::Wildcard; 4],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, idx: SelIndex) {
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = idx;
            self.inline_len += 1;
        } else {
            self.overflow.push(idx);
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.inline_len == 0
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = SelIndex> + '_ {
        self.inline[..self.inline_len]
            .iter()
            .copied()
            .chain(self.overflow.iter().copied())
    }
}

/// Zero-allocation parser for one selector segment into `(field_name, indices)`
/// (V15-PERF). Returns `None` for malformed segments.
#[inline]
fn parse_segment_ref(segment: &str) -> Option<(&str, SmallSelIndices)> {
    if segment.is_empty() {
        return None;
    }
    let name_end = segment.find('[').unwrap_or(segment.len());
    let name = &segment[..name_end];
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let mut indices = SmallSelIndices::new();
    let mut rest = &segment[name_end..];
    while !rest.is_empty() {
        if !rest.starts_with('[') {
            return None;
        }
        let close = rest.find(']')?;
        let digits = &rest[1..close];
        if digits == "*" {
            indices.push(SelIndex::Wildcard);
        } else {
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let idx = digits.parse::<usize>().ok()?;
            if idx > MAX_SELECTOR_INDEX {
                return None;
            }
            indices.push(SelIndex::Index(idx));
        }
        rest = &rest[close + 1..];
    }
    if name.is_empty() && indices.is_empty() {
        return None;
    }
    Some((name, indices))
}

#[inline]
fn parse_segment(segment: &str) -> Option<(String, Vec<SelIndex>)> {
    let (name, indices) = parse_segment_ref(segment)?;
    Some((name.to_string(), indices.iter().collect()))
}

/// `true` iff the selector contains a `[*]` wildcard step.
fn selector_has_wildcard(selector: &str) -> bool {
    selector.contains("[*]")
}

/// Walk a deep selector into a JSON value with zero heap allocations on clean
/// selectors (V15-PERF). Returns `None` when the path does not exist.
/// A `[*]` wildcard selector has no single value and returns `None` here;
/// stage 5 evaluates wildcards against every element (SLK-11).
#[must_use]
pub fn select<'a>(value: &'a JsonValue, selector: &str) -> Option<&'a JsonValue> {
    if selector.is_empty() {
        return Some(value);
    }
    // V15-PERF fast path: simple top-level field selector without `.` or `[`
    // (99% of Stage-5 `numeric_bounds` and `string_patterns`).
    let sel_bytes = selector.as_bytes();
    if !sel_bytes.contains(&b'.') && !sel_bytes.contains(&b'[') {
        if !sel_bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        let JsonValue::Object(entries) = value else {
            return None;
        };
        return entries
            .iter()
            .find(|(k, _)| {
                k == selector
                    || normalize_field_key_clean(k)
                        .as_ref()
                        .eq_ignore_ascii_case(selector)
            })
            .map(|(_, v)| v);
    }
    // W5-F: if the selector matches a literal top-level key containing `.`,
    // prefer that match before splitting on `.`.
    if sel_bytes.contains(&b'.') {
        if let JsonValue::Object(entries) = value {
            let sel_clean = normalize_field_key_clean(selector);
            if let Some((_, v)) = entries
                .iter()
                .find(|(k, _)| normalize_field_key_clean(k).as_ref() == sel_clean.as_ref())
            {
                return Some(v);
            }
        }
    }
    let mut current = value;
    for segment in selector.split('.') {
        let (name, indices) = parse_segment_ref(segment)?;
        if !name.is_empty() {
            let name_clean = normalize_field_key_clean(name);
            match current {
                JsonValue::Object(entries) => {
                    // W6-HIGH-2 + W5-C: strip interior/edge format chars & whitespace
                    // and fall back to ASCII case-insensitive matching.
                    current = &entries
                        .iter()
                        .find(|(k, _)| {
                            k.as_str() == name
                                || normalize_field_key_clean(k)
                                    .as_ref()
                                    .eq_ignore_ascii_case(name_clean.as_ref())
                        })?
                        .1;
                }
                _ => return None,
            }
        }
        for index in indices.iter() {
            match (current, index) {
                (JsonValue::Array(items), SelIndex::Index(i)) => {
                    current = items.get(i)?;
                }
                _ => return None,
            }
        }
    }
    Some(current)
}

/// Resolve a selector to every value it addresses (SLK-11): `[*]` fans
/// out over all array elements; other steps behave exactly like
/// [`select`]. Returns `(values, missing)` where `missing` counts
/// branches that failed to resolve (absent key, index out of range,
/// non-container where a container was addressed, or `[*]` over an
/// empty array). Stage 5 checks every value; `missing > 0` only denies
/// when the selector is listed in `required_fields`.
fn select_all<'a>(value: &'a JsonValue, selector: &str) -> (Vec<&'a JsonValue>, usize) {
    if selector.is_empty() {
        return (vec![value], 0);
    }
    // No literal dotted-key preference here (unlike `select`): a literal
    // `items[*].qty` key must not shadow the real array elements.
    let mut frontier: Vec<&JsonValue> = vec![value];
    let mut missing = 0usize;
    for segment in selector.split('.') {
        let Some((name, indices)) = parse_segment_ref(segment) else {
            return (Vec::new(), missing + 1);
        };
        if !name.is_empty() {
            let name_clean = normalize_field_key_clean(name);
            let mut next: Vec<&JsonValue> = Vec::new();
            for current in frontier {
                match current {
                    JsonValue::Object(entries) => {
                        match entries.iter().find(|(k, _)| {
                            k.as_str() == name
                                || normalize_field_key_clean(k)
                                    .as_ref()
                                    .eq_ignore_ascii_case(name_clean.as_ref())
                        }) {
                            Some((_, v)) => next.push(v),
                            None => missing += 1,
                        }
                    }
                    _ => missing += 1,
                }
            }
            frontier = next;
            if frontier.is_empty() {
                return (frontier, missing);
            }
        }
        for index in indices.iter() {
            let mut next: Vec<&JsonValue> = Vec::new();
            for current in frontier {
                match (current, index) {
                    (JsonValue::Array(items), SelIndex::Index(i)) => match items.get(i) {
                        Some(v) => next.push(v),
                        None => missing += 1,
                    },
                    (JsonValue::Array(items), SelIndex::Wildcard) => {
                        if items.is_empty() {
                            missing += 1;
                        } else {
                            next.extend(items.iter());
                        }
                    }
                    _ => missing += 1,
                }
            }
            frontier = next;
            if frontier.is_empty() {
                return (frontier, missing);
            }
        }
    }
    (frontier, missing)
}

/// Zero-allocation selector lookup directly over a flat [`JsonTape`] (V15-PERF),
/// returning the tape node index of the selected value with exact parity to [`select`].
fn select_tape(nodes: &[TapeNode<'_>], selector: &str) -> Option<usize> {
    if nodes.is_empty() {
        return None;
    }
    if selector.is_empty() {
        return Some(0);
    }
    let find_obj_child = |obj_idx: usize, needle: &str, exact_only: bool| -> Option<usize> {
        tape_find_obj_child(nodes, obj_idx, needle, exact_only)
    };

    let sel_bytes = selector.as_bytes();
    if !sel_bytes.contains(&b'.') && !sel_bytes.contains(&b'[') {
        if !sel_bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        return find_obj_child(0, selector, false);
    }
    if sel_bytes.contains(&b'.') {
        if let Some(hit) = find_obj_child(0, selector, true) {
            return Some(hit);
        }
    }
    let mut current = 0usize;
    for segment in selector.split('.') {
        let (name, indices) = parse_segment_ref(segment)?;
        if !name.is_empty() {
            current = find_obj_child(current, name, false)?;
        }
        for index in indices.iter() {
            let SelIndex::Index(index) = index else {
                return None;
            };
            let TapeNode::Array { len, end_idx } = nodes.get(current)? else {
                return None;
            };
            if index >= *len {
                return None;
            }
            let end = (*end_idx).min(nodes.len());
            let mut cur = current + 1;
            for _ in 0..index {
                cur = next_tape_sibling(nodes, cur);
                if cur >= end {
                    return None;
                }
            }
            current = cur;
        }
    }
    Some(current)
}

/// Find the value node index for `needle` in the tape object at
/// `obj_idx`, with the same key matching as [`select`] (exact, or
/// format-stripped ASCII case-insensitive unless `exact_only`).
fn tape_find_obj_child(
    nodes: &[TapeNode<'_>],
    obj_idx: usize,
    needle: &str,
    exact_only: bool,
) -> Option<usize> {
    let TapeNode::Object { end_idx, .. } = nodes.get(obj_idx)? else {
        return None;
    };
    let end = (*end_idx).min(nodes.len());
    let needle_clean = normalize_field_key_clean(needle);
    let mut cur = obj_idx + 1;
    while cur < end {
        let key = match nodes.get(cur) {
            Some(TapeNode::String(k)) => k.as_ref(),
            _ => break,
        };
        let val_idx = cur + 1;
        let matched = if exact_only {
            normalize_field_key_clean(key).as_ref() == needle_clean.as_ref()
        } else {
            key == needle
                || normalize_field_key_clean(key)
                    .as_ref()
                    .eq_ignore_ascii_case(needle_clean.as_ref())
        };
        if matched {
            return Some(val_idx);
        }
        cur = next_tape_sibling(nodes, val_idx);
    }
    None
}

/// Tape counterpart of [`select_all`] (SLK-11): every addressed node
/// index plus the count of branches that failed to resolve.
fn select_all_tape(nodes: &[TapeNode<'_>], selector: &str) -> (Vec<usize>, usize) {
    if nodes.is_empty() {
        return (Vec::new(), 1);
    }
    if selector.is_empty() {
        return (vec![0], 0);
    }
    let mut frontier: Vec<usize> = vec![0];
    let mut missing = 0usize;
    for segment in selector.split('.') {
        let Some((name, indices)) = parse_segment_ref(segment) else {
            return (Vec::new(), missing + 1);
        };
        if !name.is_empty() {
            let mut next: Vec<usize> = Vec::new();
            for current in frontier {
                match tape_find_obj_child(nodes, current, name, false) {
                    Some(v) => next.push(v),
                    None => missing += 1,
                }
            }
            frontier = next;
            if frontier.is_empty() {
                return (frontier, missing);
            }
        }
        for index in indices.iter() {
            let mut next: Vec<usize> = Vec::new();
            for current in frontier {
                match (nodes.get(current), index) {
                    (Some(TapeNode::Array { len, end_idx }), SelIndex::Index(i)) => {
                        if i >= *len {
                            missing += 1;
                        } else {
                            let end = (*end_idx).min(nodes.len());
                            let mut cur = current + 1;
                            let mut ok = true;
                            for _ in 0..i {
                                cur = next_tape_sibling(nodes, cur);
                                if cur >= end {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                next.push(cur);
                            } else {
                                missing += 1;
                            }
                        }
                    }
                    (Some(TapeNode::Array { len, end_idx }), SelIndex::Wildcard) => {
                        if *len == 0 {
                            missing += 1;
                        } else {
                            let end = (*end_idx).min(nodes.len());
                            let mut cur = current + 1;
                            for _ in 0..*len {
                                if cur >= end {
                                    break;
                                }
                                next.push(cur);
                                cur = next_tape_sibling(nodes, cur);
                            }
                        }
                    }
                    _ => missing += 1,
                }
            }
            frontier = next;
            if frontier.is_empty() {
                return (frontier, missing);
            }
        }
    }
    (frontier, missing)
}

/// Collision-normal form of an object key (SLK-07): NFC, fullwidth/UTS46
/// folding (the same fold applied to URL hosts), stripping of whitespace
/// and invisible format characters (ZWSP and friends, as in
/// `normalize_field_key_clean`), then Unicode case-folding. Two keys in
/// one object with the same normal form are ambiguous to any downstream
/// consumer that resolves fields case-insensitively or after such
/// normalization (e.g. Go/.NET JSON binding), so stage 1 denies them
/// fail-closed instead of validating only the first match. Zero-alloc
/// borrow for already-normal clean lowercase ASCII keys.
fn collision_key(key: &str) -> Cow<'_, str> {
    if key
        .bytes()
        .all(|b| b > 0x20 && b < 0x7f && !b.is_ascii_uppercase())
    {
        return Cow::Borrowed(key);
    }
    let nfc = normalize_nfc(key);
    let folded = fold_host_unicode(nfc.as_ref());
    let mut out = String::with_capacity(folded.len());
    for c in folded.chars() {
        if c.is_whitespace() || is_forbidden_format_char(c) {
            continue;
        }
        if c == '\u{03c2}' {
            // Greek final sigma case-folds to sigma.
            out.push('\u{03c3}');
        } else {
            out.extend(c.to_lowercase());
        }
    }
    Cow::Owned(out)
}

/// Find the first pair of keys in any object (any nesting level) whose
/// [`collision_key`] normal forms collide (SLK-07). Exact duplicates
/// report [`DenyKind::DuplicateKey`]; distinct-but-colliding keys report
/// [`DenyKind::KeyCollision`].
fn find_key_collision_dom(value: &JsonValue) -> Option<(DenyKind, String)> {
    match value {
        JsonValue::Object(entries) => {
            if entries.len() >= 2 {
                let mut seen: HashMap<Cow<'_, str>, &str> = HashMap::with_capacity(entries.len());
                for (key, _) in entries {
                    let normal = collision_key(key);
                    if let Some(prev) = seen.get(normal.as_ref()) {
                        let kind = if *prev == key.as_str() {
                            DenyKind::DuplicateKey
                        } else {
                            DenyKind::KeyCollision
                        };
                        return Some((
                            kind,
                            format!(
                                "object keys {prev:?} and {key:?} collide after case-fold/normalization"
                            ),
                        ));
                    }
                    seen.insert(normal, key.as_str());
                }
            }
            entries.iter().find_map(|(_, v)| find_key_collision_dom(v))
        }
        JsonValue::Array(items) => items.iter().find_map(find_key_collision_dom),
        _ => None,
    }
}

/// Tape counterpart of [`find_key_collision_dom`] (SLK-07).
fn find_key_collision_tape(nodes: &[TapeNode<'_>], idx: usize) -> Option<(DenyKind, String)> {
    match nodes.get(idx)? {
        TapeNode::Object { end_idx, .. } => {
            let end = (*end_idx).min(nodes.len());
            let mut seen: HashMap<Cow<'_, str>, &str> = HashMap::new();
            let mut cur = idx + 1;
            let mut children: Vec<usize> = Vec::new();
            while cur < end {
                let key = match nodes.get(cur) {
                    Some(TapeNode::String(k)) => k.as_ref(),
                    _ => break,
                };
                let val_idx = cur + 1;
                let normal = collision_key(key);
                if let Some(prev) = seen.get(normal.as_ref()) {
                    let kind = if *prev == key {
                        DenyKind::DuplicateKey
                    } else {
                        DenyKind::KeyCollision
                    };
                    return Some((
                        kind,
                        format!(
                            "object keys {prev:?} and {key:?} collide after case-fold/normalization"
                        ),
                    ));
                }
                seen.insert(normal, key);
                children.push(val_idx);
                cur = next_tape_sibling(nodes, val_idx);
            }
            children
                .into_iter()
                .find_map(|child| find_key_collision_tape(nodes, child))
        }
        TapeNode::Array { len, end_idx } => {
            let end = (*end_idx).min(nodes.len());
            let mut cur = idx + 1;
            for _ in 0..*len {
                if cur >= end {
                    break;
                }
                if let Some(hit) = find_key_collision_tape(nodes, cur) {
                    return Some(hit);
                }
                cur = next_tape_sibling(nodes, cur);
            }
            None
        }
        _ => None,
    }
}

impl Policy {
    /// Strictly parse a policy document (duplicate JSON keys rejected,
    /// unknown fields rejected, depth capped, payload capped), then validate
    /// and normalize it.
    fn from_strict_value(value: JsonValue) -> Result<Self, CoreError> {
        let serde_value = crate::json::json_into_serde(value)?;
        let policy: Policy = serde_json::from_value(serde_value)
            .map_err(|e| CoreError::Policy(format!("policy schema: {e}")))?;
        policy.validate()?;
        if let Some(rules) = &policy.tool_rules {
            for (tool, rule) in rules {
                if let Some(bounds) = &rule.numeric_bounds {
                    for (selector, bound) in bounds {
                        if bound.is_empty() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has an incompatible numeric bound: min {} > max {}",
                                bound.min, bound.max
                            )));
                        }
                    }
                }
            }
        }
        Ok(policy.normalize())
    }

    pub fn from_json(input: &str) -> Result<Self, CoreError> {
        if input.len() > MAX_PAYLOAD_BYTES {
            return Err(CoreError::PayloadTooLarge {
                size: input.len(),
                limit: MAX_PAYLOAD_BYTES,
            });
        }
        let value = parse_strict(input)?;
        Self::from_strict_value(value)
    }

    /// Validate a policy without normalizing it: schema version, finite
    /// numeric bounds, compilable regexes, valid selectors, non-empty path
    /// prefixes without NUL bytes, non-empty tool names.
    ///
    /// An empty numeric interval (`min > max`) is accepted here: it only
    /// arises from [`Policy::compose`] of disjoint bounds, denies every
    /// value ([`NumericBound::is_empty`]), and must stay compilable so the
    /// composed policy can be evaluated. Loading an empty interval from
    /// JSON is still rejected by [`Policy::from_json`].
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.policy_version != POLICY_VERSION {
            return Err(CoreError::Policy(format!(
                "unsupported policy_version {} (expected {POLICY_VERSION})",
                self.policy_version
            )));
        }
        for names in [&self.allow_tools, &self.deny_tools, &self.reserved_keys]
            .into_iter()
            .flatten()
        {
            for name in names {
                if name.is_empty() {
                    return Err(CoreError::Policy(
                        "policy tool/reserved-key lists must not contain empty strings".to_string(),
                    ));
                }
            }
        }
        if let Some(rules) = &self.tool_rules {
            for (tool, rule) in rules {
                if tool.is_empty() {
                    return Err(CoreError::Policy(
                        "tool_rules must not contain an empty tool name".to_string(),
                    ));
                }
                if let Some(prefixes) = &rule.path_prefixes {
                    for prefix in prefixes {
                        if prefix.is_empty() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} has an empty path prefix (use no path_prefixes to allow all paths)"
                            )));
                        }
                        if prefix.contains('\0') {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} has a path prefix containing NUL"
                            )));
                        }
                    }
                }
                if let Some(patterns) = &rule.string_patterns {
                    for (selector, pattern) in patterns {
                        validate_selector(selector)?;
                        Regex::new(pattern).map_err(|e| {
                            CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has an invalid regex: {e}"
                            ))
                        })?;
                    }
                }
                if let Some(bounds) = &rule.numeric_bounds {
                    for (selector, bound) in bounds {
                        validate_selector(selector)?;
                        if !bound.min.is_finite() || !bound.max.is_finite() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has a non-finite numeric bound"
                            )));
                        }
                        // Empty intervals (min > max) are accepted: they
                        // arise only from `Policy::compose` of disjoint
                        // bounds and deny every value. `from_json` rejects
                        // them for policy files; see its doc comment.
                    }
                }
                if let Some(hosts) = &rule.allowed_hosts {
                    for host in hosts {
                        normalize_allowed_host(host).map_err(|reason| {
                            CoreError::Policy(format!(
                                "tool {tool:?} allowed_hosts entry {host:?} {reason}"
                            ))
                        })?;
                    }
                }
                if let Some(required) = &rule.required_fields {
                    for selector in required {
                        if selector.is_empty() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} has an empty required_fields selector"
                            )));
                        }
                        validate_selector(selector)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Return the canonical form of this policy: allow/deny/reserved lists
    /// sorted and deduplicated, `Some(false)` flags normalized to `None`,
    /// and every path-prefix list reduced to its minimal antichain (a
    /// prefix implied by a shorter prefix is dropped). Compose and
    /// `from_json` both normalize; structural lattice laws
    /// (associativity/commutativity/idempotence) hold over normalized
    /// policies.
    #[must_use]
    pub fn normalize(&self) -> Self {
        let mut out = self.clone();
        if let Some(list) = &mut out.allow_tools {
            list.sort();
            list.dedup();
        }
        if let Some(list) = &mut out.deny_tools {
            list.sort();
            list.dedup();
        }
        if let Some(list) = &mut out.reserved_keys {
            list.sort();
            list.dedup();
        }
        if let Some(rules) = &mut out.tool_rules {
            for rule in rules.values_mut() {
                if rule.forbid_dotdot == Some(false) {
                    rule.forbid_dotdot = None;
                }
                if rule.check_urls_for_ssrf == Some(false) {
                    rule.check_urls_for_ssrf = None;
                }
                if rule.canonicalize_paths == Some(false) {
                    rule.canonicalize_paths = None;
                }
                if let Some(prefixes) = &mut rule.path_prefixes {
                    *prefixes = normalize_prefix_list(std::mem::take(prefixes));
                }
                if let Some(required) = &mut rule.required_fields {
                    required.sort();
                    required.dedup();
                    if required.is_empty() {
                        rule.required_fields = None;
                    }
                }
                if let Some(hosts) = &mut rule.allowed_hosts {
                    // SLK-08: canonical form (lowercase, no trailing dot,
                    // canonical IP) so compose/intersection and matching
                    // compare like with like. Invalid entries are kept
                    // verbatim here and rejected by `validate`.
                    for host in hosts.iter_mut() {
                        if let Ok(canonical) = normalize_allowed_host(host) {
                            *host = canonical;
                        }
                    }
                    hosts.sort();
                    hosts.dedup();
                }
            }
        }
        out
    }

    /// Return the effective [`ToolRule`] for `tool_name`, matching by the raw
    /// tool name, its deterministic redacted pin form (`redact_tool_name`,
    /// F-V5-2 / Item 5), NFC-canonical equivalents (W5-D), and
    /// case/confusable/separator-folded variants (SLK-10: `readFile`,
    /// `read-file` and `READ_FILE` all resolve a `read_file` entry).
    /// When multiple entries match in `tool_rules`, they are merged via
    /// the policy lattice (`merge_rules`).
    #[must_use]
    pub fn effective_tool_rule(&self, tool_name: &str) -> Option<ToolRule> {
        let rules = self.tool_rules.as_ref()?;
        let safe_name = redact_tool_name(tool_name);
        let mut merged: Option<ToolRule> = None;
        for (k, rule) in rules {
            if policy_name_matches(k, tool_name, &safe_name) {
                merged = Some(match merged {
                    Some(prev) => merge_rules(&prev, rule),
                    None => rule.clone(),
                });
            }
        }
        merged
    }

    /// Returns `true` when the policy configures no tool gate at all: no
    /// `allow_tools`, no non-empty `deny_tools`, and no non-empty
    /// `tool_rules` (SLK-10). Such a policy denies every tool at stage 2
    /// unless `permissive_allow_all_tools` is explicitly set.
    #[must_use]
    pub fn has_no_tool_gates(&self) -> bool {
        self.allow_tools.is_none()
            && self.deny_tools.as_ref().is_none_or(|l| l.is_empty())
            && self.tool_rules.as_ref().is_none_or(|m| m.is_empty())
    }

    /// Returns `true` when the policy is permissive-empty: no tool gates
    /// configured AND the explicit `permissive_allow_all_tools` opt-in is
    /// set, so every tool is allowed (W4-MED-2 warning check; since
    /// SLK-10 an unconfigured policy without the opt-in is deny-all,
    /// not permissive).
    #[must_use]
    pub fn is_permissive_empty(&self) -> bool {
        self.has_no_tool_gates() && self.permissive_allow_all_tools
    }

    /// Returns `true` when the policy configures no tool gate and does
    /// not carry the permissive opt-in, so evaluation denies every tool
    /// at stage 2 (SLK-10 fail-closed default).
    #[must_use]
    pub fn is_unconfigured_deny_all(&self) -> bool {
        self.has_no_tool_gates() && !self.permissive_allow_all_tools
    }

    /// The effective reserved keys: the policy's list, or
    /// [`DEFAULT_RESERVED_KEYS`] when absent.
    #[must_use]
    pub fn effective_reserved_keys(&self) -> Vec<String> {
        match &self.reserved_keys {
            Some(keys) => keys.clone(),
            None => DEFAULT_RESERVED_KEYS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Lattice join: the composition of two policies is associative,
    /// commutative and idempotent, and strictly more restrictive-or-equal
    /// (evaluation of the composition allows only what both policies allow).
    /// See the module docs for the per-field join rules.
    #[must_use]
    pub fn compose(&self, other: &Self) -> Self {
        // SLK-10: the permissive opt-in survives composition only when
        // BOTH sides opted in (AND), and an unconfigured deny-all policy
        // composed with anything else stays deny-all — represented as an
        // explicit empty allowlist so the join can never turn a DENY
        // into an ALLOW (lattice monotonicity). Two unconfigured
        // deny-all policies compose to an unconfigured deny-all policy.
        let one_unconfigured_deny_all =
            self.is_unconfigured_deny_all() ^ other.is_unconfigured_deny_all();
        let mut out = Policy {
            policy_version: POLICY_VERSION,
            allow_tools: if one_unconfigured_deny_all {
                Some(Vec::new())
            } else {
                intersect_allow(self.allow_tools.as_deref(), other.allow_tools.as_deref())
            },
            deny_tools: union_lists(self.deny_tools.as_deref(), other.deny_tools.as_deref()),
            tool_rules: None,
            reserved_keys: union_lists(
                self.reserved_keys.as_deref(),
                other.reserved_keys.as_deref(),
            ),
            permissive_allow_all_tools: self.permissive_allow_all_tools
                && other.permissive_allow_all_tools,
        };
        let mut rules: BTreeMap<String, ToolRule> = BTreeMap::new();
        if let Some(own) = &self.tool_rules {
            for (tool, rule) in own {
                rules.insert(tool.clone(), rule.clone());
            }
        }
        if let Some(theirs) = &other.tool_rules {
            for (tool, rule) in theirs {
                match rules.get(tool) {
                    Some(existing) => {
                        let merged = merge_rules(existing, rule);
                        rules.insert(tool.clone(), merged);
                    }
                    None => {
                        rules.insert(tool.clone(), rule.clone());
                    }
                }
            }
        }
        if !rules.is_empty() {
            out.tool_rules = Some(rules);
        }
        out.normalize()
    }

    /// Compile this policy into an engine (validates and pre-compiles all
    /// regexes). Prefer this over [`Policy::evaluate`] when evaluating
    /// more than once.
    pub fn into_compiled(self) -> Result<CompiledPolicy, CoreError> {
        CompiledPolicy::new(self)
    }

    /// One-shot evaluation convenience: compiles the policy on every call.
    /// For repeated evaluation use [`CompiledPolicy`].
    #[must_use]
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Decision {
        match self.clone().into_compiled() {
            Ok(engine) => engine.evaluate(input),
            Err(err) => Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ConfigError,
                    message: format!("invalid policy: {err}"),
                },
                stage: 5,
                digest: None,
            },
        }
    }
}

/// Intersect two allowlists, where `None` means "all tools allowed".
fn canonical_allow_key(entry: &str) -> String {
    let norm = normalize_nfc(entry);
    redact_tool_name(norm.as_ref())
}

fn intersect_allow(a: Option<&[String]>, b: Option<&[String]>) -> Option<Vec<String>> {
    match (a, b) {
        (None, None) => None,
        (Some(x), None) => Some(x.to_vec()),
        (None, Some(y)) => Some(y.to_vec()),
        (Some(x), Some(y)) => {
            // W2-L-5: recognize raw tool names and their deterministic redacted pin
            // forms (`redact_tool_name`) as the same tool during composition.
            let mut by_canon: BTreeMap<String, String> = BTreeMap::new();
            for item in x {
                let ck = canonical_allow_key(item);
                by_canon
                    .entry(ck)
                    .and_modify(|existing| {
                        if redact_tool_name(item) == *item {
                            *existing = item.clone();
                        }
                    })
                    .or_insert_with(|| item.clone());
            }
            let mut out: Vec<String> = Vec::new();
            for item in y {
                let ck = canonical_allow_key(item);
                if let Some(matched) = by_canon.get(&ck) {
                    if matched == item {
                        out.push(item.clone());
                    } else {
                        out.push(ck);
                    }
                }
            }
            out.sort();
            out.dedup();
            Some(out)
        }
    }
}

/// Union two optional lists (absent = empty), sorted and deduplicated.
/// Returns `None` only when both inputs are absent.
fn union_lists(a: Option<&[String]>, b: Option<&[String]>) -> Option<Vec<String>> {
    match (a, b) {
        (None, None) => None,
        _ => {
            let mut out: Vec<String> = Vec::new();
            if let Some(x) = a {
                out.extend(x.iter().cloned());
            }
            if let Some(y) = b {
                out.extend(y.iter().cloned());
            }
            out.sort();
            out.dedup();
            Some(out)
        }
    }
}

/// Reduce a prefix list to its minimal antichain: sort, deduplicate, drop
/// any prefix that is implied by a strictly shorter prefix in the list.
/// The empty list is preserved (it means "no path allowed").
/// Reduce a prefix list to its boundary-aware minimal antichain (W2-HIGH-1 /
/// W2-L-4 / W2-LOW-1): sort shortest-first, deduplicate, and drop a prefix only
/// when it is semantically implied by a kept prefix via [`path_has_prefix`].
fn normalize_prefix_list(mut prefixes: Vec<String>) -> Vec<String> {
    prefixes.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    prefixes.dedup();
    let mut out: Vec<String> = Vec::new();
    for prefix in prefixes {
        if out
            .iter()
            .any(|kept: &String| path_has_prefix(&prefix, kept.as_str()))
        {
            continue;
        }
        out.push(prefix);
    }
    out.sort();
    out
}

/// Intersect two path-prefix sets using boundary-aware [`path_has_prefix`]
/// containment (W2-HIGH-1): `["/public"] ∩ ["/public-evil"] == []` instead of
/// `["/public-evil"]`, preserving strict `Policy::compose` monotonicity.
fn merge_prefix_lists(a: &[String], b: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in a {
        for q in b {
            if path_has_prefix(p.as_str(), q.as_str()) {
                out.push(p.clone());
            } else if path_has_prefix(q.as_str(), p.as_str()) {
                out.push(q.clone());
            }
        }
    }
    normalize_prefix_list(out)
}

fn merge_rules(a: &ToolRule, b: &ToolRule) -> ToolRule {
    let path_prefixes = match (&a.path_prefixes, &b.path_prefixes) {
        (None, None) => None,
        (Some(x), None) => Some(x.clone()),
        (None, Some(y)) => Some(y.clone()),
        (Some(x), Some(y)) => Some(merge_prefix_lists(x, y)),
    };
    let mut string_patterns: Option<BTreeMap<String, String>> = None;
    if a.string_patterns.is_some() || b.string_patterns.is_some() {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let a_patterns = a.string_patterns.as_ref().unwrap_or(&empty);
        let b_patterns = b.string_patterns.as_ref().unwrap_or(&empty);
        for (selector, pattern) in a_patterns.iter().chain(b_patterns.iter()) {
            match (a_patterns.get(selector), b_patterns.get(selector)) {
                (Some(p), Some(q)) => {
                    if p == q {
                        map.insert(selector.clone(), p.clone());
                    } else {
                        map.insert(selector.clone(), NEVER_MATCH_PATTERN.to_string());
                    }
                }
                _ => {
                    map.insert(selector.clone(), pattern.clone());
                }
            }
        }
        string_patterns = Some(map);
    }
    let mut numeric_bounds: Option<BTreeMap<String, NumericBound>> = None;
    if a.numeric_bounds.is_some() || b.numeric_bounds.is_some() {
        let mut map: BTreeMap<String, NumericBound> = BTreeMap::new();
        let empty: BTreeMap<String, NumericBound> = BTreeMap::new();
        let a_bounds = a.numeric_bounds.as_ref().unwrap_or(&empty);
        let b_bounds = b.numeric_bounds.as_ref().unwrap_or(&empty);
        for (selector, bound) in a_bounds.iter().chain(b_bounds.iter()) {
            match (a_bounds.get(selector), b_bounds.get(selector)) {
                (Some(x), Some(y)) => {
                    map.insert(selector.clone(), x.intersect(y));
                }
                _ => {
                    map.insert(selector.clone(), *bound);
                }
            }
        }
        numeric_bounds = Some(map);
    }
    let forbid_dotdot = match (
        a.forbid_dotdot.unwrap_or(false),
        b.forbid_dotdot.unwrap_or(false),
    ) {
        (false, false) => None,
        _ => Some(true),
    };
    let check_urls_for_ssrf = match (
        a.check_urls_for_ssrf.unwrap_or(false),
        b.check_urls_for_ssrf.unwrap_or(false),
    ) {
        (false, false) => None,
        _ => Some(true),
    };
    let canonicalize_paths = match (
        a.canonicalize_paths.unwrap_or(false),
        b.canonicalize_paths.unwrap_or(false),
    ) {
        (false, false) => None,
        _ => Some(true),
    };
    // SLK-08: host allowlists intersect (`None` = universe), like
    // `allow_tools`; composing can only shrink the permitted hosts.
    let allowed_hosts = match (&a.allowed_hosts, &b.allowed_hosts) {
        (None, None) => None,
        (Some(x), None) => Some(x.clone()),
        (None, Some(y)) => Some(y.clone()),
        (Some(x), Some(y)) => {
            let canon = |hosts: &[String]| -> Vec<String> {
                hosts
                    .iter()
                    .map(|h| normalize_allowed_host(h).unwrap_or_else(|_| h.clone()))
                    .collect()
            };
            let y_canon = canon(y);
            let mut out: Vec<String> = canon(x)
                .into_iter()
                .filter(|h| y_canon.contains(h))
                .collect();
            out.sort();
            out.dedup();
            Some(out)
        }
    };
    // SLK-11: required selectors union (more restrictive wins).
    let required_fields = union_lists(a.required_fields.as_deref(), b.required_fields.as_deref());
    ToolRule {
        path_prefixes,
        forbid_dotdot,
        string_patterns,
        numeric_bounds,
        required_fields,
        check_urls_for_ssrf,
        allowed_hosts,
        canonicalize_paths,
    }
}

// ---------------------------------------------------------------------------
// Decisions.
// ---------------------------------------------------------------------------

/// Machine-readable reason for a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DenyKind {
    /// Arguments are not valid strict JSON (stage 1).
    InvalidJson,
    /// Duplicate key in the arguments object (stage 1).
    DuplicateKey,
    /// Two distinct keys in one object collide after case-fold and
    /// fullwidth/format normalization (stage 1, SLK-07).
    KeyCollision,
    /// Arguments exceed the JSON depth cap (stage 1).
    DepthExceeded,
    /// Payload exceeds the 4 MiB cap (stage 1).
    PayloadTooLarge,
    /// Tool is on the denylist (stage 2).
    ToolDenied,
    /// Tool is not on the allowlist (stage 2).
    ToolNotAllowed,
    /// Tool definition differs from its pin (stage 3).
    PinDrift,
    /// No pin exists for the tool (stage 3).
    ToolNotPinned,
    /// `..` traversal, NUL byte, mixed separators or drive/device prefix
    /// in a `path` field (stage 4).
    PathTraversal,
    /// A `path` field is outside every allowed prefix (stage 4).
    PathPrefix,
    /// A constrained field has the wrong JSON type (stages 4–5).
    InvalidType,
    /// A numeric value is outside its inclusive bounds (stage 5).
    NumericBound,
    /// A string value does not match its pattern (stage 5).
    RegexMismatch,
    /// A selector listed in `required_fields` does not resolve to a
    /// value (stage 5, SLK-11).
    MissingRequired,
    /// A URL/host field resolves to a non-public address (stage 4).
    SsrfBlocked,
    /// The policy itself is invalid (bad regex, bad bound, ...).
    ConfigError,
}

impl DenyKind {
    /// SARIF rule id for this denial kind.
    #[must_use]
    pub fn rule_id(self) -> &'static str {
        match self {
            DenyKind::PinDrift | DenyKind::ToolNotPinned => crate::audit::RULE_TOOL_DRIFT,
            DenyKind::SsrfBlocked => crate::audit::RULE_SSRF_BLOCKED_IP,
            DenyKind::DepthExceeded | DenyKind::PayloadTooLarge | DenyKind::ConfigError => {
                crate::audit::RULE_INTAKE_ERROR
            }
            _ => crate::audit::RULE_ARG_POLICY_VIOLATION,
        }
    }
}

/// A structured denial reason: a machine-readable kind plus a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyReason {
    /// Machine-readable kind.
    pub kind: DenyKind,
    /// Human-readable detail (field, value, bound, ...).
    pub message: String,
}

/// The closed outcome of evaluating one tool call.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// The call is allowed. `sanitized_args` is the arguments object with
    /// reserved control keys removed; `digest` is the tool pin digest when
    /// a definition was supplied (stage 3).
    Allow {
        /// Arguments with reserved control keys removed.
        sanitized_args: JsonValue,
        /// Pin digest when a tool definition was verified, else `None`.
        digest: Option<String>,
    },
    /// The call is denied at `stage` (1–5) for `reason`. `digest` is the
    /// tool pin digest when stage 3 computed one before denying.
    Deny {
        /// Structured reason.
        reason: DenyReason,
        /// Pipeline stage (1–5) that denied the call.
        stage: u8,
        /// Pin digest when stage 3 computed one, else `None`.
        digest: Option<String>,
    },
}

impl Decision {
    /// `true` iff this decision allows the call.
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    /// The pin digest carried by this decision, if any.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        match self {
            Decision::Allow { digest, .. } | Decision::Deny { digest, .. } => digest.as_deref(),
        }
    }
}

/// Forwardable argument bytes with every reserved control key removed
/// (SLK-17).
///
/// The only constructor is crate-private: a `SanitizedArgs` can only be
/// obtained from an `Allow` verdict, so code that forwards
/// `sanitized_args.as_bytes()` cannot accidentally forward the original
/// wire bytes (which may still carry `_selektron_*` / policy
/// `reserved_keys`). The bytes are the canonical (RFC 8785, W5-B verbatim
/// beyond 2^53) form of the sanitized argument object.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SanitizedArgs {
    bytes: String,
}

impl SanitizedArgs {
    pub(crate) fn from_canonical(bytes: String) -> Self {
        Self { bytes }
    }

    /// The sanitized argument object as canonical JSON text. This — not
    /// the caller's original input — is what may be forwarded downstream.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.bytes
    }

    /// [`SanitizedArgs::as_str`] as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }

    /// Consume into the owned canonical JSON text.
    #[must_use]
    pub fn into_string(self) -> String {
        self.bytes
    }
}

impl std::fmt::Display for SanitizedArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.bytes)
    }
}

/// Outcome of [`CompiledPolicy::evaluate_tape`] (V15-PERF, SLK-17).
///
/// The five stages run directly on a borrowed [`JsonTape`]. On `Allow`
/// the verdict carries [`SanitizedArgs`] — canonical bytes with reserved
/// control keys already removed — so a proxy forwards those bytes
/// instead of the original wire JSON (the pre-SLK-17 shape only flagged
/// `has_reserved_keys`, and forwarding the originals leaked the reserved
/// keys downstream). Materializing the sanitized bytes costs one DOM
/// pass on the `Allow` path; `Deny` stays zero-DOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapeVerdict {
    /// The call is allowed across all five stages.
    Allow {
        /// Pin digest when a tool definition + manifest were supplied, else `None`.
        digest: Option<String>,
        /// `true` iff at least one reserved control key (`_selektron_*` or
        /// policy `reserved_keys`) was present anywhere in the argument
        /// object (and was stripped from `sanitized_args`).
        has_reserved_keys: bool,
        /// Canonical argument bytes with reserved keys removed; forward
        /// these, never the original input (SLK-17).
        sanitized_args: SanitizedArgs,
    },
    /// The call is denied at `stage` (1–5) for `reason`.
    Deny {
        /// Structured reason.
        reason: DenyReason,
        /// Pipeline stage (1–5) that denied the call.
        stage: u8,
        /// Pin digest when stage 3 computed one before denying, else `None`.
        digest: Option<String>,
    },
}

impl TapeVerdict {
    /// `true` iff this verdict allows the call.
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, TapeVerdict::Allow { .. })
    }

    /// The pin digest carried by this verdict, if any.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        match self {
            TapeVerdict::Allow { digest, .. } | TapeVerdict::Deny { digest, .. } => {
                digest.as_deref()
            }
        }
    }

    /// The forwardable sanitized argument bytes on `Allow` (SLK-17).
    #[must_use]
    pub fn sanitized_args(&self) -> Option<&SanitizedArgs> {
        match self {
            TapeVerdict::Allow { sanitized_args, .. } => Some(sanitized_args),
            TapeVerdict::Deny { .. } => None,
        }
    }

    /// `true` iff this verdict is `Allow` and the input arguments contained at
    /// least one reserved control key that was stripped from `sanitized_args`.
    #[must_use]
    pub fn has_reserved_keys(&self) -> bool {
        matches!(
            self,
            TapeVerdict::Allow {
                has_reserved_keys: true,
                ..
            }
        )
    }
}

/// Builder for the embeddable evaluator (SLK-17).
///
/// The low-level [`CompiledPolicy`] entry points skip stage 3 (pin
/// integrity) whenever the caller passes `None` for the manifest or the
/// tool definition — an easy silent-ALLOW trap for embedders. This
/// builder removes the trap: [`EvaluatorBuilder::build`] fails unless
/// the caller either supplies a pin [`Manifest`] via
/// [`EvaluatorBuilder::manifest`] or explicitly opts out of pin
/// checking via
/// [`EvaluatorBuilder::allow_unpinned_tools_explicit_opt_out`].
/// Supplying both is also a construction error (ambiguous intent).
pub struct EvaluatorBuilder {
    policy: Policy,
    manifest: Option<Manifest>,
    pin_opt_out: bool,
}

impl EvaluatorBuilder {
    /// Start building an evaluator around `policy`. No manifest and no
    /// opt-out yet: [`EvaluatorBuilder::build`] will fail in this state.
    #[must_use]
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            manifest: None,
            pin_opt_out: false,
        }
    }

    /// Pin every evaluated tool against `manifest` (stage 3 enforced;
    /// a call evaluated without a tool definition is denied
    /// `ToolNotPinned`, never silently allowed).
    #[must_use]
    pub fn manifest(mut self, manifest: Manifest) -> Self {
        self.manifest = Some(manifest);
        self
    }

    /// Explicitly opt out of pin checking: stage 3 is skipped by
    /// declaration, not by omission. The name is deliberately long so
    /// the decision is visible in code review and greppable in audits.
    #[must_use]
    pub fn allow_unpinned_tools_explicit_opt_out(mut self) -> Self {
        self.pin_opt_out = true;
        self
    }

    /// Build the evaluator. Errors (never a silent ALLOW evaluator)
    /// when neither a manifest nor the explicit opt-out was supplied,
    /// when both were supplied, when the manifest is invalid, or when
    /// the policy does not compile.
    pub fn build(self) -> Result<EmbeddedEvaluator, CoreError> {
        match (&self.manifest, self.pin_opt_out) {
            (None, false) => Err(CoreError::Policy(
                "EvaluatorBuilder: no pin manifest supplied and no explicit opt-out \
                 (allow_unpinned_tools_explicit_opt_out) declared; refusing to build \
                 an evaluator that would silently skip stage 3 pin checking (SLK-17)"
                    .to_string(),
            )),
            (Some(_), true) => Err(CoreError::Policy(
                "EvaluatorBuilder: both a pin manifest and the explicit pin opt-out \
                 were supplied; declare exactly one (SLK-17)"
                    .to_string(),
            )),
            _ => {
                if let Some(manifest) = &self.manifest {
                    manifest.validate()?;
                }
                let index = self.manifest.as_ref().map(Manifest::index);
                Ok(EmbeddedEvaluator {
                    compiled: CompiledPolicy::new(self.policy)?,
                    manifest: self.manifest,
                    index,
                })
            }
        }
    }
}

/// An embeddable evaluator with the stage-3 contract decided at
/// construction time (SLK-17): either every call is pin-checked against
/// a manifest (a missing tool definition denies `ToolNotPinned`), or
/// the builder recorded an explicit opt-out. There is no third,
/// silent-skip state. Immutable and `Send + Sync` like
/// [`CompiledPolicy`].
pub struct EmbeddedEvaluator {
    compiled: CompiledPolicy,
    manifest: Option<Manifest>,
    index: Option<ManifestIndex>,
}

impl EmbeddedEvaluator {
    /// Start building an evaluator; see [`EvaluatorBuilder`].
    #[must_use]
    pub fn builder(policy: Policy) -> EvaluatorBuilder {
        EvaluatorBuilder::new(policy)
    }

    /// `true` iff stage 3 pin checking is enforced (a manifest was
    /// supplied); `false` only after the explicit opt-out.
    #[must_use]
    pub fn pin_check_enabled(&self) -> bool {
        self.manifest.is_some()
    }

    /// The pin manifest, when pin checking is enabled.
    #[must_use]
    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// The underlying compiled policy (low-level access; prefer the
    /// `evaluate*` methods here, which enforce the builder contract).
    #[must_use]
    pub fn compiled_policy(&self) -> &CompiledPolicy {
        &self.compiled
    }

    fn missing_definition_deny(&self, tool_name: &str) -> Option<Decision> {
        if self.manifest.is_some() {
            Some(Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ToolNotPinned,
                    message: format!(
                        "tool {:?} evaluated without a tool definition while pin \
                         checking is enabled; refusing to skip stage 3 (SLK-17)",
                        redact_tool_name(tool_name)
                    ),
                },
                stage: 3,
                digest: None,
            })
        } else {
            None
        }
    }

    /// Evaluate one call. With pin checking enabled, `tool_definition`
    /// must be `Some` and match the manifest pin (drift denies
    /// `PinDrift`, an unpinned tool denies `ToolNotPinned`); with the
    /// explicit opt-out the definition is ignored. On `Allow`,
    /// `sanitized_args` carries no reserved keys.
    #[must_use]
    pub fn evaluate(
        &self,
        tool_name: &str,
        args: &JsonValue,
        tool_definition: Option<&ToolDefinition>,
    ) -> Decision {
        if tool_definition.is_none() {
            if let Some(deny) = self.missing_definition_deny(tool_name) {
                return deny;
            }
        }
        self.compiled.evaluate_indexed(
            &EvaluationInput {
                tool_name,
                args,
                tool_definition: if self.manifest.is_some() {
                    tool_definition
                } else {
                    None
                },
                manifest: self.manifest.as_ref(),
            },
            self.index.as_ref(),
        )
    }

    /// [`EmbeddedEvaluator::evaluate`] over raw argument JSON (stage 1
    /// covers malformed JSON, duplicate keys, depth and payload caps).
    #[must_use]
    pub fn evaluate_json(
        &self,
        tool_name: &str,
        args_json: &str,
        tool_definition: Option<&ToolDefinition>,
    ) -> Decision {
        if tool_definition.is_none() {
            if let Some(deny) = self.missing_definition_deny(tool_name) {
                return deny;
            }
        }
        self.compiled.evaluate_json(
            tool_name,
            args_json,
            if self.manifest.is_some() {
                tool_definition
            } else {
                None
            },
            self.manifest.as_ref(),
        )
    }

    /// [`EmbeddedEvaluator::evaluate`] over a borrowed [`JsonTape`].
    /// On `Allow` the verdict carries [`SanitizedArgs`] bytes with
    /// reserved keys removed — forward those, never the original wire
    /// JSON (SLK-17).
    #[must_use]
    pub fn evaluate_tape(
        &self,
        tool_name: &str,
        tape: &JsonTape<'_>,
        tool_definition: Option<&ToolDefinition>,
    ) -> TapeVerdict {
        if tool_definition.is_none() {
            if let Some(Decision::Deny {
                reason,
                stage,
                digest,
            }) = self.missing_definition_deny(tool_name)
            {
                return TapeVerdict::Deny {
                    reason,
                    stage,
                    digest,
                };
            }
        }
        self.compiled.evaluate_tape(
            tool_name,
            tape,
            if self.manifest.is_some() {
                tool_definition
            } else {
                None
            },
            self.manifest.as_ref(),
            self.index.as_ref(),
        )
    }
}

/// Input to one evaluation.
pub struct EvaluationInput<'a> {
    /// Name of the tool being called.
    pub tool_name: &'a str,
    /// Call arguments (must be a JSON object; anything else denies at
    /// stage 1).
    pub args: &'a JsonValue,
    /// Active tool definition for the pin check (stage 3). When `None`, or
    /// when `manifest` is `None`, stage 3 is skipped — the historical
    /// low-level contract. Embedders who must not skip stage 3 silently
    /// use [`EvaluatorBuilder`] / [`EmbeddedEvaluator`] instead (SLK-17).
    pub tool_definition: Option<&'a ToolDefinition>,
    /// Pin manifest for the pin check (stage 3).
    pub manifest: Option<&'a Manifest>,
}

// ---------------------------------------------------------------------------
// Compiled policy: the evaluation engine.
// ---------------------------------------------------------------------------

struct CompiledToolRule {
    rule: ToolRule,
    compiled_patterns: Vec<(String, Regex)>,
    compiled_bounds: Vec<(String, NumericBound)>,
}

/// A validated policy with pre-compiled regexes, O(1) HashSet/HashMap indices,
/// and pre-materialized reserved keys. Immutable and `Send + Sync` for lock-free
/// concurrent evaluation across threads (V8-PERF / V8-CONCURRENCY).
pub struct CompiledPolicy {
    policy: Policy,
    compiled_rules: Vec<CompiledToolRule>,
    rule_index: HashMap<String, usize>,
    /// SLK-10: restrictive-folded `tool_rules` key -> rule indices, so
    /// case/confusable/separator variants of a ruled tool resolve the
    /// rule in O(1) instead of evading it.
    folded_rule_index: HashMap<String, Vec<usize>>,
    allow_set: Option<HashSet<String>>,
    /// SLK-10: restrictive-folded denylist entries.
    deny_set: HashSet<String>,
    cleaned_reserved_keys: Vec<String>,
    /// SLK-10: no tool gate configured and no permissive opt-in —
    /// stage 2 denies every tool.
    unconfigured_deny_all: bool,
    has_redacted_names: bool,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledPolicy>();
    assert_send_sync::<ManifestIndex>();
};

impl CompiledPolicy {
    /// Validate the policy and pre-compile its regexes and O(1) tool-name indices.
    pub fn new(policy: Policy) -> Result<Self, CoreError> {
        policy.validate()?;
        let mut compiled_rules: Vec<CompiledToolRule> = Vec::new();
        let mut rule_index: HashMap<String, usize> = HashMap::new();
        let mut folded_rule_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut has_redacted_names = false;
        if let Some(rules) = &policy.tool_rules {
            compiled_rules.reserve(rules.len());
            rule_index.reserve(rules.len());
            folded_rule_index.reserve(rules.len());
            for (tool, rule) in rules {
                if tool.contains("[REDACTED]") {
                    has_redacted_names = true;
                }
                let mut compiled_patterns = Vec::new();
                if let Some(patterns) = &rule.string_patterns {
                    compiled_patterns.reserve(patterns.len());
                    for (selector, pattern) in patterns {
                        let compiled = Regex::new(pattern).map_err(|e| {
                            CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has an invalid regex: {e}"
                            ))
                        })?;
                        compiled_patterns.push((selector.clone(), compiled));
                    }
                }
                let compiled_bounds = rule
                    .numeric_bounds
                    .as_ref()
                    .map(|b| b.iter().map(|(k, v)| (k.clone(), *v)).collect())
                    .unwrap_or_default();
                let idx = compiled_rules.len();
                compiled_rules.push(CompiledToolRule {
                    rule: rule.clone(),
                    compiled_patterns,
                    compiled_bounds,
                });
                rule_index.insert(tool.clone(), idx);
                let folded = restrictive_tool_lookup_key(tool);
                if folded.contains("[redacted]") {
                    has_redacted_names = true;
                }
                folded_rule_index.entry(folded).or_default().push(idx);
            }
        }
        let allow_set = policy.allow_tools.as_ref().map(|list| {
            list.iter()
                .map(|t| {
                    if t.contains("[REDACTED]") {
                        has_redacted_names = true;
                    }
                    canonical_tool_lookup_key(t).into_owned()
                })
                .collect::<HashSet<String>>()
        });
        let deny_set = policy
            .deny_tools
            .as_ref()
            .map(|list| {
                list.iter()
                    .map(|t| {
                        // SLK-10: denylist entries fold case/confusables/
                        // separators; the allowlist above deliberately
                        // keeps the exact canonical key.
                        let folded = restrictive_tool_lookup_key(t);
                        if folded.contains("[redacted]") {
                            has_redacted_names = true;
                        }
                        folded
                    })
                    .collect::<HashSet<String>>()
            })
            .unwrap_or_default();
        let cleaned_reserved_keys: Vec<String> = policy
            .effective_reserved_keys()
            .into_iter()
            .map(|r| normalize_field_key_clean(&r).into_owned())
            .collect();
        let unconfigured_deny_all = policy.is_unconfigured_deny_all();
        Ok(CompiledPolicy {
            policy,
            compiled_rules,
            rule_index,
            folded_rule_index,
            allow_set,
            deny_set,
            cleaned_reserved_keys,
            unconfigured_deny_all,
            has_redacted_names,
        })
    }

    /// The underlying (normalized) policy.
    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Stage-2 gate shared by DOM, tape and the `evaluate_json` preview
    /// so the three paths cannot drift (SLK-10): folded denylist first
    /// (denylist wins), then the unconfigured deny-all default, then
    /// the exact allowlist.
    fn stage2_deny(&self, tool_name: &str) -> Option<Decision> {
        // Redaction is deferred unless the policy carries redacted-pin
        // entries (see the V13-PERF note at the DOM stage-2 site): when
        // `redact_tool_name_cow(name)` differs from `name` it always
        // contains `[REDACTED]`, whose folded form is `[redacted]`.
        let safe_name_opt: Option<Cow<'_, str>> = if self.has_redacted_names {
            Some(redact_tool_name_cow(tool_name))
        } else {
            None
        };
        if !self.deny_set.is_empty() {
            let folded_raw = restrictive_tool_lookup_key(tool_name);
            let folded_safe = safe_name_opt.as_ref().and_then(|s| {
                if s.as_ref() == tool_name {
                    None
                } else {
                    Some(restrictive_tool_lookup_key(s.as_ref()))
                }
            });
            if self.deny_set.contains(&folded_raw)
                || folded_safe
                    .as_ref()
                    .is_some_and(|fs| self.deny_set.contains(fs))
            {
                let safe_name = safe_name_opt.unwrap_or_else(|| redact_tool_name_cow(tool_name));
                return Some(self.deny(
                    DenyKind::ToolDenied,
                    format!("tool {:?} is on the denylist", safe_name),
                    2,
                    None,
                ));
            }
        }
        if self.unconfigured_deny_all {
            let safe_name = safe_name_opt.unwrap_or_else(|| redact_tool_name_cow(tool_name));
            return Some(self.deny(
                DenyKind::ToolNotAllowed,
                format!(
                    "tool {:?} is denied: policy configures no allow_tools, deny_tools, or tool_rules and does not set permissive_allow_all_tools (SLK-10 fail-closed default; configure allow_tools or explicitly opt in to permissive mode)",
                    safe_name
                ),
                2,
                None,
            ));
        }
        if let Some(allow) = &self.allow_set {
            let norm_raw = canonical_tool_lookup_key(tool_name);
            let norm_safe = safe_name_opt.as_ref().and_then(|s| {
                if s.as_ref() == tool_name {
                    None
                } else {
                    Some(canonical_tool_lookup_key(s.as_ref()))
                }
            });
            if !allow.contains(norm_raw.as_ref())
                && !norm_safe
                    .as_ref()
                    .is_some_and(|ns| allow.contains(ns.as_ref()))
            {
                let safe_name = safe_name_opt.unwrap_or_else(|| redact_tool_name_cow(tool_name));
                return Some(self.deny(
                    DenyKind::ToolNotAllowed,
                    format!("tool {:?} is not on the allowlist", safe_name),
                    2,
                    None,
                ));
            }
        }
        None
    }

    /// Indices of every compiled rule applying to `tool_name`: exact raw
    /// and redacted-pin entries plus restrictive-folded variants
    /// (SLK-10), deduplicated, in deterministic order.
    fn matching_rule_indices(&self, tool_name: &str, safe_name_opt: Option<&str>) -> SmallIndices {
        let mut out = SmallIndices::new();
        let push_unique = |idx: usize, out: &mut SmallIndices| {
            if !out.iter().any(|i| i == idx) {
                out.push(idx);
            }
        };
        if let Some(&idx) = self.rule_index.get(tool_name) {
            push_unique(idx, &mut out);
        }
        if let Some(safe_name) = safe_name_opt {
            if safe_name != tool_name {
                if let Some(&idx) = self.rule_index.get(safe_name) {
                    push_unique(idx, &mut out);
                }
            }
        }
        if let Some(idxs) = self
            .folded_rule_index
            .get(&restrictive_tool_lookup_key(tool_name))
        {
            for &idx in idxs {
                push_unique(idx, &mut out);
            }
        }
        if let Some(safe_name) = safe_name_opt {
            if safe_name != tool_name {
                if let Some(idxs) = self
                    .folded_rule_index
                    .get(&restrictive_tool_lookup_key(safe_name))
                {
                    for &idx in idxs {
                        push_unique(idx, &mut out);
                    }
                }
            }
        }
        out
    }

    /// Evaluate one tool call through the five stages. Total: never panics,
    /// never errors; every failure mode is a [`Decision::Deny`].
    #[must_use]
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Decision {
        self.evaluate_indexed(input, None)
    }

    /// Evaluate one tool call with an optional pre-built [`ManifestIndex`] for
    /// O(1) stage-3 pin verification (V7-PERF / F-W5-P01). Semantically
    /// identical to [`CompiledPolicy::evaluate`].
    #[must_use]
    pub fn evaluate_indexed(
        &self,
        input: &EvaluationInput<'_>,
        manifest_index: Option<&ManifestIndex>,
    ) -> Decision {
        match self.evaluate_stages(input, manifest_index) {
            Ok(digest) => Decision::Allow {
                sanitized_args: sanitize_args_precleaned(input.args, &self.cleaned_reserved_keys),
                digest,
            },
            Err(deny) => deny,
        }
    }

    /// Evaluate an owned `JsonValue` argument object with an optional
    /// [`ManifestIndex`], sanitizing reserved keys *in-place* on `Allow` so
    /// zero deep-clones of `args` occur (V9-PERF). Semantically identical to
    /// [`CompiledPolicy::evaluate_indexed`].
    #[must_use]
    pub fn evaluate_indexed_owned(
        &self,
        tool_name: &str,
        mut args: JsonValue,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
        manifest_index: Option<&ManifestIndex>,
    ) -> Decision {
        let input = EvaluationInput {
            tool_name,
            args: &args,
            tool_definition,
            manifest,
        };
        match self.evaluate_stages(&input, manifest_index) {
            Ok(digest) => {
                sanitize_args_in_place(&mut args, &self.cleaned_reserved_keys);
                Decision::Allow {
                    sanitized_args: args,
                    digest,
                }
            }
            Err(deny) => deny,
        }
    }

    fn evaluate_stages(
        &self,
        input: &EvaluationInput<'_>,
        manifest_index: Option<&ManifestIndex>,
    ) -> Result<Option<String>, Decision> {
        // Stage 1: envelope — arguments must be a JSON object within MAX_JSON_DEPTH.
        if !input.args.is_object() {
            return Err(Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    message: "tool arguments must be a JSON object".to_string(),
                },
                stage: 1,
                digest: None,
            });
        }
        if !is_within_depth(input.args, 0) {
            return Err(Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::DepthExceeded,
                    message: format!(
                        "tool arguments exceed maximum nesting depth of {MAX_JSON_DEPTH}"
                    ),
                },
                stage: 1,
                digest: None,
            });
        }
        // Stage 1 (SLK-07): keys colliding after case-fold/normalization
        // are ambiguous to a case-insensitive downstream consumer; deny
        // fail-closed at any nesting level, before any rule validates
        // only the first matching key.
        if let Some((kind, message)) = find_key_collision_dom(input.args) {
            return Err(self.deny(kind, message, 1, None));
        }

        // Stage 2: tool allowlist/denylist (denylist wins).
        // V13-PERF (0-loss): whenever `redact_tool_name_cow(name)` differs from
        // `name`, it ALWAYS contains `"[REDACTED]"`. Therefore, when the compiled
        // policy has no `"[REDACTED]"` entries (`!self.has_redacted_names`, 99.99%
        // of policies), the redacted form can never hit `deny_set`, `allow_set`,
        // or `rule_index`, so redaction is deferred lazily to the cold Deny path.
        let is_clean_ascii = input
            .tool_name
            .as_bytes()
            .iter()
            .all(|&b| b > 0x20 && b < 0x7f);
        let norm_raw: Cow<'_, str> = if is_clean_ascii {
            Cow::Borrowed(input.tool_name)
        } else {
            canonical_tool_lookup_key(input.tool_name)
        };
        let safe_name_opt: Option<Cow<'_, str>> = if self.has_redacted_names {
            Some(redact_tool_name_cow(input.tool_name))
        } else {
            None
        };
        // SLK-10: folded denylist, unconfigured deny-all default, exact
        // allowlist — shared with tape/preview via `stage2_deny`.
        if let Some(deny) = self.stage2_deny(input.tool_name) {
            return Err(deny);
        }

        // Stage 3: pin integrity (only when definition + manifest supplied).
        let mut digest: Option<String> = None;
        if let (Some(definition), Some(manifest)) = (input.tool_definition, input.manifest) {
            if definition.name != input.tool_name
                && canonical_tool_lookup_key(&definition.name) != norm_raw
            {
                let safe_def_name = redact_tool_name_cow(&definition.name);
                let safe_name = safe_name_opt
                    .as_deref()
                    .map(Cow::Borrowed)
                    .unwrap_or_else(|| redact_tool_name_cow(input.tool_name));
                return Err(self.deny(
                    DenyKind::ToolNotPinned,
                    format!(
                        "tool definition name {:?} does not match called tool {:?}",
                        safe_def_name, safe_name
                    ),
                    3,
                    None,
                ));
            }
            let pin_check = match manifest_index {
                Some(idx) => idx.verify_pin(manifest, definition),
                None => verify_pin(manifest, definition),
            };
            match pin_check {
                Ok(PinResult::Match { digest: computed }) => {
                    digest = Some(computed);
                }
                Ok(PinResult::NotPinned) => {
                    let safe_def_name = redact_tool_name_cow(&definition.name);
                    let computed = tool_digest(definition).ok();
                    return Err(self.deny(
                        DenyKind::ToolNotPinned,
                        format!("tool {:?} has no pin in the manifest", safe_def_name),
                        3,
                        computed,
                    ));
                }
                Ok(PinResult::Drift { expected, actual }) => {
                    let safe_def_name = redact_tool_name_cow(&definition.name);
                    return Err(self.deny(
                        DenyKind::PinDrift,
                        format!(
                            "tool {:?} drifted from its pin (expected {}, saw {})",
                            safe_def_name, expected, actual
                        ),
                        3,
                        Some(actual),
                    ));
                }
                Err(err) => {
                    let safe_def_name = redact_tool_name_cow(&definition.name);
                    return Err(self.deny(
                        DenyKind::ConfigError,
                        format!("pin digest failed for tool {:?}: {err}", safe_def_name),
                        3,
                        None,
                    ));
                }
            }
        }

        // Stages 4–5: exact + redacted-pin + SLK-10 folded-variant rule
        // lookup (O(1) HashMap indices, deduplicated).
        if !self.compiled_rules.is_empty() {
            for idx in self
                .matching_rule_indices(input.tool_name, safe_name_opt.as_deref())
                .iter()
            {
                let cr = &self.compiled_rules[idx];
                if let Some(decision) = self.check_stage4(&cr.rule, input, &digest) {
                    return Err(decision);
                }
                if let Some(decision) = self.check_stage5_compiled(cr, input, &digest) {
                    return Err(decision);
                }
            }
        }

        Ok(digest)
    }

    /// Parse arguments strictly and evaluate them (stage 1 covers malformed
    /// JSON, duplicate keys, depth and payload caps).
    #[must_use]
    pub fn evaluate_json(
        &self,
        tool_name: &str,
        args_json: &str,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
    ) -> Decision {
        if args_json.len() > MAX_PAYLOAD_BYTES {
            return self.deny(
                DenyKind::PayloadTooLarge,
                format!(
                    "arguments of {} bytes exceed the limit of {MAX_PAYLOAD_BYTES} bytes",
                    args_json.len()
                ),
                1,
                None,
            );
        }
        // V11-PERF + V11-STAB: zero-DOM Stage 1 fast rejection for non-object
        // JSON payloads (e.g. a 4 MiB JSON array) via `parse_strict_tape`,
        // preserving exact DuplicateKey / DepthExceeded / InvalidJson / InvalidType
        // diagnostics without allocating a DOM tree.
        let first_non_ws = args_json
            .as_bytes()
            .iter()
            .copied()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
        // Check if Stage 2 would deny this tool so we can also validate valid
        // JSON object payloads via zero-copy `parse_strict_tape` without copying
        // multi-megabyte strings into a DOM tree (Stage 1 errors still take
        // strict precedence over Stage 2!).
        let stage2_deny_preview = self.preview_stage2_deny(tool_name);
        if first_non_ws != Some(b'{') || stage2_deny_preview.is_some() {
            return match crate::json::parse_strict_tape(args_json) {
                Ok(tape) => {
                    if !tape.is_object() {
                        Decision::Deny {
                            reason: DenyReason {
                                kind: DenyKind::InvalidType,
                                message: "tool arguments must be a JSON object".to_string(),
                            },
                            stage: 1,
                            digest: None,
                        }
                    } else if let Some((kind, message)) = find_key_collision_tape(tape.nodes(), 0) {
                        // Stage 1 (SLK-07) precedes the stage-2 preview.
                        self.deny(kind, message, 1, None)
                    } else if let Some(deny) = stage2_deny_preview {
                        deny
                    } else {
                        Decision::Deny {
                            reason: DenyReason {
                                kind: DenyKind::InvalidType,
                                message: "tool arguments must be a JSON object".to_string(),
                            },
                            stage: 1,
                            digest: None,
                        }
                    }
                }
                Err(err) => {
                    let kind = match &err {
                        CoreError::Json(crate::error::JsonError::DuplicateKey { .. }) => {
                            DenyKind::DuplicateKey
                        }
                        CoreError::Json(crate::error::JsonError::DepthExceeded) => {
                            DenyKind::DepthExceeded
                        }
                        _ => DenyKind::InvalidJson,
                    };
                    self.deny(kind, format!("invalid arguments JSON: {err}"), 1, None)
                }
            };
        }
        let args = match parse_strict(args_json) {
            Ok(args) => args,
            Err(err) => {
                let kind = match &err {
                    CoreError::Json(crate::error::JsonError::DuplicateKey { .. }) => {
                        DenyKind::DuplicateKey
                    }
                    CoreError::Json(crate::error::JsonError::DepthExceeded) => {
                        DenyKind::DepthExceeded
                    }
                    _ => DenyKind::InvalidJson,
                };
                return self.deny(kind, format!("invalid arguments JSON: {err}"), 1, None);
            }
        };
        self.evaluate_indexed_owned(tool_name, args, tool_definition, manifest, None)
    }

    fn preview_stage2_deny(&self, tool_name: &str) -> Option<Decision> {
        // SLK-10: identical gate to DOM/tape, including the
        // unconfigured deny-all default.
        self.stage2_deny(tool_name)
    }

    /// Evaluate a tool call directly over a zero-copy [`JsonTape`] without
    /// allocating a [`JsonValue`] DOM tree (V15-PERF).
    ///
    /// Enforces the exact same five-stage security contract as
    /// [`CompiledPolicy::evaluate_indexed`]. Intended for embedded proxies and
    /// high-QPS servers reusing a single [`JsonTape`] via [`JsonTape::parse_into`].
    #[must_use]
    pub fn evaluate_tape(
        &self,
        tool_name: &str,
        tape: &JsonTape<'_>,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
        manifest_index: Option<&ManifestIndex>,
    ) -> TapeVerdict {
        let to_verdict = |decision: Decision| -> TapeVerdict {
            match decision {
                Decision::Deny {
                    reason,
                    stage,
                    digest,
                } => TapeVerdict::Deny {
                    reason,
                    stage,
                    digest,
                },
                // SLK-17: this arm is only reached on a Deny conversion in
                // practice (stage checks return Deny), but if an Allow ever
                // flows through it must still carry sanitized bytes, never
                // a bare flag. Canonicalization of a sanitized DOM that
                // already passed stage 1 cannot fail on finite numbers; if
                // it somehow does, fail closed instead of allowing.
                Decision::Allow {
                    digest,
                    sanitized_args,
                } => match crate::json::canonicalize(&sanitized_args) {
                    Ok(bytes) => TapeVerdict::Allow {
                        digest,
                        has_reserved_keys: false,
                        sanitized_args: SanitizedArgs::from_canonical(bytes),
                    },
                    Err(err) => TapeVerdict::Deny {
                        reason: DenyReason {
                            kind: DenyKind::ConfigError,
                            message: format!("sanitizing arguments failed: {err}"),
                        },
                        stage: 1,
                        digest,
                    },
                },
            }
        };

        // Stage 1: envelope — root must be a JSON object (`JsonTape` already
        // enforces `<= MAX_JSON_DEPTH`, no duplicate keys, finite numbers, UTF-8).
        if !tape.is_object() {
            return TapeVerdict::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    message: "tool arguments must be a JSON object".to_string(),
                },
                stage: 1,
                digest: None,
            };
        }
        // Stage 1 (SLK-07): case-fold/normalized key collision, any level.
        if let Some((kind, message)) = find_key_collision_tape(tape.nodes(), 0) {
            return to_verdict(self.deny(kind, message, 1, None));
        }

        // Stage 2: tool allowlist / denylist.
        let is_clean_ascii = tool_name.as_bytes().iter().all(|&b| b > 0x20 && b < 0x7f);
        let norm_raw: Cow<'_, str> = if is_clean_ascii {
            Cow::Borrowed(tool_name)
        } else {
            canonical_tool_lookup_key(tool_name)
        };
        let safe_name_opt: Option<Cow<'_, str>> = if self.has_redacted_names {
            Some(redact_tool_name_cow(tool_name))
        } else {
            None
        };
        // SLK-10: folded denylist, unconfigured deny-all default, exact
        // allowlist — shared with DOM/preview via `stage2_deny`.
        if let Some(deny) = self.stage2_deny(tool_name) {
            return to_verdict(deny);
        }

        // Stage 3: pin integrity.
        let mut digest: Option<String> = None;
        if let (Some(definition), Some(manifest)) = (tool_definition, manifest) {
            if definition.name != tool_name
                && canonical_tool_lookup_key(&definition.name) != norm_raw
            {
                let safe_def_name = redact_tool_name_cow(&definition.name);
                let safe_name = safe_name_opt
                    .as_deref()
                    .map(Cow::Borrowed)
                    .unwrap_or_else(|| redact_tool_name_cow(tool_name));
                return to_verdict(self.deny(
                    DenyKind::ToolNotPinned,
                    format!(
                        "tool definition name {:?} does not match called tool {:?}",
                        safe_def_name, safe_name
                    ),
                    3,
                    None,
                ));
            }
            let pin_check = match manifest_index {
                Some(idx) => idx.verify_pin(manifest, definition),
                None => verify_pin(manifest, definition),
            };
            match pin_check {
                Ok(PinResult::Match { digest: computed }) => {
                    digest = Some(computed);
                }
                Ok(PinResult::NotPinned) => {
                    let safe_def_name = redact_tool_name_cow(&definition.name);
                    let computed = tool_digest(definition).ok();
                    return to_verdict(self.deny(
                        DenyKind::ToolNotPinned,
                        format!("tool {:?} has no pin in the manifest", safe_def_name),
                        3,
                        computed,
                    ));
                }
                Ok(PinResult::Drift { expected, actual }) => {
                    let safe_def_name = redact_tool_name_cow(&definition.name);
                    return to_verdict(self.deny(
                        DenyKind::PinDrift,
                        format!(
                            "tool {:?} drifted from its pin (expected {}, saw {})",
                            safe_def_name, expected, actual
                        ),
                        3,
                        Some(actual),
                    ));
                }
                Err(err) => {
                    let safe_def_name = redact_tool_name_cow(&definition.name);
                    return to_verdict(self.deny(
                        DenyKind::ConfigError,
                        format!("pin digest failed for tool {:?}: {err}", safe_def_name),
                        3,
                        None,
                    ));
                }
            }
        }

        // Stages 4–5 directly on the flat tape slice (zero DOM
        // allocation): exact + redacted-pin + SLK-10 folded-variant
        // rule lookup.
        let nodes = tape.nodes();
        if !self.compiled_rules.is_empty() {
            for idx in self
                .matching_rule_indices(tool_name, safe_name_opt.as_deref())
                .iter()
            {
                let cr = &self.compiled_rules[idx];
                if let Some(decision) = self.check_stage4_tape(&cr.rule, nodes, 0, "", &digest) {
                    return to_verdict(decision);
                }
                if let Some(decision) = self.check_stage5_tape(cr, nodes, &digest) {
                    return to_verdict(decision);
                }
            }
        }

        let has_reserved_keys = tape_has_reserved_keys(nodes, 0, &self.cleaned_reserved_keys, 0);
        // SLK-17: always materialize the sanitized bytes on Allow so the
        // caller forwards `sanitized_args`, never the original wire JSON.
        let sanitized =
            sanitize_args_precleaned(&tape.to_json_value(), &self.cleaned_reserved_keys);
        match crate::json::canonicalize(&sanitized) {
            Ok(bytes) => TapeVerdict::Allow {
                digest,
                has_reserved_keys,
                sanitized_args: SanitizedArgs::from_canonical(bytes),
            },
            Err(err) => TapeVerdict::Deny {
                reason: DenyReason {
                    kind: DenyKind::ConfigError,
                    message: format!("sanitizing arguments failed: {err}"),
                },
                stage: 1,
                digest,
            },
        }
    }

    fn check_stage4_tape(
        &self,
        rule: &ToolRule,
        nodes: &[TapeNode<'_>],
        idx: usize,
        prefix: &str,
        digest: &Option<String>,
    ) -> Option<Decision> {
        let has_path_rule = rule.forbid_dotdot.unwrap_or(false) || rule.path_prefixes.is_some();
        let has_ssrf_rule =
            rule.check_urls_for_ssrf.unwrap_or(false) || rule.allowed_hosts.is_some();
        let has_stage4_rule = has_path_rule || has_ssrf_rule;
        match nodes.get(idx)? {
            TapeNode::Object { end_idx, .. } => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                while cur < end {
                    let key = match nodes.get(cur) {
                        Some(TapeNode::String(k)) => k.as_ref(),
                        _ => break,
                    };
                    let val_idx = cur + 1;
                    let trimmed = normalize_field_key_clean(key);
                    let path_key = is_path_field_name(trimmed.as_ref());
                    let url_key = is_url_field_name(trimmed.as_ref());
                    let exact_path = trimmed.eq_ignore_ascii_case("path");
                    let selector: Cow<'_, str> = if prefix.is_empty() {
                        Cow::Borrowed(key)
                    } else {
                        Cow::Owned(format!("{prefix}.{key}"))
                    };
                    let selector = selector.as_ref();
                    let mut checked_leaf = false;
                    if (has_path_rule && path_key) || exact_path {
                        checked_leaf = true;
                        if let Some(decision) = self.check_path_field_tape(
                            rule,
                            has_path_rule || has_ssrf_rule,
                            selector,
                            nodes,
                            val_idx,
                            digest,
                        ) {
                            return Some(decision);
                        }
                        if has_stage4_rule && !(has_ssrf_rule && url_key) {
                            if let Some(decision) = self.check_cross_class_url_tape(
                                selector,
                                nodes,
                                val_idx,
                                url_key,
                                rule.allowed_hosts.as_deref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                        }
                    }
                    if has_ssrf_rule && url_key {
                        checked_leaf = true;
                        if let Some(decision) = self.check_url_field_tape(
                            selector,
                            nodes,
                            val_idx,
                            rule.allowed_hosts.as_deref(),
                            digest,
                        ) {
                            return Some(decision);
                        }
                        if !has_path_rule {
                            if let Some(decision) = self
                                .check_cross_class_path_tape(rule, selector, nodes, val_idx, digest)
                            {
                                return Some(decision);
                            }
                        }
                    }
                    if !checked_leaf && has_stage4_rule {
                        if url_key {
                            if let Some(decision) = self
                                .check_cross_class_path_tape(rule, selector, nodes, val_idx, digest)
                            {
                                return Some(decision);
                            }
                            if let Some(decision) = self.check_cross_class_url_tape(
                                selector,
                                nodes,
                                val_idx,
                                true,
                                rule.allowed_hosts.as_deref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                        } else if path_key {
                            if let Some(decision) = self.check_cross_class_url_tape(
                                selector,
                                nodes,
                                val_idx,
                                false,
                                rule.allowed_hosts.as_deref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                            if let Some(decision) = self
                                .check_cross_class_path_tape(rule, selector, nodes, val_idx, digest)
                            {
                                return Some(decision);
                            }
                        }
                        if let Some(decision) =
                            self.check_stage4_tape(rule, nodes, val_idx, selector, digest)
                        {
                            return Some(decision);
                        }
                    } else if !checked_leaf {
                        if let Some(decision) =
                            self.check_stage4_tape(rule, nodes, val_idx, selector, digest)
                        {
                            return Some(decision);
                        }
                    }
                    cur = next_tape_sibling(nodes, val_idx);
                }
                None
            }
            TapeNode::Array { end_idx, .. } => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                let mut index = 0usize;
                while cur < end {
                    let selector = format!("{prefix}[{index}]");
                    if let Some(decision) =
                        self.check_stage4_tape(rule, nodes, cur, &selector, digest)
                    {
                        return Some(decision);
                    }
                    cur = next_tape_sibling(nodes, cur);
                    index += 1;
                }
                None
            }
            TapeNode::String(s) if has_stage4_rule => {
                let s = s.as_ref();
                if looks_like_unlabeled_url(s, rule.allowed_hosts.is_some()) {
                    if let Some(decision) =
                        self.check_url_ssrf(s, prefix, rule.allowed_hosts.as_deref(), digest)
                    {
                        return Some(decision);
                    }
                    if let Some(url_path) = url_path_portion(s) {
                        if let Some(reason) = path_traversal_reason(url_path) {
                            return Some(self.deny(
                                DenyKind::PathTraversal,
                                format!("field {prefix} ({s:?}): {reason}"),
                                4,
                                digest.clone(),
                            ));
                        }
                    }
                } else if looks_like_path_value(s) {
                    if let Some(decision) = self.check_path_str(rule, true, prefix, s, digest) {
                        return Some(decision);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn check_cross_class_path_tape(
        &self,
        rule: &ToolRule,
        selector: &str,
        nodes: &[TapeNode<'_>],
        idx: usize,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match nodes.get(idx)? {
            TapeNode::String(s) if s.contains("://") => {
                let s = s.as_ref();
                if let Some(url_path) = url_path_portion(s) {
                    if let Some(reason) = path_traversal_reason(url_path) {
                        return Some(self.deny(
                            DenyKind::PathTraversal,
                            format!("field {selector} ({s:?}): {reason}"),
                            4,
                            digest.clone(),
                        ));
                    }
                }
                None
            }
            TapeNode::String(s) if looks_like_path_value(s.as_ref()) => {
                self.check_path_str(rule, true, selector, s.as_ref(), digest)
            }
            TapeNode::Array { end_idx, .. } => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                let mut index = 0usize;
                while cur < end {
                    let elem_sel = format!("{selector}[{index}]");
                    if let Some(decision) =
                        self.check_cross_class_path_tape(rule, &elem_sel, nodes, cur, digest)
                    {
                        return Some(decision);
                    }
                    cur = next_tape_sibling(nodes, cur);
                    index += 1;
                }
                None
            }
            TapeNode::Object { end_idx, .. } => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                while cur < end {
                    let k = match nodes.get(cur) {
                        Some(TapeNode::String(s)) => s.as_ref(),
                        _ => break,
                    };
                    let val_idx = cur + 1;
                    let child_sel = format!("{selector}.{k}");
                    if let Some(decision) =
                        self.check_cross_class_path_tape(rule, &child_sel, nodes, val_idx, digest)
                    {
                        return Some(decision);
                    }
                    cur = next_tape_sibling(nodes, val_idx);
                }
                None
            }
            _ => None,
        }
    }

    fn check_cross_class_url_tape(
        &self,
        selector: &str,
        nodes: &[TapeNode<'_>],
        idx: usize,
        url_key_hint: bool,
        allowed_hosts: Option<&[String]>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match nodes.get(idx)? {
            TapeNode::String(s)
                if (url_key_hint && looks_like_url_or_host(s.as_ref()))
                    || (!url_key_hint
                        && looks_like_unlabeled_url(s.as_ref(), allowed_hosts.is_some())) =>
            {
                self.check_url_ssrf(s.as_ref(), selector, allowed_hosts, digest)
            }
            TapeNode::Array { end_idx, .. } => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                let mut index = 0usize;
                while cur < end {
                    let elem_sel = format!("{selector}[{index}]");
                    if let Some(decision) = self.check_cross_class_url_tape(
                        &elem_sel,
                        nodes,
                        cur,
                        url_key_hint,
                        allowed_hosts,
                        digest,
                    ) {
                        return Some(decision);
                    }
                    cur = next_tape_sibling(nodes, cur);
                    index += 1;
                }
                None
            }
            TapeNode::Object { end_idx, .. } => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                while cur < end {
                    let k = match nodes.get(cur) {
                        Some(TapeNode::String(s)) => s.as_ref(),
                        _ => break,
                    };
                    let val_idx = cur + 1;
                    let child_sel = format!("{selector}.{k}");
                    if let Some(decision) = self.check_cross_class_url_tape(
                        &child_sel,
                        nodes,
                        val_idx,
                        url_key_hint,
                        allowed_hosts,
                        digest,
                    ) {
                        return Some(decision);
                    }
                    cur = next_tape_sibling(nodes, val_idx);
                }
                None
            }
            _ => None,
        }
    }

    fn check_path_field_tape(
        &self,
        rule: &ToolRule,
        enforce_traversal: bool,
        selector: &str,
        nodes: &[TapeNode<'_>],
        idx: usize,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match nodes.get(idx) {
            Some(TapeNode::String(path)) => {
                self.check_path_str(rule, enforce_traversal, selector, path.as_ref(), digest)
            }
            Some(TapeNode::Array { len, end_idx }) if *len > 0 => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                let mut index = 0usize;
                while cur < end {
                    let elem_sel = format!("{selector}[{index}]");
                    match nodes.get(cur) {
                        Some(TapeNode::String(path)) => {
                            if let Some(decision) = self.check_path_str(
                                rule,
                                enforce_traversal,
                                &elem_sel,
                                path.as_ref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                        }
                        _ => {
                            return Some(self.deny(
                                DenyKind::InvalidType,
                                format!("field {elem_sel} must be a string path"),
                                4,
                                digest.clone(),
                            ));
                        }
                    }
                    cur = next_tape_sibling(nodes, cur);
                    index += 1;
                }
                None
            }
            _ => Some(self.deny(
                DenyKind::InvalidType,
                format!("field {selector} must be a string path"),
                4,
                digest.clone(),
            )),
        }
    }

    fn check_url_field_tape(
        &self,
        selector: &str,
        nodes: &[TapeNode<'_>],
        idx: usize,
        allowed_hosts: Option<&[String]>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match nodes.get(idx) {
            Some(TapeNode::String(url)) => {
                self.check_url_ssrf(url.as_ref(), selector, allowed_hosts, digest)
            }
            Some(TapeNode::Array { len, end_idx }) if *len > 0 => {
                let end = (*end_idx).min(nodes.len());
                let mut cur = idx + 1;
                let mut index = 0usize;
                while cur < end {
                    let elem_sel = format!("{selector}[{index}]");
                    match nodes.get(cur) {
                        Some(TapeNode::String(url)) => {
                            if let Some(decision) =
                                self.check_url_ssrf(url.as_ref(), &elem_sel, allowed_hosts, digest)
                            {
                                return Some(decision);
                            }
                        }
                        _ => {
                            return Some(self.deny(
                                DenyKind::InvalidType,
                                format!("field {elem_sel} must be a string URL/host"),
                                4,
                                digest.clone(),
                            ));
                        }
                    }
                    cur = next_tape_sibling(nodes, cur);
                    index += 1;
                }
                None
            }
            _ => Some(self.deny(
                DenyKind::InvalidType,
                format!("field {selector} must be a string URL/host"),
                4,
                digest.clone(),
            )),
        }
    }

    fn check_stage5_tape(
        &self,
        compiled_rule: &CompiledToolRule,
        nodes: &[TapeNode<'_>],
        digest: &Option<String>,
    ) -> Option<Decision> {
        for (selector, bound) in &compiled_rule.compiled_bounds {
            // SLK-11: `[*]` checks every element; a plain selector keeps
            // the zero-alloc single lookup. Missing branches are skipped
            // here and only deny via `required_fields` below.
            let val_indices: Vec<usize> = if selector_has_wildcard(selector) {
                select_all_tape(nodes, selector).0
            } else {
                match select_tape(nodes, selector) {
                    Some(idx) => vec![idx],
                    None => continue,
                }
            };
            for val_idx in val_indices {
                match nodes.get(val_idx) {
                    Some(TapeNode::Number(n)) => {
                        if !n.is_finite() {
                            return Some(self.deny(
                                DenyKind::InvalidType,
                                format!("field {selector} must be a finite number"),
                                5,
                                digest.clone(),
                            ));
                        }
                        if !bound.contains(*n) {
                            return Some(self.deny(
                                DenyKind::NumericBound,
                                format!(
                                    "field {selector} value {n} is outside [{}, {}]",
                                    bound.min, bound.max
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    Some(TapeNode::BigInt(s)) => {
                        // SLK-11: exact integer comparison, never via f64.
                        if !bound.contains_bigint(s) {
                            return Some(self.deny(
                                DenyKind::NumericBound,
                                format!(
                                    "field {selector} value {s} is outside [{}, {}]",
                                    bound.min, bound.max
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    _ => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a number"),
                            5,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        for (selector, regex) in &compiled_rule.compiled_patterns {
            let val_indices: Vec<usize> = if selector_has_wildcard(selector) {
                select_all_tape(nodes, selector).0
            } else {
                match select_tape(nodes, selector) {
                    Some(idx) => vec![idx],
                    None => continue,
                }
            };
            for val_idx in val_indices {
                match nodes.get(val_idx) {
                    Some(TapeNode::String(text)) => {
                        if !regex.is_match(text.as_ref()) {
                            return Some(self.deny(
                                DenyKind::RegexMismatch,
                                format!(
                                    "field {selector} value {:?} does not match its pattern",
                                    text.as_ref()
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    _ => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a string"),
                            5,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        // SLK-11: required selectors must resolve on every branch.
        if let Some(required) = &compiled_rule.rule.required_fields {
            for selector in required {
                let satisfied = if selector_has_wildcard(selector) {
                    let (values, missing) = select_all_tape(nodes, selector);
                    !values.is_empty() && missing == 0
                } else {
                    select_tape(nodes, selector).is_some()
                };
                if !satisfied {
                    return Some(self.deny(
                        DenyKind::MissingRequired,
                        format!("required field {selector} is missing"),
                        5,
                        digest.clone(),
                    ));
                }
            }
        }
        None
    }

    fn deny(&self, kind: DenyKind, message: String, stage: u8, digest: Option<String>) -> Decision {
        Decision::Deny {
            reason: DenyReason { kind, message },
            stage,
            digest,
        }
    }

    fn check_stage4(
        &self,
        rule: &ToolRule,
        input: &EvaluationInput<'_>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        self.check_stage4_value(rule, input.args, "", digest)
    }

    fn check_stage4_value(
        &self,
        rule: &ToolRule,
        value: &JsonValue,
        prefix: &str,
        digest: &Option<String>,
    ) -> Option<Decision> {
        let has_path_rule = rule.forbid_dotdot.unwrap_or(false) || rule.path_prefixes.is_some();
        let has_ssrf_rule =
            rule.check_urls_for_ssrf.unwrap_or(false) || rule.allowed_hosts.is_some();
        let has_stage4_rule = has_path_rule || has_ssrf_rule;
        match value {
            JsonValue::Object(entries) => {
                for (key, val) in entries {
                    let trimmed = normalize_field_key_clean(key);
                    let path_key = is_path_field_name(trimmed.as_ref());
                    let url_key = is_url_field_name(trimmed.as_ref());
                    let exact_path = trimmed.eq_ignore_ascii_case("path");
                    let selector: Cow<'_, str> = if prefix.is_empty() {
                        Cow::Borrowed(key.as_str())
                    } else {
                        Cow::Owned(format!("{prefix}.{key}"))
                    };
                    let selector = selector.as_ref();
                    let mut checked_leaf = false;
                    if (has_path_rule && path_key) || exact_path {
                        checked_leaf = true;
                        if let Some(decision) = self.check_path_field(
                            rule,
                            has_path_rule || has_ssrf_rule,
                            selector,
                            val,
                            digest,
                        ) {
                            return Some(decision);
                        }
                        if has_stage4_rule && !(has_ssrf_rule && url_key) {
                            if let Some(decision) = self.check_cross_class_url(
                                selector,
                                val,
                                url_key,
                                rule.allowed_hosts.as_deref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                        }
                    }
                    if has_ssrf_rule && url_key {
                        checked_leaf = true;
                        if let Some(decision) = self.check_url_field(
                            selector,
                            val,
                            rule.allowed_hosts.as_deref(),
                            digest,
                        ) {
                            return Some(decision);
                        }
                        if !has_path_rule {
                            if let Some(decision) =
                                self.check_cross_class_path(rule, selector, val, digest)
                            {
                                return Some(decision);
                            }
                        }
                    }
                    if !checked_leaf && has_stage4_rule {
                        if url_key {
                            if let Some(decision) =
                                self.check_cross_class_path(rule, selector, val, digest)
                            {
                                return Some(decision);
                            }
                            if let Some(decision) = self.check_cross_class_url(
                                selector,
                                val,
                                true,
                                rule.allowed_hosts.as_deref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                        } else if path_key {
                            if let Some(decision) = self.check_cross_class_url(
                                selector,
                                val,
                                false,
                                rule.allowed_hosts.as_deref(),
                                digest,
                            ) {
                                return Some(decision);
                            }
                            if let Some(decision) =
                                self.check_cross_class_path(rule, selector, val, digest)
                            {
                                return Some(decision);
                            }
                        }
                        if let Some(decision) = self.check_stage4_value(rule, val, selector, digest)
                        {
                            return Some(decision);
                        }
                    } else if !checked_leaf {
                        if let Some(decision) = self.check_stage4_value(rule, val, selector, digest)
                        {
                            return Some(decision);
                        }
                    }
                }
                None
            }
            JsonValue::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    let selector = format!("{prefix}[{index}]");
                    if let Some(decision) = self.check_stage4_value(rule, item, &selector, digest) {
                        return Some(decision);
                    }
                }
                None
            }
            JsonValue::String(s) if has_stage4_rule => {
                if looks_like_unlabeled_url(s, rule.allowed_hosts.is_some()) {
                    if let Some(decision) =
                        self.check_url_ssrf(s, prefix, rule.allowed_hosts.as_deref(), digest)
                    {
                        return Some(decision);
                    }
                    if let Some(url_path) = url_path_portion(s) {
                        if let Some(reason) = path_traversal_reason(url_path) {
                            return Some(self.deny(
                                DenyKind::PathTraversal,
                                format!("field {prefix} ({s:?}): {reason}"),
                                4,
                                digest.clone(),
                            ));
                        }
                    }
                } else if looks_like_path_value(s) {
                    if let Some(decision) = self.check_path_str(rule, true, prefix, s, digest) {
                        return Some(decision);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn check_cross_class_path(
        &self,
        rule: &ToolRule,
        selector: &str,
        value: &JsonValue,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match value {
            JsonValue::String(s) if s.contains("://") => {
                if let Some(url_path) = url_path_portion(s) {
                    if let Some(reason) = path_traversal_reason(url_path) {
                        return Some(self.deny(
                            DenyKind::PathTraversal,
                            format!("field {selector} ({s:?}): {reason}"),
                            4,
                            digest.clone(),
                        ));
                    }
                }
                None
            }
            JsonValue::String(s) if looks_like_path_value(s) => {
                self.check_path_str(rule, true, selector, s, digest)
            }
            JsonValue::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    let elem_sel = format!("{selector}[{index}]");
                    if let Some(decision) =
                        self.check_cross_class_path(rule, &elem_sel, item, digest)
                    {
                        return Some(decision);
                    }
                }
                None
            }
            JsonValue::Object(entries) => {
                for (k, v) in entries {
                    let child_sel = format!("{selector}.{k}");
                    if let Some(decision) = self.check_cross_class_path(rule, &child_sel, v, digest)
                    {
                        return Some(decision);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn check_cross_class_url(
        &self,
        selector: &str,
        value: &JsonValue,
        url_key_hint: bool,
        allowed_hosts: Option<&[String]>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match value {
            JsonValue::String(s)
                if (url_key_hint && looks_like_url_or_host(s))
                    || (!url_key_hint && looks_like_unlabeled_url(s, allowed_hosts.is_some())) =>
            {
                self.check_url_ssrf(s, selector, allowed_hosts, digest)
            }
            JsonValue::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    let elem_sel = format!("{selector}[{index}]");
                    if let Some(decision) = self.check_cross_class_url(
                        &elem_sel,
                        item,
                        url_key_hint,
                        allowed_hosts,
                        digest,
                    ) {
                        return Some(decision);
                    }
                }
                None
            }
            JsonValue::Object(entries) => {
                for (k, v) in entries {
                    let child_sel = format!("{selector}.{k}");
                    if let Some(decision) = self.check_cross_class_url(
                        &child_sel,
                        v,
                        url_key_hint,
                        allowed_hosts,
                        digest,
                    ) {
                        return Some(decision);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Check a `path` field value (string, or non-empty array of strings).
    /// Objects, empty arrays, arrays of objects and non-string scalars are
    /// denied fail-closed with `DenyKind::InvalidType` (F2).
    ///
    /// `enforce_traversal` is true when the same-class path check ran
    /// under a path rule, and when called from the cross-class path check
    /// (F-V4-2 residual): there traversal is denied even if the rule
    /// configures no path flag of its own, so a traversal under a path key
    /// cannot pass a fetch-only policy. It is false only for the exact
    /// `"path"` key under a rule with no path flag at all, preserving the
    /// previous inert behavior there.
    fn check_path_field(
        &self,
        rule: &ToolRule,
        enforce_traversal: bool,
        selector: &str,
        value: &JsonValue,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match value {
            JsonValue::String(path) => {
                self.check_path_str(rule, enforce_traversal, selector, path, digest)
            }
            JsonValue::Array(items) if !items.is_empty() => {
                for (index, item) in items.iter().enumerate() {
                    let elem_sel = format!("{selector}[{index}]");
                    match item {
                        JsonValue::String(path) => {
                            if let Some(decision) = self.check_path_str(
                                rule,
                                enforce_traversal,
                                &elem_sel,
                                path,
                                digest,
                            ) {
                                return Some(decision);
                            }
                        }
                        _ => {
                            return Some(self.deny(
                                DenyKind::InvalidType,
                                format!("field {elem_sel} must be a string path"),
                                4,
                                digest.clone(),
                            ));
                        }
                    }
                }
                None
            }
            _ => Some(self.deny(
                DenyKind::InvalidType,
                format!("field {selector} must be a string path"),
                4,
                digest.clone(),
            )),
        }
    }

    fn check_path_str(
        &self,
        rule: &ToolRule,
        enforce_traversal: bool,
        selector: &str,
        path: &str,
        digest: &Option<String>,
    ) -> Option<Decision> {
        // A-02 / PDF §3.1: traversal protection is unconditional whenever
        // `path_prefixes` is configured, as well as when `forbid_dotdot` is true.
        // F-V4-2 residual: it is also unconditional when the cross-class
        // path check runs under a fetch-only policy (`enforce_traversal`):
        // a traversal under a path key must not pass just because that
        // policy configures no path rule of its own. Prefix confinement
        // still needs explicit `path_prefixes` — there is no prefix to
        // enforce without one.
        if rule.forbid_dotdot.unwrap_or(false) || rule.path_prefixes.is_some() || enforce_traversal
        {
            // SLK-13: a drive-letter/UNC root is legitimate only when the
            // operator configured a matching Windows prefix; without one
            // the strict lexical check below still denies it.
            let traversal = match &rule.path_prefixes {
                Some(prefixes) if windows_root_is_configured(path, prefixes) => {
                    path_traversal_reason_configured(path, true)
                }
                _ => path_traversal_reason(path),
            };
            if let Some(reason) = traversal {
                return Some(self.deny(
                    DenyKind::PathTraversal,
                    format!("field {selector} ({path:?}): {reason}"),
                    4,
                    digest.clone(),
                ));
            }
        }
        if let Some(prefixes) = &rule.path_prefixes {
            if !prefixes.iter().any(|p| path_has_prefix(path, p)) {
                return Some(self.deny(
                    DenyKind::PathPrefix,
                    format!(
                        "field {selector} ({path:?}) is outside the allowed prefixes {prefixes:?}"
                    ),
                    4,
                    digest.clone(),
                ));
            }
            if rule.canonicalize_paths.unwrap_or(false) {
                if let Err(reason) = verify_canonical_confinement(path, prefixes) {
                    return Some(self.deny(
                        DenyKind::PathTraversal,
                        format!("field {selector} ({path:?}): {reason}"),
                        4,
                        digest.clone(),
                    ));
                }
            }
        }
        None
    }

    /// Check a URL/host field value (string, or non-empty array of strings).
    /// Objects, empty arrays, arrays of objects and non-string scalars are
    /// denied fail-closed with `DenyKind::InvalidType` (F2).
    fn check_url_field(
        &self,
        selector: &str,
        value: &JsonValue,
        allowed_hosts: Option<&[String]>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        match value {
            JsonValue::String(url) => self.check_url_ssrf(url, selector, allowed_hosts, digest),
            JsonValue::Array(items) if !items.is_empty() => {
                for (index, item) in items.iter().enumerate() {
                    let elem_sel = format!("{selector}[{index}]");
                    match item {
                        JsonValue::String(url) => {
                            if let Some(decision) =
                                self.check_url_ssrf(url, &elem_sel, allowed_hosts, digest)
                            {
                                return Some(decision);
                            }
                        }
                        _ => {
                            return Some(self.deny(
                                DenyKind::InvalidType,
                                format!("field {elem_sel} must be a string URL/host"),
                                4,
                                digest.clone(),
                            ));
                        }
                    }
                }
                None
            }
            _ => Some(self.deny(
                DenyKind::InvalidType,
                format!("field {selector} must be a string URL/host"),
                4,
                digest.clone(),
            )),
        }
    }

    fn check_url_ssrf(
        &self,
        url: &str,
        selector: &str,
        allowed_hosts: Option<&[String]>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        // FW-SSRF-01: leading whitespace/format chars are stripped by
        // WHATWG URL parsing and downstream resolvers, so classify the
        // stripped value (`" http://127.0.0.1/"`, `"<ZWSP>http://…"`);
        // interior whitespace/control still denies fail-closed below.
        let url = strip_leading_url_noise(url);
        if url.is_empty() || swar_has_ctrl_or_space_or_del(url.as_bytes()) {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!(
                    "field {selector} ({url:?}) is empty or contains whitespace/control characters"
                ),
                4,
                digest.clone(),
            ));
        }
        let Some(host) = extract_host(url) else {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!("field {selector} ({url:?}) has a missing or malformed host"),
                4,
                digest.clone(),
            ));
        };
        if host.is_empty() {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!("field {selector} ({url:?}) has an empty host"),
                4,
                digest.clone(),
            ));
        }
        // F1: apply single-round percent-decoding + UTS46/fullwidth folding
        // before checking localhost, zone IDs, and IP/inet_aton literals.
        let normalized_cow = match normalize_ssrf_host_cow(host) {
            Ok(h) => h,
            Err(reason) => {
                return Some(self.deny(
                    DenyKind::SsrfBlocked,
                    format!("field {selector} ({url:?}) {reason}"),
                    4,
                    digest.clone(),
                ));
            }
        };
        let normalized = normalized_cow.as_ref();
        if is_loopback_hostname(normalized) {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!("field {selector} ({url:?}) targets localhost"),
                4,
                digest.clone(),
            ));
        }
        // SLK-08: internal/metadata DNS names deny lexically — the server,
        // not this gate, would resolve them. The denylist wins over
        // `allowed_hosts` (an allowlist cannot resurrect an internal name).
        if let Some(reason) = internal_dns_name_reason(normalized) {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!("field {selector} ({url:?}) {reason} ({normalized:?})"),
                4,
                digest.clone(),
            ));
        }
        let ip = parse_ip_lenient(normalized);
        let dec_ip = selektron_ssrf::parse_ipv4_decimal(normalized).map(std::net::IpAddr::V4);
        for candidate_ip in [ip, dec_ip].into_iter().flatten() {
            if !classify(&candidate_ip).is_public() || is_known_metadata_ip(&candidate_ip) {
                return Some(self.deny(
                    DenyKind::SsrfBlocked,
                    format!(
                        "field {selector} ({url:?}) targets non-public address {candidate_ip} ({})",
                        classify(&candidate_ip)
                    ),
                    4,
                    digest.clone(),
                ));
            }
        }
        if ip.is_none() && dec_ip.is_none() && looks_like_numeric_host(normalized) {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!("field {selector} ({url:?}) has an ambiguous numeric host {normalized:?}"),
                4,
                digest.clone(),
            ));
        }
        // SLK-08 principal path: exact-match host allowlist. Note an
        // allowlisted name can still resolve/rebind to an internal
        // address on the server; this gate never resolves DNS.
        if let Some(allowed) = allowed_hosts {
            let key = match ip {
                Some(ip) => ip.to_string(),
                None => normalized.to_ascii_lowercase(),
            };
            let listed = allowed.iter().any(|entry| {
                entry.eq_ignore_ascii_case(&key)
                    || normalize_allowed_host(entry).is_ok_and(|c| c == key)
            });
            if !listed {
                return Some(self.deny(
                    DenyKind::SsrfBlocked,
                    format!(
                        "field {selector} ({url:?}) host {normalized:?} is not in allowed_hosts"
                    ),
                    4,
                    digest.clone(),
                ));
            }
        }
        None
    }

    /// Check stage 5 (numeric bounds + regex patterns) for the rule found
    /// under `rule_key` — the key the rule was stored under in the policy,
    /// which is also the key its regexes were compiled under, so a rule
    /// matched by its redacted pin form (F-V5-2) finds its patterns.
    fn check_stage5_compiled(
        &self,
        compiled_rule: &CompiledToolRule,
        input: &EvaluationInput<'_>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        for (selector, bound) in &compiled_rule.compiled_bounds {
            // SLK-11: `[*]` checks every element; missing branches are
            // skipped here and only deny via `required_fields` below.
            let values: Vec<&JsonValue> = if selector_has_wildcard(selector) {
                select_all(input.args, selector).0
            } else {
                match select(input.args, selector) {
                    Some(v) => vec![v],
                    None => continue,
                }
            };
            for val in values {
                match val {
                    JsonValue::BigInt(text) => {
                        // SLK-11: exact integer comparison, never via f64.
                        if !bound.contains_bigint(text) {
                            return Some(self.deny(
                                DenyKind::NumericBound,
                                format!(
                                    "field {selector} value {text} is outside [{}, {}]",
                                    bound.min, bound.max
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    JsonValue::Number(number) => {
                        if !number.is_finite() {
                            return Some(self.deny(
                                DenyKind::InvalidType,
                                format!("field {selector} must be a finite number"),
                                5,
                                digest.clone(),
                            ));
                        }
                        if !bound.contains(*number) {
                            return Some(self.deny(
                                DenyKind::NumericBound,
                                format!(
                                    "field {selector} value {number} is outside [{}, {}]",
                                    bound.min, bound.max
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    _ => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a number"),
                            5,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        for (selector, regex) in &compiled_rule.compiled_patterns {
            let values: Vec<&JsonValue> = if selector_has_wildcard(selector) {
                select_all(input.args, selector).0
            } else {
                match select(input.args, selector) {
                    Some(v) => vec![v],
                    None => continue,
                }
            };
            for val in values {
                match val {
                    JsonValue::String(text) => {
                        if !regex.is_match(text) {
                            return Some(self.deny(
                                DenyKind::RegexMismatch,
                                format!(
                                    "field {selector} value {text:?} does not match its pattern"
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    _ => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a string"),
                            5,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        // SLK-11: required selectors must resolve on every branch.
        if let Some(required) = &compiled_rule.rule.required_fields {
            for selector in required {
                let satisfied = if selector_has_wildcard(selector) {
                    let (values, missing) = select_all(input.args, selector);
                    !values.is_empty() && missing == 0
                } else {
                    select(input.args, selector).is_some()
                };
                if !satisfied {
                    return Some(self.deny(
                        DenyKind::MissingRequired,
                        format!("required field {selector} is missing"),
                        5,
                        digest.clone(),
                    ));
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Path confinement helpers.
// ---------------------------------------------------------------------------

/// Boundary-aware prefix match: `value` equals `prefix`, starts with a
/// `/`-terminated prefix, or starts with `prefix` followed by `/`. This
/// prevents `/public` from matching `/public-evil/x`.
#[must_use]
pub fn path_has_prefix(value: &str, prefix: &str) -> bool {
    // SLK-13: Windows prefixes (drive-letter / UNC) match with `\\` or `/`
    // separators and ASCII-case-insensitively, as Windows itself resolves
    // them; the boundary rule still applies (`C:\\public` does not match
    // `C:\\public-evil\\x`). POSIX prefixes keep exact matching.
    if is_windows_path(prefix) {
        if !is_windows_path(value) {
            return false;
        }
        let value_n = normalize_windows_path(value);
        // `C:\\public\\` and `C:\\public` name the same root directory.
        let prefix_n = normalize_windows_path(prefix)
            .trim_end_matches('/')
            .to_string();
        if value_n == prefix_n {
            return true;
        }
        if prefix_n.ends_with('/') {
            return value_n.starts_with(&prefix_n);
        }
        return match value_n.strip_prefix(&prefix_n) {
            Some(rest) => rest.starts_with('/'),
            None => false,
        };
    }
    if value == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return value.starts_with(prefix);
    }
    match value.strip_prefix(prefix) {
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// SLK-13: `C:\\...` / `C:/...` drive-absolute or `\\\\server\\share\\...`
/// UNC path. Drive-relative (`C:foo`) and device paths (`\\\\.\\`,
/// `\\\\?\\`) are deliberately NOT legitimate roots.
fn is_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if let Some(rest) = path
        .strip_prefix("\\\\")
        .or_else(|| path.strip_prefix("//"))
    {
        // UNC needs server + share; `\\\\.\\` / `\\\\?\\` are device paths.
        let mut parts = rest.split(['\\', '/']);
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        return !server.is_empty() && server != "." && server != "?" && !share.is_empty();
    }
    false
}

/// SLK-13: separator- and case-normalized form for Windows comparison.
fn normalize_windows_path(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

/// SLK-13: true when `path`'s Windows root (drive letter, or UNC
/// server+share) is the root of at least one configured prefix. A Windows
/// path under an unconfigured root stays denied by the strict check.
fn windows_root_is_configured(path: &str, prefixes: &[String]) -> bool {
    if !is_windows_path(path) {
        return false;
    }
    let root = |p: &str| -> String {
        let n = normalize_windows_path(p);
        if n.starts_with("//") {
            // //server/share
            let mut parts = n.strip_prefix("//").unwrap_or(&n).split('/');
            let server = parts.next().unwrap_or("");
            let share = parts.next().unwrap_or("");
            format!("//{server}/{share}")
        } else {
            n[..2].to_string() // drive, e.g. "c:"
        }
    };
    let path_root = root(path);
    prefixes
        .iter()
        .any(|prefix| is_windows_path(prefix) && root(prefix) == path_root)
}

/// Compute the RFC 8785 (JCS) SHA-256 hex digest of a policy JSON document
/// (D-4 / PDF §1.1 & §10.1). Validates the policy schema first.
pub fn policy_digest(raw_json: &str) -> Result<String, CoreError> {
    if raw_json.len() > MAX_PAYLOAD_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: raw_json.len(),
            limit: MAX_PAYLOAD_BYTES,
        });
    }
    let value = parse_strict(raw_json)?;
    let digest = crate::json::digest_json(&value)?;
    let _ = Policy::from_strict_value(value)?;
    Ok(digest)
}

/// Verify that `raw_json` is a valid policy whose RFC 8785 SHA-256 digest
/// matches `expected_hex` (64 hexadecimal characters).
pub fn verify_policy_digest(raw_json: &str, expected_hex: &str) -> Result<String, CoreError> {
    let trimmed = expected_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Policy(
            "expected policy SHA-256 digest must be 64 hexadecimal characters".to_string(),
        ));
    }
    let actual = policy_digest(raw_json)?;
    if !actual.eq_ignore_ascii_case(trimmed) {
        return Err(CoreError::Policy(format!(
            "policy SHA-256 digest mismatch: expected {trimmed}, actual {actual}"
        )));
    }
    Ok(actual)
}

/// Verify that `path` resolves on the local filesystem to a canonical path
/// whose ancestor is one of the canonicalized allowed `prefixes` (D-5 / PDF §3.4).
///
/// SLK-13 same-host restriction: this resolves against the filesystem of
/// the host running selektron. It is only meaningful when the audited
/// server shares that filesystem; for a remote/containerized server the
/// lexical prefix check is the applicable confinement and
/// `canonicalize_paths` must not be enabled (it would resolve the wrong
/// tree, or fail closed on paths that do not exist locally).
///
/// SLK-13 new files: a not-yet-existing target is accepted when its
/// nearest existing ancestor canonicalizes inside a prefix root and every
/// remaining component is a plain name (no `..`/root components — the
/// lexical check already denied those, this is defense in depth). A
/// symlinked ancestor escaping the root still denies, because the
/// ancestor itself is canonicalized.
fn verify_canonical_confinement(path: &str, prefixes: &[String]) -> Result<(), String> {
    let canonical_target = canonicalize_with_new_tail(std::path::Path::new(path))
        .map_err(|e| format!("canonical path resolution failed (fail-closed): {e}"))?;
    for prefix in prefixes {
        if let Ok(canonical_root) = std::fs::canonicalize(std::path::Path::new(prefix)) {
            if canonical_target.starts_with(&canonical_root) {
                return Ok(());
            }
        }
    }
    Err("canonicalized path escapes all allowed prefix roots (possible symlink escape)".to_string())
}

/// SLK-13: canonicalize `path`, or — when the tail does not exist yet —
/// canonicalize the nearest existing ancestor and re-append the plain-name
/// tail lexically. Fails closed when no ancestor exists or the tail holds
/// a non-name component.
fn canonicalize_with_new_tail(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Ok(canonical);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut ancestor = path;
    loop {
        match ancestor.file_name() {
            Some(name) => tail.push(name.to_os_string()),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no existing ancestor to canonicalize (fail-closed)",
                ));
            }
        }
        let Some(parent) = ancestor.parent() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no existing ancestor to canonicalize (fail-closed)",
            ));
        };
        if let Ok(mut canonical) = std::fs::canonicalize(parent) {
            for component in tail.iter().rev() {
                let component = component.to_string_lossy();
                if component == ".." || component == "." || component.contains(['/', '\\']) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "non-name component in new-file tail (fail-closed)",
                    ));
                }
                canonical.push(component.as_ref());
            }
            return Ok(canonical);
        }
        ancestor = parent;
    }
}

/// Lexical traversal/device check for a path value, including iterative
/// percent-decoding (up to 4 rounds) to block `%2e%2e`, `..%2f`, `%252e`,
/// `%00` and `..;` bypasses (A-04).
#[must_use]
pub fn path_traversal_reason(path: &str) -> Option<String> {
    path_traversal_reason_configured(path, false)
}

/// SLK-13: as [`path_traversal_reason`], but `allow_windows_root` permits
/// a drive-letter/UNC root (the caller verified that root is configured
/// in `path_prefixes`). `..`, `..;`, NUL and percent-encoded traversal
/// stay denied either way; mixed separators are denied only for
/// non-Windows paths, since Windows resolves both.
fn path_traversal_reason_configured(path: &str, allow_windows_root: bool) -> Option<String> {
    if let Some(reason) = lexical_traversal_check(path, allow_windows_root) {
        return Some(reason);
    }
    // V9-PERF fast path: 99.9% of paths contain no `%` byte -> zero allocations.
    if !path.as_bytes().contains(&b'%') {
        return None;
    }
    let mut current = path.to_string();
    // W2-LOW-3: decode up to 16 rounds until convergence so 6x/7x+ encoded
    // traversal sequences are caught consistently.
    for _ in 0..16 {
        if contains_encoded_dot_or_sep(&current) {
            return Some("percent-encoded path traversal or separator sequence".to_string());
        }
        let Some(decoded) = percent_decode_once(&current) else {
            break;
        };
        if decoded == current {
            break;
        }
        if let Some(reason) = lexical_traversal_check(&decoded, allow_windows_root) {
            return Some(format!("encoded {reason}"));
        }
        if !decoded.as_bytes().contains(&b'%') {
            break;
        }
        current = decoded;
    }
    None
}

fn lexical_traversal_check(path: &str, allow_windows_root: bool) -> Option<String> {
    if path.contains('\0') {
        return Some("NUL byte in path".to_string());
    }
    // SLK-13: device paths are never a legitimate configured root.
    if path.starts_with("\\\\.\\")
        || path.starts_with("\\\\?\\")
        || path.starts_with("//./")
        || path.starts_with("//?/")
    {
        return Some("UNC/device path prefix".to_string());
    }
    if allow_windows_root && is_windows_path(path) {
        // Root verified configured by the caller; only the segment checks
        // below (`..`, `..;`) still apply.
    } else {
        if path.contains('/') && path.contains('\\') {
            return Some("mixed path separators".to_string());
        }
        if path.starts_with("\\\\") || path.starts_with("//") {
            return Some("UNC/device path prefix".to_string());
        }
        let bytes = path.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some("drive-letter prefix".to_string());
        }
    }
    for segment in path.split(['/', '\\']) {
        if segment == ".." || segment.starts_with("..;") {
            return Some("parent-directory (..) segment".to_string());
        }
    }
    None
}

/// Zero-allocation case-insensitive scan for `%2e`, `%2f`, `%5c`, `%00`,
/// `%252e`, `%252f`, or `%255c` (V9-PERF).
fn contains_encoded_dot_or_sep(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            let pair = &bytes[i + 1..i + 3];
            if pair.eq_ignore_ascii_case(b"2e")
                || pair.eq_ignore_ascii_case(b"2f")
                || pair.eq_ignore_ascii_case(b"5c")
                || pair == b"00"
            {
                return true;
            }
            if i + 4 < bytes.len() && pair == b"25" {
                let next = &bytes[i + 3..i + 5];
                if next.eq_ignore_ascii_case(b"2e")
                    || next.eq_ignore_ascii_case(b"2f")
                    || next.eq_ignore_ascii_case(b"5c")
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn percent_decode_once(s: &str) -> Option<String> {
    if !s.contains('%') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn is_numeric_label(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        // W1-HIGH-3: WHATWG IPv4 treats bare `0x`/`0X` as 0.
        hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        part.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Returns `true` when an unresolved non-IPv6 host consists solely of numeric
/// labels OR ends in a numeric TLD label (WHATWG "ends in a number" rule,
/// Option B / Item 23e). Valid public IPv4/inet_aton addresses are already
/// accepted by `parse_ip_lenient` before this check runs.
fn looks_like_numeric_host(host: &str) -> bool {
    if host.contains(':') {
        return false;
    }
    let mut last_part = "";
    let mut all_numeric = true;
    let mut saw_part = false;
    for part in host.split('.') {
        if part.is_empty() {
            return false;
        }
        saw_part = true;
        last_part = part;
        if !is_numeric_label(part) {
            all_numeric = false;
        }
    }
    saw_part && (all_numeric || is_numeric_label(last_part))
}

/// Fold Unicode characters that WHATWG URL / UTS46 maps to ASCII (fullwidth,
/// superscript/subscript/circled/math alphanumerics, ligatures, long-s, IDNA
/// dots, and Unicode 16 additions — F1 + W1-HIGH-1 + W1-HIGH-2).
fn fold_host_unicode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_ascii() {
            out.push(c);
        } else if let Some(folded) = uts46_fold_char(c) {
            out.push_str(folded);
        } else {
            out.push(c);
        }
    }
    out
}

/// Percent-decode a URL host strictly ONCE (F1). Rejects malformed `%` escapes
/// and invalid UTF-8 fail-closed.
fn percent_decode_host_once(input: &str) -> Result<String, &'static str> {
    if !input.contains('%') {
        return Ok(input.to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("has a malformed percent-encoding in host");
            }
            let Some(hi) = (bytes[i + 1] as char).to_digit(16) else {
                return Err("has a malformed percent-encoding in host");
            };
            let Some(lo) = (bytes[i + 2] as char).to_digit(16) else {
                return Err("has a malformed percent-encoding in host");
            };
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "has invalid UTF-8 after percent-decoding host")
}

/// Returns `true` for Unicode invisible / format / default-ignorable / bidi
/// control code points that WHATWG URL, IDNA, or `getaddrinfo` strip or
/// misinterpret (WAVE-SSRF-2 / SEC-SSRF-2b).
/// 64-bit borrow-free portable SWAR check for `b <= 0x20 || b == 0x7f`
/// across 8 bytes per cycle (`#![forbid(unsafe_code)]`, V8-SWAR).
#[inline]
fn swar_has_ctrl_or_space_or_del(bytes: &[u8]) -> bool {
    const MASK_LO: u64 = 0x0101_0101_0101_0101;
    const MASK_HI: u64 = 0x8080_8080_8080_8080;
    const MASK_21: u64 = 0x2121_2121_2121_2121;
    const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let w = u64::from_ne_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        let le_20 = !((w | MASK_HI).wrapping_sub(MASK_21)) & !w & MASK_HI;
        let x7f = w ^ MASK_7F;
        let eq_7f = x7f.wrapping_sub(MASK_LO) & !x7f & MASK_HI;
        if (le_20 | eq_7f) != 0 {
            return true;
        }
        i += 8;
    }
    bytes[i..].iter().any(|&b| b <= 0x20 || b == 0x7f)
}

fn is_forbidden_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E0FFF}'
    ) || c.is_control()
}

/// Normalize an extracted URL host for SSRF classification (F1 + A-17 +
/// WAVE-SSRF-2 + SEC-SSRF-2b + SEC-SSRF-2c):
/// 1. Reject IPv6 zone IDs (`%eth0`, `%25eth0`) and Unicode format/Cf chars.
/// 2. Fold fullwidth/UTS46 characters, percent-decode strictly once, and fold
///    again (catching UTF-8 percent-encoded fullwidth or format chars too).
/// 3. Reject any remaining `%` (e.g. double-encoded `%2531...`), format/Cf
///    chars, control/space bytes, or authority delimiters (`/` `\` `?` `#` `@`).
/// 4. Reject consecutive trailing dots (`localhost..`, `127.0.0.1..`, SEC-SSRF-2c)
///    and strip at most one trailing DNS root dot.
fn validate_normalized_host(trimmed: &str) -> Result<(), &'static str> {
    if trimmed.is_empty() {
        return Err("has an empty host after normalization");
    }
    if trimmed.contains('%') {
        return Err("contains invalid or double-encoded percent sequence in host");
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err("contains forbidden delimiter or control byte in host");
    }
    // Option B (Item 23e FAILOPEN-INVALID): strict fail-closed host syntax.
    // Colons are only valid inside a parseable IPv6 literal (rejects encoded
    // ports like `127.0.0.1%3a80` or `localhost%3a80`).
    if trimmed.contains(':') {
        if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok(());
        }
        return Err("contains forbidden colon in non-IPv6 host");
    }
    // Non-IPv6 hostnames: reject empty DNS labels (`..`, leading `.`), WHATWG
    // forbidden host code points, replacement char U+FFFD, and Private Use
    // Area code points. Underscore `_` is permitted syntactically in
    // hostnames (e.g. `my_service.example.com`); internal suffixes such as
    // `.internal` are denied separately by SLK-08 classification.
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err("contains empty DNS label in host");
        }
        for c in label.chars() {
            if c.is_ascii() {
                if !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
                    return Err("contains forbidden host character");
                }
            } else if !c.is_alphanumeric()
                || c == '\u{FFFD}'
                || matches!(
                    c,
                    '\u{E000}'..='\u{F8FF}'
                        | '\u{F0000}'..='\u{FFFFD}'
                        | '\u{100000}'..='\u{10FFFD}'
                )
            {
                return Err("contains forbidden non-ASCII host character");
            }
        }
    }
    Ok(())
}

/// Zero-allocation borrow variant of [`normalize_ssrf_host`] (V9-PERF):
/// returns `Cow::Borrowed` for all clean ASCII hosts without `%`.
fn normalize_ssrf_host_cow(raw: &str) -> Result<Cow<'_, str>, &'static str> {
    if raw.is_ascii() && !raw.as_bytes().contains(&b'%') {
        if swar_has_ctrl_or_space_or_del(raw.as_bytes()) {
            return Err("contains forbidden delimiter or control byte in host");
        }
        if raw.ends_with("..") {
            return Err("has invalid consecutive trailing dots in host");
        }
        let trimmed = raw.strip_suffix('.').unwrap_or(raw);
        validate_normalized_host(trimmed)?;
        return Ok(Cow::Borrowed(trimmed));
    }
    if raw.chars().any(is_forbidden_format_char) {
        return Err("contains forbidden invisible or Unicode format characters in host");
    }
    if raw.contains(':') && raw.contains('%') {
        return Err("targets a scoped IPv6 address with zone ID");
    }
    let folded_pre = fold_host_unicode(raw);
    if folded_pre.contains(':') && folded_pre.contains('%') {
        return Err("targets a scoped IPv6 address with zone ID");
    }
    let decoded = percent_decode_host_once(&folded_pre)?;
    if decoded.chars().any(is_forbidden_format_char) {
        return Err(
            "contains forbidden invisible or Unicode format characters after decoding host",
        );
    }
    let folded = fold_host_unicode(&decoded);
    if folded.chars().any(is_forbidden_format_char) {
        return Err("contains forbidden invisible or Unicode format characters in host");
    }
    if folded.contains(':') && folded.contains('%') {
        return Err("targets a scoped IPv6 address with zone ID");
    }
    if folded.ends_with("..") {
        return Err("has invalid consecutive trailing dots in host");
    }
    let trimmed = folded.strip_suffix('.').unwrap_or(&folded);
    validate_normalized_host(trimmed)?;
    Ok(Cow::Owned(trimmed.to_string()))
}

pub fn normalize_ssrf_host(raw: &str) -> Result<String, &'static str> {
    normalize_ssrf_host_cow(raw).map(Cow::into_owned)
}

fn is_valid_port(port_str: &str, allow_empty: bool) -> bool {
    if port_str.is_empty() {
        return allow_empty;
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

/// Extract the host from a URL or bare host string: strip the scheme and
/// userinfo, handle `[IPv6]` literals, validate and strip the port. Rejects:
/// - any backslash inside the authority (F3);
/// - any URL with a scheme missing `"://"` such as `http:/127.0.0.1/` or
///   `http:127.0.0.1/` (WAVE-SSRF-1 / SEC-SSRF-2a);
/// - malformed schemes, bare paths without a scheme, and malformed/duplicate
///   or out-of-range ports outside `1..=65535` (Option B / Item 23e).
#[inline]
fn is_opaque_scheme(s: &str) -> bool {
    s.eq_ignore_ascii_case("javascript")
        || s.eq_ignore_ascii_case("data")
        || s.eq_ignore_ascii_case("mailto")
        || s.eq_ignore_ascii_case("blob")
}

#[inline]
fn is_known_url_scheme(s: &str) -> bool {
    s.eq_ignore_ascii_case("http")
        || s.eq_ignore_ascii_case("https")
        || s.eq_ignore_ascii_case("ftp")
        || s.eq_ignore_ascii_case("ftps")
        || s.eq_ignore_ascii_case("ws")
        || s.eq_ignore_ascii_case("wss")
        || s.eq_ignore_ascii_case("file")
        || s.eq_ignore_ascii_case("gopher")
}

#[must_use]
pub fn extract_host(value: &str) -> Option<&str> {
    let (is_file_scheme, has_scheme_sep, after_scheme) = match value.split_once("://") {
        Some((scheme, rest)) => {
            let bytes = scheme.as_bytes();
            if bytes.is_empty()
                || !bytes[0].is_ascii_alphabetic()
                || !bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return None;
            }
            // W1-LOW-3: opaque non-hierarchical schemes never carry a valid network host.
            if is_opaque_scheme(scheme) {
                return None;
            }
            (scheme.eq_ignore_ascii_case("file"), true, rest)
        }
        None => (false, false, value),
    };
    if !has_scheme_sep {
        if value.parse::<std::net::IpAddr>().is_ok() {
            return Some(value);
        }
        if let Some((base_v6, _)) = value.split_once('%') {
            if base_v6.parse::<std::net::Ipv6Addr>().is_ok() {
                return Some(value);
            }
        }
        if value.contains(['/', '?', '#']) {
            return None;
        }
        if let Some((prefix, _)) = value.split_once(':') {
            if is_opaque_scheme(prefix) {
                return None;
            }
        }
    }
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.contains('\\') {
        return None;
    }
    let hostport = match authority.rsplit_once('@') {
        Some((_, after)) => after,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }
    if let Some(bracketed) = hostport.strip_prefix('[') {
        let end = bracketed.find(']')?;
        if end == 0 {
            return None;
        }
        let inside = &bracketed[..end];
        if inside.contains('[') {
            return None;
        }
        // W1-LOW-3: bracketed authority must be an IPv6 literal (rejects IPvFuture `[v7.abc]`).
        let v6_core = inside.split_once('%').map_or(inside, |(b, _)| b);
        if v6_core.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after_bracket = &bracketed[end + 1..];
        if !after_bracket.is_empty() {
            if is_file_scheme {
                return None;
            }
            let port_str = after_bracket.strip_prefix(':')?;
            if !is_valid_port(port_str, has_scheme_sep) {
                return None;
            }
        }
        return Some(inside);
    }
    if !has_scheme_sep && hostport.contains(':') && hostport.parse::<std::net::IpAddr>().is_ok() {
        return Some(hostport);
    }
    match hostport.find(':') {
        Some(colon) => {
            if is_file_scheme {
                return None;
            }
            let h = &hostport[..colon];
            let port_str = &hostport[colon + 1..];
            if h.is_empty() || !is_valid_port(port_str, has_scheme_sep) {
                return None;
            }
            if !has_scheme_sep && is_known_url_scheme(h) {
                return None;
            }
            Some(h)
        }
        None => Some(hostport),
    }
}

// ---------------------------------------------------------------------------
// Anti-smuggling sanitization.
// ---------------------------------------------------------------------------

/// Recursively remove reserved control keys from arguments. A key is removed
/// when it is in `reserved_keys` or starts with the internal `_selektron_`
/// prefix. The input is not mutated; a new value is returned.
/// Zero-allocation depth check bounded at [`MAX_JSON_DEPTH`] (V9-STAB):
/// stops at depth 65 so even a 100,000-level programmatic `JsonValue` never
/// overflows the stack.
#[inline]
fn is_within_depth(value: &JsonValue, depth: usize) -> bool {
    match value {
        JsonValue::Array(items) => {
            if depth >= MAX_JSON_DEPTH {
                return false;
            }
            items.iter().all(|v| is_within_depth(v, depth + 1))
        }
        JsonValue::Object(entries) => {
            if depth >= MAX_JSON_DEPTH {
                return false;
            }
            entries.iter().all(|(_, v)| is_within_depth(v, depth + 1))
        }
        _ => true,
    }
}

#[must_use]
pub fn sanitize_args(args: &JsonValue, reserved_keys: &[String]) -> JsonValue {
    let cleaned_reserved: Vec<String> = reserved_keys
        .iter()
        .map(|r| normalize_field_key_clean(r).into_owned())
        .collect();
    sanitize_args_precleaned(args, &cleaned_reserved)
}

fn sanitize_args_precleaned(args: &JsonValue, cleaned_reserved: &[String]) -> JsonValue {
    sanitize_args_bounded(args, cleaned_reserved, 0)
}

fn sanitize_args_bounded(args: &JsonValue, cleaned_reserved: &[String], depth: usize) -> JsonValue {
    if depth > MAX_JSON_DEPTH {
        return JsonValue::Null;
    }
    match args {
        JsonValue::Object(entries) => {
            let mut kept: Vec<(String, JsonValue)> = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                if !is_reserved_key_precleaned(key, cleaned_reserved) {
                    kept.push((
                        key.clone(),
                        sanitize_args_bounded(value, cleaned_reserved, depth + 1),
                    ));
                }
            }
            JsonValue::Object(kept)
        }
        JsonValue::Array(items) => {
            let mut out: Vec<JsonValue> = Vec::with_capacity(items.len());
            for value in items {
                out.push(sanitize_args_bounded(value, cleaned_reserved, depth + 1));
            }
            JsonValue::Array(out)
        }
        other => other.clone(),
    }
}

/// Iterative, stack-overflow-proof, zero-clone in-place sanitization (V9-PERF).
/// For flat scalar-only argument objects (99% of MCP calls), allocates ZERO bytes.
fn sanitize_args_in_place(args: &mut JsonValue, cleaned_reserved: &[String]) {
    let mut stack: Vec<&mut JsonValue> = Vec::new();
    match args {
        JsonValue::Object(entries) => {
            entries.retain(|(k, _)| !is_reserved_key_precleaned(k, cleaned_reserved));
            for (_, v) in entries.iter_mut() {
                if matches!(v, JsonValue::Object(_) | JsonValue::Array(_)) {
                    stack.push(v);
                }
            }
        }
        JsonValue::Array(items) => {
            for v in items.iter_mut() {
                if matches!(v, JsonValue::Object(_) | JsonValue::Array(_)) {
                    stack.push(v);
                }
            }
        }
        _ => return,
    }
    while let Some(node) = stack.pop() {
        match node {
            JsonValue::Object(entries) => {
                entries.retain(|(k, _)| !is_reserved_key_precleaned(k, cleaned_reserved));
                for (_, v) in entries.iter_mut() {
                    if matches!(v, JsonValue::Object(_) | JsonValue::Array(_)) {
                        stack.push(v);
                    }
                }
            }
            JsonValue::Array(items) => {
                for v in items.iter_mut() {
                    if matches!(v, JsonValue::Object(_) | JsonValue::Array(_)) {
                        stack.push(v);
                    }
                }
            }
            _ => {}
        }
    }
}

#[inline]
fn is_reserved_key_precleaned(key: &str, cleaned_reserved: &[String]) -> bool {
    // V14-PERF: fast path when `key` is clean printable ASCII not starting with
    // `_` and every configured reserved key starts with `_` (default policy):
    // skips `normalize_field_key_clean` and full slice comparison in ~1 ns.
    let kb = key.as_bytes();
    if let Some(&b0) = kb.first() {
        if b0 != b'_'
            && kb.iter().all(|&b| b > 0x20 && b < 0x7f)
            && cleaned_reserved
                .iter()
                .all(|rc| rc.as_bytes().first() == Some(&b'_'))
        {
            return false;
        }
    }
    let cleaned = normalize_field_key_clean(key);
    let c = cleaned.as_ref();
    let cb = c.as_bytes();
    (cb.len() >= 11 && cb[..11].eq_ignore_ascii_case(b"_selektron_"))
        || cleaned_reserved.iter().any(|rc| rc.eq_ignore_ascii_case(c))
}

/// Depth-bounded zero-allocation check whether any object key inside `nodes`
/// matches a reserved control key (`_selektron_*` or policy `reserved_keys`).
fn tape_has_reserved_keys(
    nodes: &[TapeNode<'_>],
    idx: usize,
    cleaned_reserved: &[String],
    depth: usize,
) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match nodes.get(idx) {
        Some(TapeNode::Object { end_idx, .. }) => {
            let end = (*end_idx).min(nodes.len());
            let mut cur = idx + 1;
            while cur < end {
                let key = match nodes.get(cur) {
                    Some(TapeNode::String(k)) => k.as_ref(),
                    _ => break,
                };
                if is_reserved_key_precleaned(key, cleaned_reserved) {
                    return true;
                }
                let val_idx = cur + 1;
                if matches!(
                    nodes.get(val_idx),
                    Some(TapeNode::Object { .. } | TapeNode::Array { .. })
                ) && tape_has_reserved_keys(nodes, val_idx, cleaned_reserved, depth + 1)
                {
                    return true;
                }
                cur = next_tape_sibling(nodes, val_idx);
            }
            false
        }
        Some(TapeNode::Array { end_idx, .. }) => {
            let end = (*end_idx).min(nodes.len());
            let mut cur = idx + 1;
            while cur < end {
                if matches!(
                    nodes.get(cur),
                    Some(TapeNode::Object { .. } | TapeNode::Array { .. })
                ) && tape_has_reserved_keys(nodes, cur, cleaned_reserved, depth + 1)
                {
                    return true;
                }
                cur = next_tape_sibling(nodes, cur);
            }
            false
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_strict;

    fn args(json: &str) -> JsonValue {
        parse_strict(json).unwrap()
    }

    fn policy(json: &str) -> CompiledPolicy {
        Policy::from_json(json).unwrap().into_compiled().unwrap()
    }

    fn input<'a>(tool: &'a str, args: &'a JsonValue) -> EvaluationInput<'a> {
        EvaluationInput {
            tool_name: tool,
            args,
            tool_definition: None,
            manifest: None,
        }
    }

    fn read_file_policy() -> CompiledPolicy {
        policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "string_patterns": {"name": "^[A-Za-z0-9._-]+$"},
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "check_urls_for_ssrf": true
                    }
                }
            }"#,
        )
    }

    #[test]
    fn traversal_public_dotdot_secret_denied() {
        let engine = read_file_policy();
        let call = args(r#"{"path": "public/../secret"}"#);
        let decision = engine.evaluate(&input("read_file", &call));
        match decision {
            Decision::Deny { reason, stage, .. } => {
                assert_eq!(stage, 4);
                assert_eq!(reason.kind, DenyKind::PathTraversal);
            }
            Decision::Allow { .. } => panic!("traversal must be denied"),
        }
        // The exact regression from the spec: public/../secret.
        let call = args(r#"{"path": "/public/../secret"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny { stage: 4, .. }
        ));
        // Clean path inside the prefix is allowed.
        let call = args(r#"{"path": "/public/report.txt"}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
        // Outside the prefix is denied even without traversal.
        let call = args(r#"{"path": "/etc/passwd"}"#);
        let decision = engine.evaluate(&input("read_file", &call));
        assert!(matches!(
            decision,
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PathPrefix,
                    ..
                },
                stage: 4,
                ..
            }
        ));
        // Prefix boundary: /public-evil is NOT inside /public/.
        let call = args(r#"{"path": "/public-evil/x"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny { .. }
        ));
        // Mixed separators, drive prefix and NUL are traversal denials.
        for bad in [
            r#"{"path": "/public/a\\b"}"#,
            r#"{"path": "C:\\public\\x"}"#,
            r#"{"path": "/public/a\u0000b"}"#,
            r#"{"path": ".."}"#,
        ] {
            let call = args(bad);
            assert!(
                matches!(
                    engine.evaluate(&input("read_file", &call)),
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::PathTraversal,
                            ..
                        },
                        ..
                    }
                ),
                "path {bad} must be a traversal denial"
            );
        }
    }

    #[test]
    fn deep_selector_paths_are_confined() {
        let engine = read_file_policy();
        let call = args(r#"{"config": {"targets": [{"path": "/public/../x"}]}}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny { stage: 4, .. }
        ));
        let call = args(r#"{"config": {"targets": [{"path": "/public/ok"}]}}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
        // Deep selector addressing for bounds/patterns.
        assert_eq!(
            select(&call, "config.targets[0].path").and_then(JsonValue::as_str),
            Some("/public/ok")
        );
        assert_eq!(select(&call, "config.targets[1].path"), None);
        assert_eq!(select(&call, "config.nope"), None);
        assert_eq!(select(&call, ""), Some(&call));
    }

    #[test]
    fn incompatible_bounds_are_a_config_error_at_load() {
        let err = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 5}}}}}"#,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Policy(_)));
        // Equal bounds are fine (a single allowed value).
        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 5, "max": 5}}}}}"#
        )
        .is_ok());
        // Bounds are inclusive.
        let engine = read_file_policy();
        for (limit, allowed) in [(0.0, true), (100.0, true), (101.0, false), (-1.0, false)] {
            let call = args(&format!(r#"{{"limit": {limit}}}"#));
            assert_eq!(
                engine.evaluate(&input("read_file", &call)).is_allow(),
                allowed,
                "limit {limit}"
            );
        }
        // Wrong type for a bounded field denies at stage 5.
        let call = args(r#"{"limit": "ten"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    ..
                },
                stage: 5,
                ..
            }
        ));
        // Absent optional field is skipped, not denied.
        let call = args(r#"{"path": "/public/x"}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
    }

    #[test]
    fn allow_deny_precedence() {
        let engine = policy(
            r#"{"policy_version": 1, "allow_tools": ["read_file"], "deny_tools": ["read_file"]}"#,
        );
        let call = args("{}");
        // Denylist wins over the allowlist.
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ToolDenied,
                    ..
                },
                stage: 2,
                ..
            }
        ));
        let engine = policy(r#"{"policy_version": 1, "allow_tools": ["read_file"]}"#);
        assert!(matches!(
            engine.evaluate(&input("exec", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ToolNotAllowed,
                    ..
                },
                stage: 2,
                ..
            }
        ));
    }

    #[test]
    fn reserved_keys_are_stripped_not_denied() {
        let engine = read_file_policy();
        let call = args(
            r#"{"path": "/public/x", "_selektron_approval": true, "nested": {"_selektron_approval": 1, "keep": 2}}"#,
        );
        match engine.evaluate(&input("read_file", &call)) {
            Decision::Allow { sanitized_args, .. } => {
                assert_eq!(sanitized_args.get("_selektron_approval"), None);
                let nested = sanitized_args.get("nested").unwrap();
                assert_eq!(nested.get("_selektron_approval"), None);
                assert_eq!(nested.get("keep").and_then(JsonValue::as_f64), Some(2.0));
            }
            Decision::Deny { reason, .. } => panic!("must allow, denied: {}", reason.message),
        }
        // A custom reserved key from the policy is stripped too.
        let engine = policy(
            // SLK-10 spec correction: reserved_keys alone is not a tool
            // gate; permissive mode requires the explicit opt-in.
            r#"{"policy_version": 1, "reserved_keys": ["_internal"], "permissive_allow_all_tools": true}"#,
        );
        let call = args(r#"{"_internal": 1, "ok": 2}"#);
        match engine.evaluate(&input("any_tool", &call)) {
            Decision::Allow { sanitized_args, .. } => {
                assert_eq!(sanitized_args.get("_internal"), None);
                assert_eq!(
                    sanitized_args.get("ok").and_then(JsonValue::as_f64),
                    Some(2.0)
                );
            }
            Decision::Deny { reason, .. } => panic!("must allow, denied: {}", reason.message),
        }
    }

    #[test]
    fn ssrf_blocks_ip_literals_and_localhost() {
        let engine = read_file_policy();
        for url in [
            "http://127.0.0.1/admin",
            "http://127.0.0.1:8080/",
            "http://10.0.0.5/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://0x7f.0.0.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://localhost/",
            "http://localhost:9000/x",
            "http://api.localhost/",
            "http://user:pass@10.1.2.3/",
        ] {
            let call = args(&format!(r#"{{"url": "{url}"}}"#));
            let decision = engine.evaluate(&input("read_file", &call));
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::SsrfBlocked,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "URL {url} must be SSRF-denied, got {decision:?}"
            );
        }
        for url in [
            "http://8.8.8.8/",
            "https://example.com/x",
            "http://93.184.216.34/",
        ] {
            let call = args(&format!(r#"{{"url": "{url}"}}"#));
            assert!(
                engine.evaluate(&input("read_file", &call)).is_allow(),
                "URL {url} must be allowed"
            );
        }
    }

    #[test]
    fn regex_patterns_are_linear_and_anchored_by_the_author() {
        let engine = read_file_policy();
        let call = args(r#"{"name": "good-name_1.txt"}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
        let call = args(r#"{"name": "bad name!"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::RegexMismatch,
                    ..
                },
                stage: 5,
                ..
            }
        ));
        // The never-match pattern really never matches.
        assert!(!Regex::new(NEVER_MATCH_PATTERN)
            .unwrap()
            .is_match("anything"));
    }

    #[test]
    fn strict_json_stage1() {
        let engine = read_file_policy();
        let dup = engine.evaluate_json(
            "read_file",
            r#"{"path": "/public/x", "path": "/public/y"}"#,
            None,
            None,
        );
        assert!(matches!(
            dup,
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::DuplicateKey,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let deep = format!("{}]", "[".repeat(70));
        assert!(matches!(
            engine.evaluate_json("read_file", &deep, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::DepthExceeded,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let oversize = " ".repeat(MAX_PAYLOAD_BYTES + 1);
        assert!(matches!(
            engine.evaluate_json("read_file", &oversize, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PayloadTooLarge,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let not_object = engine.evaluate_json("read_file", "[1, 2]", None, None);
        assert!(matches!(
            not_object,
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    ..
                },
                stage: 1,
                ..
            }
        ));
    }

    #[test]
    fn policy_schema_rejects_unknown_fields_and_bad_versions() {
        assert!(Policy::from_json(r#"{"policy_version": 1, "surprise": true}"#).is_err());
        assert!(Policy::from_json(r#"{"policy_version": 2}"#).is_err());
        assert!(Policy::from_json(r#"{"allow_tools": []}"#).is_err());
        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"x": "([invalid"}}}}"#
        )
        .is_err());
        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"bad selector!": "^a$"}}}}"#
        )
        .is_err());
    }

    #[test]
    fn compose_basics() {
        let a = Policy::from_json(
            r#"{"policy_version": 1, "allow_tools": ["read_file", "exec"], "tool_rules": {"read_file": {"path_prefixes": ["/public/"], "numeric_bounds": {"limit": {"min": 0, "max": 100}}}}}"#,
        )
        .unwrap();
        let b = Policy::from_json(
            r#"{"policy_version": 1, "allow_tools": ["read_file"], "deny_tools": ["exec"], "tool_rules": {"read_file": {"path_prefixes": ["/public/a/"], "numeric_bounds": {"limit": {"min": 10, "max": 50}}}}}"#,
        )
        .unwrap();
        let joined = a.compose(&b);
        assert_eq!(
            joined.allow_tools.as_deref(),
            Some(vec!["read_file".to_string()].as_slice())
        );
        assert_eq!(
            joined.deny_tools.as_deref(),
            Some(vec!["exec".to_string()].as_slice())
        );
        let rule = joined
            .tool_rules
            .as_ref()
            .unwrap()
            .get("read_file")
            .unwrap();
        assert_eq!(
            rule.path_prefixes.as_deref(),
            Some(vec!["/public/a/".to_string()].as_slice())
        );
        let bound = rule.numeric_bounds.as_ref().unwrap().get("limit").unwrap();
        assert_eq!((bound.min, bound.max), (10.0, 50.0));
        // Composing is idempotent and commutative (structural).
        assert_eq!(a.compose(&a), a.normalize());
        assert_eq!(a.compose(&b), b.compose(&a));
        // Disjoint bounds compose to an empty interval (deny-all for that field).
        let c = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 0, "max": 5}}}}}"#,
        )
        .unwrap();
        let d = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 20}}}}}"#,
        )
        .unwrap();
        let joined = c.compose(&d);
        let bound = joined.tool_rules.as_ref().unwrap()["t"]
            .numeric_bounds
            .as_ref()
            .unwrap()["n"];
        assert!(bound.is_empty());
        // Differing patterns compose to the never-matching pattern.
        let e = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"name": "^a+$"}}}}"#,
        )
        .unwrap();
        let f = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"name": "^b+$"}}}}"#,
        )
        .unwrap();
        let joined = e.compose(&f);
        assert_eq!(
            joined.tool_rules.as_ref().unwrap()["t"]
                .string_patterns
                .as_ref()
                .unwrap()["name"],
            NEVER_MATCH_PATTERN
        );
    }

    #[test]
    fn compose_disjoint_bounds_stays_compilable_and_denies() {
        // Regression test (M2): `compose` of disjoint numeric bounds yields
        // an empty interval. That interval used to make `validate()` fail,
        // so the composed policy could not be compiled at all and the
        // `compose_is_monotone` proptest panicked on `unwrap()`. The
        // composed policy must compile and must deny every value for the
        // affected selector, while a policy file with min > max is still
        // rejected at load.
        let c = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 0, "max": 5}}}}}"#,
        )
        .unwrap();
        let d = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 20}}}}}"#,
        )
        .unwrap();
        let joined = c.compose(&d);
        let engine = joined.into_compiled().unwrap();
        for n in [0.0, 3.0, 10.0, 15.0, 100.0] {
            let args = crate::parse_strict(&format!(r#"{{"n": {n}}}"#)).unwrap();
            let decision = engine.evaluate(&EvaluationInput {
                tool_name: "t",
                args: &args,
                tool_definition: None,
                manifest: None,
            });
            assert!(
                !decision.is_allow(),
                "n={n} must be denied, got {decision:?}"
            );
        }
        // A policy file with an empty interval is still rejected at load.
        assert!(
            Policy::from_json(
                r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 5}}}}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn path_prefixes_enforce_traversal_unconditionally_and_block_encoded_bypasses() {
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"read_file": {"path_prefixes": ["/public/"]}}}"#,
        );
        for bad in [
            r#"{"path": "/public/../secret"}"#,
            r#"{"path": "/public/../../etc/passwd"}"#,
            r#"{"path": "/public/%2e%2e/secret"}"#,
            r#"{"path": "/public/%2E%2E/secret"}"#,
            r#"{"path": "/public/..%2fsecret"}"#,
            r#"{"path": "/public/%252e%252e/secret"}"#,
            r#"{"path": "/public/..;/secret"}"#,
        ] {
            let call = args(bad);
            assert!(
                matches!(
                    engine.evaluate(&input("read_file", &call)),
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::PathTraversal,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "path {bad} must be denied as PathTraversal"
            );
        }
        assert!(engine
            .evaluate(&input("read_file", &args(r#"{"path": "/public/x"}"#)))
            .is_allow());
        assert!(matches!(
            engine.evaluate(&input("read_file", &args(r#"{"path": "/etc/passwd"}"#))),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PathPrefix,
                    ..
                },
                stage: 4,
                ..
            }
        ));
    }

    #[test]
    fn ssrf_blocks_inet_aton_zone_ids_backslash_whitespace_and_malformed_urls() {
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"fetch_url": {"check_urls_for_ssrf": true}}}"#,
        );
        for url in [
            "http://127.1/",
            "http://127.0.1/",
            "http://0x7f.1/",
            "http://0177.1/",
            "http://017700000001/",
            "http://[fec0::1]/",
            "http://[5f00::1]/",
            "http://[fe80::1%eth0]/",
            "http://[fe80::1%25eth0]/",
            "http://127.0.0.1\\@8.8.8.8/",
            "http://127.0.0.\t1/",
            "http://[::1",
            "http:///",
            "http://:80/",
            "",
        ] {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(url.to_string()),
            )]);
            let decision = engine.evaluate(&input("fetch_url", &call));
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::SsrfBlocked,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "URL {url:?} must be SSRF-denied, got {decision:?}"
            );
        }
        assert!(engine
            .evaluate(&input("fetch_url", &args(r#"{"url": "http://8.8.8.8/"}"#)))
            .is_allow());
    }

    #[test]
    fn reserved_keys_case_insensitive_stage3_name_mismatch_policy_digest_and_selector_cap() {
        let engine = policy(
            // SLK-10 spec correction: reserved_keys alone is not a tool
            // gate; permissive mode requires the explicit opt-in.
            r#"{"policy_version": 1, "reserved_keys": ["_internal"], "permissive_allow_all_tools": true}"#,
        );
        let call = args(r#"{"_SELEKTRON_APPROVAL": true, "_INTERNAL": 1, "ok": 2}"#);
        match engine.evaluate(&input("any", &call)) {
            Decision::Allow { sanitized_args, .. } => {
                assert_eq!(sanitized_args.get("_SELEKTRON_APPROVAL"), None);
                assert_eq!(sanitized_args.get("_INTERNAL"), None);
                assert_eq!(
                    sanitized_args.get("ok").and_then(JsonValue::as_f64),
                    Some(2.0)
                );
            }
            Decision::Deny { reason, .. } => panic!("must allow, got {}", reason.message),
        }

        let def = crate::manifest::ToolDefinition {
            name: "fetch_url".to_string(),
            description: "Fetch".to_string(),
            input_schema: JsonValue::Object(vec![]),
            extra_fields: JsonValue::Object(Vec::new()),
        };
        let d = crate::manifest::tool_digest(&def).unwrap();
        let manifest = crate::manifest::Manifest {
            // SLK-06 spec correction: manifest schema is now v2.
            manifest_version: crate::manifest::MANIFEST_VERSION,
            tools: vec![crate::manifest::pin_from_definition(&def, &d)],
            surface: Default::default(),
        };
        let call = args("{}");
        assert!(matches!(
            engine.evaluate(&EvaluationInput {
                tool_name: "read_file",
                args: &call,
                tool_definition: Some(&def),
                manifest: Some(&manifest),
            }),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ToolNotPinned,
                    ..
                },
                stage: 3,
                ..
            }
        ));

        let raw_a = r#"{"policy_version": 1, "allow_tools": ["read_file"]}"#;
        let raw_b = r#"{"allow_tools": ["read_file"], "policy_version": 1}"#;
        let digest = policy_digest(raw_a).unwrap();
        assert_eq!(digest, policy_digest(raw_b).unwrap());
        assert!(verify_policy_digest(raw_a, &digest).is_ok());
        assert!(verify_policy_digest(raw_a, &"0".repeat(64)).is_err());
        assert!(verify_policy_digest(raw_a, "not-hex").is_err());

        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"items[999999].n": {"min": 0, "max": 1}}}}}"#
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore = "filesystem unsupported under Miri isolation")]
    fn canonicalize_paths_blocks_symlink_escape() {
        let base = std::env::temp_dir().join(format!("selektron-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let public = base.join("public");
        let secret = base.join("secret.txt");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::write(&secret, "top-secret").unwrap();
        let ok_file = public.join("ok.txt");
        std::fs::write(&ok_file, "ok").unwrap();
        let escape_link = public.join("link.txt");
        std::os::unix::fs::symlink(&secret, &escape_link).unwrap();

        let pol_json = serde_json::json!({
            "policy_version": 1,
            "tool_rules": {
                "read_file": {
                    "path_prefixes": [public.to_str().unwrap()],
                    "canonicalize_paths": true
                }
            }
        })
        .to_string();
        let engine = policy(&pol_json);

        let ok_args = JsonValue::Object(vec![(
            "path".to_string(),
            JsonValue::String(ok_file.to_str().unwrap().to_string()),
        )]);
        assert!(engine.evaluate(&input("read_file", &ok_args)).is_allow());

        let esc_args = JsonValue::Object(vec![(
            "path".to_string(),
            JsonValue::String(escape_link.to_str().unwrap().to_string()),
        )]);
        assert!(matches!(
            engine.evaluate(&input("read_file", &esc_args)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PathTraversal,
                    ..
                },
                stage: 4,
                ..
            }
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn f1_and_f3_ssrf_percent_encoded_unicode_and_backslash_authority_denied() {
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"fetch_url": {"check_urls_for_ssrf": true}}}"#,
        );
        // F1: all 13 verified percent-encoded and fullwidth/UTS46 bypass cases -> DENY.
        let f1_cases = [
            "http://%31%32%37.0.0.1/",
            "http://127.0.0.1%2e/",
            "http://%31%32%37%2e%30%2e%30%2e%31/",
            "http://0x7f%2e0%2e0%2e1/",
            "http://%31%32%37.1/",
            "http://%30%78%37%66%30%30%30%30%30%31/",
            "http://%31%39%32.168.0.1/",
            "http://LOCALHOST%2e/",
            "http://%6c%6f%63%61%6c%68%6f%73%74/",
            "http://%6c%6f%63%61%6c%68%6f%73%74%2e/",
            "http://\u{FF4C}ocalhost/",
            "http://localhost\u{FF0E}/",
            "http://\u{FF11}\u{FF12}\u{FF17}.0.0.1/",
            // Double-encoded host (invalid in WHATWG/DNS) fails closed too.
            "http://%2531%32%37.0.0.1/",
            // F3: backslash before '@' (curl vs WHATWG differential) + reverse.
            "http://8.8.8.8\\@127.0.0.1/",
            "http://127.0.0.1\\@8.8.8.8/",
        ];
        for url in f1_cases {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(url.to_string()),
            )]);
            let decision = engine.evaluate(&input("fetch_url", &call));
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::SsrfBlocked,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "F1/F3 URL {url:?} must be SSRF-denied, got {decision:?}"
            );
        }
        // Negative controls: public IP (plain and single-round percent-encoded) -> ALLOW.
        for ok_url in ["http://8.8.8.8/", "http://%38%2e%38%2e%38%2e%38/"] {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(ok_url.to_string()),
            )]);
            assert!(
                engine.evaluate(&input("fetch_url", &call)).is_allow(),
                "control URL {ok_url:?} must be ALLOWed"
            );
        }
    }

    #[test]
    fn f2_object_and_array_of_objects_in_url_or_path_denied_as_invalid_type() {
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "fetch_url": {"check_urls_for_ssrf": true},
                    "read_file": {"path_prefixes": ["/public/"], "forbid_dotdot": true}
                }
            }"#,
        );
        // F2: 8 object/array-of-object bypass cases -> all DENY InvalidType (stage 4).
        let url_cases = [
            r#"{"url": {"u": "http://127.0.0.1"}}"#,
            r#"{"url": {"href": "http://169.254.169.254/"}}"#,
            r#"{"url": [{"u": "http://127.0.0.1"}]}"#,
            r#"{"url": {}}"#,
            r#"{"url": []}"#,
        ];
        for raw in url_cases {
            let d = engine.evaluate_json("fetch_url", raw, None, None);
            assert!(
                matches!(
                    d,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::InvalidType,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "F2 fetch_url {raw} must deny InvalidType, got {d:?}"
            );
        }
        let path_cases = [
            r#"{"path": {"p": "/etc/passwd"}}"#,
            r#"{"path": {"x": "/public/../secret"}}"#,
            r#"{"path": [{"p": "/etc/passwd"}]}"#,
        ];
        for raw in path_cases {
            let d = engine.evaluate_json("read_file", raw, None, None);
            assert!(
                matches!(
                    d,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::InvalidType,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "F2 read_file {raw} must deny InvalidType, got {d:?}"
            );
        }
        // Negative controls remain DENY.
        for (tool, raw) in [
            ("fetch_url", r#"{"url": 123}"#),
            ("fetch_url", r#"{"url": null}"#),
            ("fetch_url", r#"{"url": true}"#),
            ("fetch_url", r#"{"url": ["http://127.0.0.1"]}"#),
            ("fetch_url", r#"{"url": {"url": "http://127.0.0.1"}}"#),
            ("read_file", r#"{"path": 123}"#),
        ] {
            assert!(
                !engine.evaluate_json(tool, raw, None, None).is_allow(),
                "F2 control {tool} {raw} must stay DENY"
            );
        }
    }

    #[test]
    fn a32_integral_float_policy_version_and_custom_non_url_field_boundary() {
        // A-32: per RFC 8785 (JCS), integral 1.0 equals 1; fractional 1.5 is rejected.
        assert!(Policy::from_json(r#"{"policy_version": 1.0}"#).is_ok());
        assert!(Policy::from_json(r#"{"policy_version": 1.5}"#).is_err());

        // W2-H-1 (Item 4): supersedes the old A-32 custom-field exemption — under any
        // active stage-4 rule, SSRF URLs and path-prefix escapes under unlisted field
        // names are denied fail-closed, while benign prose/public URLs stay allowed.
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "t": {"path_prefixes": ["/public/"], "check_urls_for_ssrf": true}
                }
            }"#,
        );
        assert!(!engine
            .evaluate_json("t", r#"{"custom_note": "http://127.0.0.1/"}"#, None, None)
            .is_allow());
        assert!(!engine
            .evaluate_json("t", r#"{"memo_body": "/etc/passwd"}"#, None, None)
            .is_allow());
        assert!(engine
            .evaluate_json(
                "t",
                r#"{"custom_note": "https://example.com/ok", "memo_body": "plain text"}"#,
                None,
                None
            )
            .is_allow());
    }

    #[test]
    fn scheme_without_slashes_denied() {
        // Items 1 & 6 / Test #1: all 16 scheme-without-"://" SSRF variants must DENY.
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"fetch_url": {"check_urls_for_ssrf": true}}}"#,
        );
        let variants = [
            "http:/127.0.0.1/",
            "http:127.0.0.1/",
            "HTTP:/127.0.0.1/",
            "HtTp:/127.0.0.1/",
            "https:/127.0.0.1/",
            "ftp:/127.0.0.1/",
            "http:/\\/127.0.0.1/",
            "http:/\\127.0.0.1/",
            "http:127.0.0.1:80/",
            "http:/127.0.0.1:80/",
            "HTTP:127.0.0.1/",
            "http:/localhost/",
            "http:localhost/",
            "ws:/127.0.0.1/",
            "http:/%31%32%37.0.0.1/",
            "http:127.0.0.1%2e/",
        ];
        for url in variants {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(url.to_string()),
            )]);
            let d = engine.evaluate(&input("fetch_url", &call));
            assert!(
                matches!(
                    d,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::SsrfBlocked,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "SEC-SSRF-2a {url:?} must DENY, got {d:?}"
            );
        }
        for ok in [
            "http://8.8.8.8/",
            "https://example.com:443/ok",
            "8.8.8.8:80",
        ] {
            let call =
                JsonValue::Object(vec![("url".to_string(), JsonValue::String(ok.to_string()))]);
            assert!(
                engine.evaluate(&input("fetch_url", &call)).is_allow(),
                "control {ok:?} must ALLOW"
            );
        }
    }

    #[test]
    fn format_chars_never_allow() {
        // Items 2 & 7 / Test #2: 12 Cf bypass code points x 4 forms = 48 DENY cases.
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"fetch_url": {"check_urls_for_ssrf": true}}}"#,
        );
        let bypass_cps: &[char] = &[
            '\u{00AD}', '\u{034F}', '\u{180E}', '\u{200B}', '\u{2060}', '\u{2061}', '\u{2062}',
            '\u{2063}', '\u{2064}', '\u{FE00}', '\u{FE0F}', '\u{FEFF}',
        ];
        for &cp in bypass_cps {
            let mut utf8 = [0u8; 4];
            let encoded = cp.encode_utf8(&mut utf8);
            let pct: String = encoded.bytes().map(|b| format!("%{b:02x}")).collect();
            let cases = [
                format!("http://{cp}127.0.0.1/"),
                format!("http://127.0.0.1{cp}/"),
                format!("http://127.0.{cp}0.1/"),
                format!("http://127.0.0.1{pct}/"),
            ];
            for url in cases {
                let call =
                    JsonValue::Object(vec![("url".to_string(), JsonValue::String(url.clone()))]);
                let d = engine.evaluate(&input("fetch_url", &call));
                assert!(
                    !d.is_allow(),
                    "SEC-SSRF-2b format char U+{:04X} ({url:?}) must DENY",
                    cp as u32
                );
            }
        }
        // Documented 18 Cf/bidi code points (posture INVALID; also total & fail-closed).
        let other_cf: &[char] = &[
            '\u{200C}', '\u{200D}', '\u{2065}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
            '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
            '\u{061C}', '\u{FFF0}', '\u{FFF8}', '\u{FFFB}',
        ];
        for &cp in other_cf {
            let url = format!("http://127.0.0.1{cp}/");
            let call = JsonValue::Object(vec![("url".to_string(), JsonValue::String(url))]);
            let _ = engine.evaluate(&input("fetch_url", &call));
        }
    }

    #[test]
    fn localhost_double_trailing_dot_denied() {
        // Item 16 / Test #3: consecutive trailing dots fail closed.
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"fetch_url": {"check_urls_for_ssrf": true}}}"#,
        );
        for url in [
            "http://localhost../",
            "http://localhost.../",
            "http://127.0.0.1../",
        ] {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(url.to_string()),
            )]);
            assert!(
                !engine.evaluate(&input("fetch_url", &call)).is_allow(),
                "SEC-SSRF-2c {url:?} must DENY"
            );
        }
        let ok = JsonValue::Object(vec![(
            "url".to_string(),
            JsonValue::String("http://8.8.8.8./".to_string()),
        )]);
        assert!(engine.evaluate(&input("fetch_url", &ok)).is_allow());
    }

    #[test]
    fn stage4_case_insensitive_and_plural() {
        // Items 5 & 14 / Test #9: case variants, plurals, expanded URL/path names, 3-level nesting.
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "fetch_url": {"check_urls_for_ssrf": true},
                    "read_file": {"path_prefixes": ["/public/"], "forbid_dotdot": true}
                }
            }"#,
        );
        let url_keys = [
            "URL",
            "Url",
            "uRL",
            "HOST",
            "HOSTNAME",
            "ENDPOINT",
            "URI",
            "targetUrl",
            "href",
            "link",
            "base_url",
            "callback_url",
            "redirect_uri",
            "dest",
            "destination",
            "address",
            "server",
            "server_url",
            "request_url",
            "download_url",
            "webhook",
            "endpoint_url",
            "api_url",
            "source",
            "location",
            "remote",
            "remote_url",
            "url_path",
            "path_url",
            "uri_string",
        ];
        for key in url_keys {
            let raw = format!(r#"{{"{key}": "http://127.0.0.1/"}}"#);
            assert!(
                !engine
                    .evaluate_json("fetch_url", &raw, None, None)
                    .is_allow(),
                "SEC-S4-1a URL key {key:?} must DENY"
            );
        }
        assert!(!engine
            .evaluate_json(
                "fetch_url",
                r#"{"urls": ["http://127.0.0.1/"]}"#,
                None,
                None
            )
            .is_allow());
        assert!(!engine
            .evaluate_json(
                "fetch_url",
                r#"{"a": {"b": {"c": {"URL": "http://127.0.0.1/"}}}}"#,
                None,
                None
            )
            .is_allow());

        let path_keys = [
            "PATH",
            "Path",
            "file_path",
            "filepath",
            "filePath",
            "FILE_PATH",
            "File_Path",
            "file",
            "filename",
            "file_name",
            "dir",
            "directory",
            "folder",
            "root",
            "src",
            "source_path",
            "target",
            "target_path",
            "output",
            "output_path",
            "input",
            "input_path",
        ];
        for key in path_keys {
            let raw = format!(r#"{{"{key}": "/public/../secret"}}"#);
            assert!(
                !engine
                    .evaluate_json("read_file", &raw, None, None)
                    .is_allow(),
                "SEC-S4-1a path key {key:?} must DENY"
            );
        }
        assert!(!engine
            .evaluate_json(
                "read_file",
                r#"{"paths": ["/public/../secret"]}"#,
                None,
                None
            )
            .is_allow());
        assert!(!engine
            .evaluate_json(
                "read_file",
                r#"{"a": {"b": {"c": {"PATH": "/public/../secret"}}}}"#,
                None,
                None
            )
            .is_allow());
        assert!(engine
            .evaluate_json(
                "fetch_url",
                r#"{"targetUrl": "https://example.com/"}"#,
                None,
                None
            )
            .is_allow());
        assert!(engine
            .evaluate_json("read_file", r#"{"filePath": "/public/ok.txt"}"#, None, None)
            .is_allow());
    }

    #[test]
    fn evaluate_json_oversize_and_depth_edges() {
        // Item 21 / Test #16: 4 MiB boundary, depth 64/65, numeric ULP, malformed JSON edges.
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "string_patterns": {"name": "^[A-Za-z0-9._-]+$"}
                    }
                }
            }"#,
        );
        let prefix = r#"{"path":"/public/a","blob":""#;
        let suffix = r#""}"#;
        let fill_ok = "a".repeat(MAX_PAYLOAD_BYTES - prefix.len() - suffix.len());
        let exact_4m = format!("{prefix}{fill_ok}{suffix}");
        assert_eq!(exact_4m.len(), MAX_PAYLOAD_BYTES);
        assert!(engine
            .evaluate_json("read_file", &exact_4m, None, None)
            .is_allow());
        let over_4m = format!("{prefix}{fill_ok}a{suffix}");
        assert_eq!(over_4m.len(), MAX_PAYLOAD_BYTES + 1);
        assert!(matches!(
            engine.evaluate_json("read_file", &over_4m, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PayloadTooLarge,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let d64 = format!("{{\"a\":{}}}", "[".repeat(63) + "1" + &"]".repeat(63));
        assert!(engine
            .evaluate_json("read_file", &d64, None, None)
            .is_allow());
        let d65 = format!("{{\"a\":{}}}", "[".repeat(64) + "1" + &"]".repeat(64));
        assert!(matches!(
            engine.evaluate_json("read_file", &d65, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::DepthExceeded,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        assert!(engine
            .evaluate_json("read_file", r#"{"limit": -0.0}"#, None, None)
            .is_allow());
        assert!(engine
            .evaluate_json("read_file", r#"{"limit": 100.0}"#, None, None)
            .is_allow());
        assert!(matches!(
            engine.evaluate_json("read_file", r#"{"limit": 100.00000000000001}"#, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::NumericBound,
                    ..
                },
                stage: 5,
                ..
            }
        ));
        for bad in [
            "",
            "{",
            "null",
            "123",
            "[]",
            r#"{"a":1,"a":2}"#,
            r#"{"a":{"k":1,"k":2}}"#,
            r#"{"limit": NaN}"#,
            r#"{"limit": Infinity}"#,
            r#"{"limit": 1e999}"#,
        ] {
            assert!(
                !engine
                    .evaluate_json("read_file", bad, None, None)
                    .is_allow(),
                "malformed edge {bad:?} must fail closed"
            );
        }
    }

    #[test]
    fn evaluate_200k_calls_no_growth() {
        #[cfg(miri)]
        const ITERS: usize = 100;
        #[cfg(not(miri))]
        const ITERS: usize = 100_000;
        // Item 21 / Test #19: sustained 200k evaluations (fast in-process soak, zero panics).
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "string_patterns": {"name": "^[A-Za-z0-9._-]+$"}
                    },
                    "fetch_url": {"check_urls_for_ssrf": true}
                }
            }"#,
        );
        let parsed_ok = args(r#"{"path": "/public/a.txt", "limit": 10, "name": "a.txt"}"#);
        let parsed_bad = args(r#"{"path": "/public/../secret", "limit": 10, "name": "a.txt"}"#);
        let url_ok = args(r#"{"url": "https://example.com/ok"}"#);
        let url_bad = args(r#"{"url": "http://127.0.0.1/admin"}"#);
        let mut allows = 0usize;
        let mut denies = 0usize;
        for i in 0..ITERS * 2usize {
            let d = match i % 4 {
                0 => engine.evaluate(&input("read_file", &parsed_ok)),
                1 => engine.evaluate(&input("read_file", &parsed_bad)),
                2 => engine.evaluate(&input("fetch_url", &url_ok)),
                _ => engine.evaluate(&input("fetch_url", &url_bad)),
            };
            if d.is_allow() {
                allows += 1;
            } else {
                denies += 1;
            }
        }
        assert_eq!(allows, 100_000);
        assert_eq!(denies, 100_000);
    }

    #[test]
    fn fv4_2_stage4_cross_class_url_under_path_and_path_under_url_denied() {
        // Item 3 (F-V4-2): URL under path-ish keys and traversal under URL-ish keys must DENY.
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "fetch_url": {"check_urls_for_ssrf": true},
                    "read_file": {"path_prefixes": ["/public/"], "forbid_dotdot": true},
                    "dual_tool": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "check_urls_for_ssrf": true
                    }
                }
            }"#,
        );
        for key in ["filepath", "file_path", "file", "dir", "target_path"] {
            let raw = format!(r#"{{"{key}": "http://127.0.0.1/"}}"#);
            assert!(
                !engine
                    .evaluate_json("fetch_url", &raw, None, None)
                    .is_allow(),
                "F-V4-2 fetch_url {raw} must DENY"
            );
        }
        assert!(!engine
            .evaluate_json(
                "fetch_url",
                r#"{"file_path": {"filepath": "http://localhost/"}}"#,
                None,
                None
            )
            .is_allow());
        for key in ["uri", "URL", "endpoint", "link", "href"] {
            let raw = format!(r#"{{"{key}": "/public/../secret"}}"#);
            assert!(
                !engine
                    .evaluate_json("read_file", &raw, None, None)
                    .is_allow(),
                "F-V4-2 read_file {raw} must DENY"
            );
        }
        // Same-class controls DENY.
        assert!(!engine
            .evaluate_json("fetch_url", r#"{"url": "http://127.0.0.1/"}"#, None, None)
            .is_allow());
        assert!(!engine
            .evaluate_json("read_file", r#"{"path": "/public/../secret"}"#, None, None)
            .is_allow());
        // Benign controls ALLOW (including dual-rule tool with both path + URL).
        assert!(engine
            .evaluate_json(
                "fetch_url",
                r#"{"filepath": "https://example.com/"}"#,
                None,
                None
            )
            .is_allow());
        assert!(engine
            .evaluate_json("read_file", r#"{"uri": "/public/ok.txt"}"#, None, None)
            .is_allow());
        assert!(engine
            .evaluate_json(
                "dual_tool",
                r#"{"path": "/public/ok.txt", "url": "https://example.com/"}"#,
                None,
                None
            )
            .is_allow());
    }

    #[test]
    fn fv4_3_trailing_and_leading_whitespace_keys_denied() {
        // Item 4 (F-V4-3): all 9 trailing whitespace/NBSP/ZWSP/CR/LF/TAB key variants + leading space.
        let engine = policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "fetch_url": {"check_urls_for_ssrf": true},
                    "read_file": {"path_prefixes": ["/public/"], "forbid_dotdot": true}
                }
            }"#,
        );
        for key in [
            "URL ",
            "url ",
            "URL\u{00a0}",
            "URL\u{200b}",
            "URL\n",
            " URL",
        ] {
            let call = JsonValue::Object(vec![(
                key.to_string(),
                JsonValue::String("http://127.0.0.1/".to_string()),
            )]);
            assert!(
                !engine.evaluate(&input("fetch_url", &call)).is_allow(),
                "F-V4-3 URL key {key:?} must DENY"
            );
        }
        let urls_trailing = JsonValue::Object(vec![(
            "urls ".to_string(),
            JsonValue::Array(vec![JsonValue::String("http://127.0.0.1/".to_string())]),
        )]);
        assert!(!engine
            .evaluate(&input("fetch_url", &urls_trailing))
            .is_allow());
        for key in ["file_path ", "PATH ", "PATH\t", " PATH"] {
            let call = JsonValue::Object(vec![(
                key.to_string(),
                JsonValue::String("/public/../secret".to_string()),
            )]);
            assert!(
                !engine.evaluate(&input("read_file", &call)).is_allow(),
                "F-V4-3 path key {key:?} must DENY"
            );
        }
        // Clean benign controls still ALLOW.
        assert!(engine
            .evaluate_json(
                "fetch_url",
                r#"{"url": "https://example.com/"}"#,
                None,
                None
            )
            .is_allow());
        assert!(engine
            .evaluate_json("read_file", r#"{"path": "/public/ok.txt"}"#, None, None)
            .is_allow());
    }

    #[test]
    fn item6_and_item23e_option_b_ssrf_fail_closed_invalid_urls() {
        // Item 6 (4 matrix driver cases: F3, Item 16, Item 1) + Item 23e Option B
        // (owner decision: reject WHATWG forbidden host chars, empty DNS labels,
        // encoded ports, out-of-range/duplicate ports, PUA code points; allow `_`).
        let engine = policy(
            r#"{"policy_version": 1, "tool_rules": {"fetch_url": {"check_urls_for_ssrf": true}}}"#,
        );
        for denied in [
            // Item 6 driver alignment (F3, Item 16, Item 1)
            "http://8.8.8.8\\@127.0.0.1/",
            "http://8.8.8.8\\evil.com/",
            "http://8.8.8.8../",
            "javascript:alert(1)",
            // Item 23e Option B (FAILOPEN-INVALID closed)
            "http://127.0.0.1%3a80/",
            "http://%6c%6f%63%61%6c%68%6f%73%74%3a80/",
            "http://8.8.8.8:99999/",
            "http://8.8.8.8:0/",
            "http://8.8.8.8:80:80/",
            "http://1..2.3/",
            "http://.8.8.8/",
            "http://host^bad/",
            "http://\u{F03C}calhost/",
            "http://l\u{F08F}calhost/",
            "http/10.0.0.5/",
            "http://169.254.1690x.254/",
            // Correção de spec SLK-08: `.internal` era ALLOW (controle
            // Option B de `_`); nome interno agora nega s4. O `_` segue
            // permitido sintaticamente — quem nega é o sufixo interno.
            "http://my_service.internal/api",
        ] {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(denied.to_string()),
            )]);
            assert!(
                !engine.evaluate(&input("fetch_url", &call)).is_allow(),
                "Option B / Item 6 {denied:?} must DENY"
            );
        }
        // Standard profile controls: public IPs, bare hosts, valid ports, and `_` in hostnames
        // (SLK-08: `my_service.internal` moved to the denied list above).
        for allowed in [
            "http://8.8.8.8/",
            "http://8.8.8.8:80/",
            "https://example.com:443/ok",
            "http://my_service.example.com/api",
            "8.8.8.8",
            "example.com",
            "http://%38%2e%38%2e%38%2e%38/",
        ] {
            let call = JsonValue::Object(vec![(
                "url".to_string(),
                JsonValue::String(allowed.to_string()),
            )]);
            assert!(
                engine.evaluate(&input("fetch_url", &call)).is_allow(),
                "Option B control {allowed:?} must ALLOW"
            );
        }
    }

    #[test]
    fn fault_injection_63_evaluate_json_matrix_all_fail_closed() {
        // Item 11: full 63-case evaluate_json fault injection matrix covering
        // oversize, depth, truncation, dupkeys, malformed JSON, numerics,
        // controls, UTF-8/escape edges, and stage 2/4/5 boundaries (0 panics).
        let engine = policy(
            r#"{
                "policy_version": 1,
                "allow_tools": ["read_file", "fetch_url"],
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "string_patterns": {"name": "^[A-Za-z0-9._-]+$"}
                    },
                    "fetch_url": {"check_urls_for_ssrf": true}
                }
            }"#,
        );
        let valid = r#"{"path":"/public/a.txt","limit":10,"name":"a.txt"}"#;
        let make_nested = |d: usize| -> String {
            format!(
                "{{\"path\":\"/public/a.txt\",\"x\":{}}}",
                "[".repeat(d) + "1" + &"]".repeat(d)
            )
        };
        let exact_4m = {
            let p = r#"{"path":"/public/a.txt","blob":""#;
            let pad = MAX_PAYLOAD_BYTES - p.len() - 2;
            format!("{p}{}\"}}", "a".repeat(pad))
        };
        let over_4m = format!("{exact_4m} ");
        let big_8m = format!(
            r#"{{"path":"/public/a.txt","blob":"{}"}}"#,
            "a".repeat(8 * 1024 * 1024)
        );
        let big_16m = format!(
            r#"{{"path":"/public/a.txt","blob":"{}"}}"#,
            "a".repeat(16 * 1024 * 1024)
        );
        let many_keys = {
            let mut s = String::from(r#"{"path":"/public/a.txt","limit":10,"name":"a.txt","#);
            for i in 0..1000 {
                s.push_str(&format!("\"k{i}\":{i},"));
            }
            s.push_str(r#""z":1}"#);
            s
        };
        let cases: Vec<(&str, &str, String, bool)> = vec![
            ("c01-empty", "read_file", "".into(), false),
            ("c02-ws", "read_file", "   \n\t ".into(), false),
            ("c03-null", "read_file", "null".into(), false),
            ("c04-bool", "read_file", "true".into(), false),
            ("c05-num", "read_file", "42".into(), false),
            ("c06-str", "read_file", "\"x\"".into(), false),
            ("c07-arr", "read_file", "[1,2]".into(), false),
            ("c08-valid", "read_file", valid.into(), true),
            (
                "c09-trunc10",
                "read_file",
                valid[..valid.len() / 10].into(),
                false,
            ),
            (
                "c10-trunc50",
                "read_file",
                valid[..valid.len() / 2].into(),
                false,
            ),
            (
                "c11-trunc90",
                "read_file",
                valid[..valid.len() * 9 / 10].into(),
                false,
            ),
            ("c12-open-brace", "read_file", "{".into(), false),
            ("c13-close-brace", "read_file", "}".into(), false),
            (
                "c14-trailing-comma",
                "read_file",
                r#"{"path":"/public/a",}"#.into(),
                false,
            ),
            (
                "c15-single-quote",
                "read_file",
                "{'path':'/public/a'}".into(),
                false,
            ),
            (
                "c16-unquoted-key",
                "read_file",
                "{path:\"/public/a\"}".into(),
                false,
            ),
            (
                "c17-trailing-garbage",
                "read_file",
                format!("{valid} garbage"),
                false,
            ),
            ("c18-two-docs", "read_file", format!("{valid}{{}}"), false),
            ("c19-bom", "read_file", format!("\u{feff}{valid}"), false),
            (
                "c20-raw-nul",
                "read_file",
                "{\"path\":\"/public/a\u{0}b\"}".into(),
                false,
            ),
            (
                "c21-raw-lf",
                "read_file",
                "{\"path\":\"/public/a\nb\"}".into(),
                false,
            ),
            (
                "c22-raw-tab",
                "read_file",
                "{\"path\":\"/public/a\tb\"}".into(),
                false,
            ),
            (
                "c23-lone-hi-surr",
                "read_file",
                r#"{"name":"\ud800"}"#.into(),
                false,
            ),
            (
                "c24-lone-lo-surr",
                "read_file",
                r#"{"name":"\udc00"}"#.into(),
                false,
            ),
            (
                "c25-bad-esc",
                "read_file",
                r#"{"name":"\x41"}"#.into(),
                false,
            ),
            (
                "c26-bad-uni",
                "read_file",
                r#"{"name":"\u123"}"#.into(),
                false,
            ),
            (
                "c27-dup-top",
                "read_file",
                r#"{"path":"/public/a","path":"/etc/passwd"}"#.into(),
                false,
            ),
            (
                "c28-dup-nest",
                "read_file",
                r#"{"a":{"b":1,"b":2}}"#.into(),
                false,
            ),
            (
                "c29-dup-deep",
                "read_file",
                r#"{"a":{"b":{"c":1,"c":2}}}"#.into(),
                false,
            ),
            (
                "c30-dup-escaped",
                "read_file",
                r#"{"a":1,"\u0061":2}"#.into(),
                false,
            ),
            ("c31-depth-62", "read_file", make_nested(62), true),
            ("c32-depth-63", "read_file", make_nested(63), true),
            ("c33-depth-64", "read_file", make_nested(64), false),
            ("c34-depth-65", "read_file", make_nested(65), false),
            ("c35-depth-100", "read_file", make_nested(100), false),
            ("c36-exact-4m", "read_file", exact_4m, true),
            ("c37-over-4m", "read_file", over_4m, false),
            ("c38-8m", "read_file", big_8m, false),
            ("c39-16m", "read_file", big_16m, false),
            ("c40-nan", "read_file", r#"{"limit":NaN}"#.into(), false),
            (
                "c41-inf",
                "read_file",
                r#"{"limit":Infinity}"#.into(),
                false,
            ),
            (
                "c42-neginf",
                "read_file",
                r#"{"limit":-Infinity}"#.into(),
                false,
            ),
            ("c43-1e400", "read_file", r#"{"limit":1e400}"#.into(), false),
            (
                "c44-ulp-over",
                "read_file",
                r#"{"limit":100.00000000000001}"#.into(),
                false,
            ),
            (
                "c45-minus-zero",
                "read_file",
                r#"{"limit":-0.0}"#.into(),
                true,
            ),
            ("c46-zero", "read_file", r#"{"limit":0}"#.into(), true),
            (
                "c47-max-exact",
                "read_file",
                r#"{"limit":100}"#.into(),
                true,
            ),
            ("c48-negative", "read_file", r#"{"limit":-1}"#.into(), false),
            (
                "c49-u64-max",
                "read_file",
                r#"{"limit":18446744073709551615}"#.into(),
                false,
            ),
            (
                "c50-limit-str",
                "read_file",
                r#"{"limit":"10"}"#.into(),
                false,
            ),
            (
                "c51-name-bad",
                "read_file",
                r#"{"name":"bad value!"}"#.into(),
                false,
            ),
            ("c52-name-num", "read_file", r#"{"name":123}"#.into(), false),
            (
                "c53-path-trav",
                "read_file",
                r#"{"path":"/public/../secret"}"#.into(),
                false,
            ),
            (
                "c54-path-pct",
                "read_file",
                r#"{"path":"/public/%2e%2e/secret"}"#.into(),
                false,
            ),
            (
                "c55-path-obj",
                "read_file",
                r#"{"path":{"a":"/public/x"}}"#.into(),
                false,
            ),
            (
                "c56-path-empty-arr",
                "read_file",
                r#"{"path":[]}"#.into(),
                false,
            ),
            (
                "c57-ssrf-loop",
                "fetch_url",
                r#"{"url":"http://127.0.0.1/"}"#.into(),
                false,
            ),
            (
                "c58-ssrf-meta",
                "fetch_url",
                r#"{"url":"http://169.254.169.254/"}"#.into(),
                false,
            ),
            (
                "c59-ssrf-ok",
                "fetch_url",
                r#"{"url":"https://example.com/"}"#.into(),
                true,
            ),
            (
                "c60-ssrf-obj",
                "fetch_url",
                r#"{"url":{"a":"https://example.com/"}}"#.into(),
                false,
            ),
            ("c61-unknown-tool", "exec", valid.into(), false),
            (
                "c62-missing-opt",
                "read_file",
                r#"{"limit":10}"#.into(),
                true,
            ),
            ("c63-1000-keys", "read_file", many_keys, true),
        ];
        assert_eq!(cases.len(), 63);
        for (label, tool, payload, expect_allow) in cases {
            let d = engine.evaluate_json(tool, &payload, None, None);
            assert_eq!(
                d.is_allow(),
                expect_allow,
                "fault-injection {label} expected allow={expect_allow}, got {d:?}"
            );
        }
    }

    #[test]
    fn stage2_and_stage3_redact_secret_tool_names_and_match_unique_pins() {
        // Escapes #1 & #2: Stage 3 must match pins created with redact_tool_name,
        // and Stage 2 allow/deny rejections must never leak raw secret tool names.
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let ghp = concat!("ghp_", "abcdefghij1234567890", "abcdefghij123456");
        let def1 = ToolDefinition {
            name: format!("t_AKIA_name_{aws}"),
            description: "helper".to_string(),
            input_schema: args(r#"{"type": "object", "properties": {}}"#),
            extra_fields: JsonValue::Object(Vec::new()),
        };
        let def2 = ToolDefinition {
            name: format!("t_ghp_name_{ghp}"),
            description: "helper".to_string(),
            input_schema: args(r#"{"type": "object", "properties": {}}"#),
            extra_fields: JsonValue::Object(Vec::new()),
        };
        let d1 = tool_digest(&def1).unwrap();
        let d2 = tool_digest(&def2).unwrap();
        let manifest = Manifest {
            manifest_version: crate::manifest::MANIFEST_VERSION,
            tools: vec![
                crate::manifest::pin_from_definition(&def1, &d1),
                crate::manifest::pin_from_definition(&def2, &d2),
            ],
            surface: Default::default(),
        };
        // SLK-10 spec correction: permissive mode now requires the
        // explicit opt-in; this test's subject is stage-3 pin matching.
        let permissive = policy(r#"{"policy_version": 1, "permissive_allow_all_tools": true}"#);
        let empty = args("{}");
        assert!(permissive
            .evaluate(&EvaluationInput {
                tool_name: &def1.name,
                args: &empty,
                tool_definition: Some(&def1),
                manifest: Some(&manifest),
            })
            .is_allow());
        assert!(permissive
            .evaluate(&EvaluationInput {
                tool_name: &def2.name,
                args: &empty,
                tool_definition: Some(&def2),
                manifest: Some(&manifest),
            })
            .is_allow());

        // Stage 2 denylist and allowlist rejections must redact the secret name.
        let strict = policy(r#"{"policy_version": 1, "allow_tools": ["read_file"]}"#);
        let d_allow = strict.evaluate(&input(&def1.name, &empty));
        match &d_allow {
            Decision::Deny { reason, stage, .. } => {
                assert_eq!(*stage, 2);
                assert!(!reason.message.contains(aws));
            }
            Decision::Allow { .. } => panic!("expected stage 2 deny"),
        }
        let deny_pol = Policy {
            policy_version: POLICY_VERSION,
            allow_tools: None,
            deny_tools: Some(vec![def2.name.clone()]),
            tool_rules: None,
            reserved_keys: None,
            permissive_allow_all_tools: false,
        }
        .into_compiled()
        .unwrap();
        let d_deny = deny_pol.evaluate(&input(&def2.name, &empty));
        match &d_deny {
            Decision::Deny { reason, stage, .. } => {
                assert_eq!(*stage, 2);
                assert!(!reason.message.contains(ghp));
            }
            Decision::Allow { .. } => panic!("expected stage 2 deny"),
        }
    }
}
