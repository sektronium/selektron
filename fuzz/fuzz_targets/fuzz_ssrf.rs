#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::{extract_host, normalize_ssrf_host};
use selektron_ssrf::{classify_ip_or_cidr_lenient, parse_ip, parse_ip_lenient};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_ip(text);
        let _ = parse_ip_lenient(text);
        let _ = classify_ip_or_cidr_lenient(text);
        if let Some(host) = extract_host(text) {
            let _ = normalize_ssrf_host(host);
        }
    }
});
