//! Fase 6 LOW W1-LOW-2: port 0 is denied fail-closed (explicit
//! regression lock; the evaluate-level case lives in policy.rs tests).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::extract_host;

#[test]
fn w1_low2_port_zero_denied() {
    for denied in [
        "http://8.8.8.8:0/",
        "https://example.com:0/path",
        "http://[2001:db8::1]:0/",
        "example.com:0",
        "http://8.8.8.8:00/",
    ] {
        assert_eq!(extract_host(denied), None, "{denied} must be denied");
    }
    // Controls: boundary valid ports still extract.
    assert_eq!(extract_host("http://8.8.8.8:1/"), Some("8.8.8.8"));
    assert_eq!(extract_host("http://8.8.8.8:65535/"), Some("8.8.8.8"));
    assert_eq!(extract_host("https://example.com/"), Some("example.com"));
}
