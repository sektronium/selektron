#![no_main]

//! External differential (SLK-15): serde_json is the reference parser.
//! Invariant is one-directional by design -- the strict parser rejects
//! inputs serde_json accepts (duplicate keys, depth > 64), but anything
//! the strict parser accepts must also parse under serde_json.

use libfuzzer_sys::fuzz_target;
use selektron_core::parse_strict_bytes;

fuzz_target!(|data: &[u8]| {
    if parse_strict_bytes(data).is_ok() {
        let text = std::str::from_utf8(data).expect("strict parser accepted non-UTF8");
        assert!(
            serde_json::from_str::<serde_json::Value>(text).is_ok(),
            "strict accepted but serde_json rejected: {text:?}"
        );
    }
});
