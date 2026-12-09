#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::redact_secrets;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let once = redact_secrets(text);
        let twice = redact_secrets(&once);
        assert_eq!(once, twice, "redact_secrets must be idempotent");
    }
});
