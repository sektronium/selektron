#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::{path_has_prefix, path_traversal_reason};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = path_traversal_reason(text);
        let _ = path_has_prefix(text, "/public/");
        let _ = path_has_prefix(text, "/public");
    }
});
