#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::{audit_tool_description, audit_tool_schema, parse_strict, Location};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let loc = Location::new("fuzz.json", 1);
        let _ = audit_tool_description("fuzz_tool", text, &loc);
        if let Ok(schema) = parse_strict(text) {
            let _ = audit_tool_schema("fuzz_tool", &schema, &loc);
        }
    }
});
