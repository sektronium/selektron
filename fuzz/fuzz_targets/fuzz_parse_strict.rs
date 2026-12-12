#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::{parse_strict_bytes, parse_strict_tape_bytes, JsonTape};

fuzz_target!(|data: &[u8]| {
    let dom = parse_strict_bytes(data);
    let tape = parse_strict_tape_bytes(data);
    match (dom, tape) {
        (Ok(v), Ok(t)) => {
            assert_eq!(v, t.to_json_value());
            if let Ok(s) = std::str::from_utf8(data) {
                let mut reused = JsonTape::with_capacity(16);
                assert!(reused.parse_into(s).is_ok());
                assert_eq!(v, reused.to_json_value());
            }
        }
        (Err(_), Err(_)) => {}
        (d, t) => panic!("DOM/Tape disagreement: dom_ok={} tape_ok={}", d.is_ok(), t.is_ok()),
    }
});
