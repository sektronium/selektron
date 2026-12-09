#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::{canonicalize, digest_json, parse_strict, parse_strict_bytes, parse_strict_tape_bytes};

fuzz_target!(|data: &[u8]| {
    if let Ok(val) = parse_strict_bytes(data) {
        if let Ok(canon) = canonicalize(&val) {
            let reparsed = parse_strict(&canon).expect("canonical JSON must reparse strictly");
            let canon2 = canonicalize(&reparsed).expect("second canonicalize must succeed");
            assert_eq!(canon, canon2);
            let tape = parse_strict_tape_bytes(data).expect("tape parity");
            assert_eq!(digest_json(&val).unwrap(), tape.digest().unwrap());
        }
    }
});
