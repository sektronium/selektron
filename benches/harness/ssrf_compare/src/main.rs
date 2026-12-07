//! Bench harness: classify each line of a corpus file with sektron-ssrf,
//! or a single IP passed on the command line.
//!
//! Usage: ssrf-compare <corpus-file-or-ip>
//! Prints one tab-separated line per input: `<input>\t<class>\t<is_public>`.
//! CIDR inputs print `<input>\tNO_CIDR_API\t<false>`: sektron-ssrf has no
//! CIDR API (its `classify` takes an `IpAddr`), so CIDR rows are
//! not-comparable for the baseline and are recorded as such by the caller.
//! Unparseable lines print `<input>\tUNPARSEABLE\t<false>`.

use sektron_ssrf::classify;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::process::exit;
use std::str::FromStr;

fn classify_one(line: &str) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return;
    }
    if line.contains('/') {
        println!("{line}\tNO_CIDR_API\tfalse");
        return;
    }
    match IpAddr::from_str(line) {
        Ok(ip) => {
            let class = classify(ip);
            println!("{line}\t{class:?}\t{}", class.is_public());
        }
        Err(_) => println!("{line}\tUNPARSEABLE\tfalse"),
    }
}

fn main() {
    let argv: Vec<String> = env::args().collect();
    if argv.len() != 2 {
        eprintln!("usage: ssrf-compare <corpus-file-or-ip>");
        exit(4);
    }
    match fs::read_to_string(&argv[1]) {
        Ok(text) => {
            for raw in text.lines() {
                classify_one(raw);
            }
        }
        Err(_) => classify_one(&argv[1]),
    }
}
