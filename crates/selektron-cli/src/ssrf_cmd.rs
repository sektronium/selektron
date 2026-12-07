//! `selektron ssrf <ip-or-cidr>`: classify one address or CIDR for
//! scripts. Exit 0 = public, 1 = non-public (blocked), 4 = invalid input.

/// Run the `ssrf` subcommand. Returns the process exit code.
pub fn run(input: &str) -> u8 {
    match selektron_ssrf::classify_ip_or_cidr(input) {
        Ok(class) => {
            if class.is_public() {
                println!("{input}: {}", class.as_str());
                selektron_core::EXIT_OK
            } else {
                println!("{input}: {} (blocked)", class.as_str());
                selektron_core::EXIT_VIOLATION
            }
        }
        Err(err) => {
            eprintln!("ssrf: invalid input {input:?}: {err}");
            selektron_core::EXIT_CONFIG
        }
    }
}
