//! `selektron ssrf <ip-or-cidr>`: classify one address (including lenient
//! `inet_aton` IPv4 forms and octal/decimal differential) or CIDR for scripts.
//! Exit 0 = public, 1 = non-public (blocked), 4 = invalid input.
//! Invalid input is never echoed (prevents leaking secrets embedded in malformed input).

/// Classify one input: (exit code, human text). Shared by `ssrf` and `serve`.
#[must_use]
pub fn classify(input: &str) -> (u8, String) {
    match selektron_ssrf::classify_ip_or_cidr_lenient(input) {
        Ok(class) => {
            if class.is_public() {
                (
                    selektron_core::EXIT_OK,
                    format!("{input}: {}", class.as_str()),
                )
            } else {
                (
                    selektron_core::EXIT_VIOLATION,
                    format!("{input}: {} (blocked)", class.as_str()),
                )
            }
        }
        Err(err) => (selektron_core::EXIT_CONFIG, format!("invalid input: {err}")),
    }
}

/// Run the `ssrf` subcommand. Returns the process exit code.
pub fn run(input: &str) -> u8 {
    let (code, text) = classify(input);
    if code == selektron_core::EXIT_CONFIG {
        eprintln!("ssrf: {text}");
    } else {
        println!("{text}");
    }
    code
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn classify_blocks_octal_decimal_and_never_echoes_secrets() {
        let sentinel = "SENT011-0123456789abcdef";
        for bad in [
            format!("user:{sentinel}@127.0.0.1"),
            format!("127.0.0.1#{sentinel}"),
            format!("{sentinel}/24"),
        ] {
            let (code, text) = classify(&bad);
            assert_eq!(code, selektron_core::EXIT_CONFIG);
            assert!(!text.contains(sentinel), "leaked secret: {text}");
        }
        assert_eq!(classify("010.0.0.1").0, selektron_core::EXIT_VIOLATION);
        assert_eq!(classify("0025177524776").0, selektron_core::EXIT_VIOLATION);
        assert_eq!(classify("8.8.8.8").0, selektron_core::EXIT_OK);
    }
}
