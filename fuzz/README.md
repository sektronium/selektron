# `selektron` Fuzzing Harness (`cargo-fuzz` / libFuzzer)

Standalone fuzzing workspace for coverage-guided differential fuzzing of all
untrusted-input boundaries in `selektron-core` and `selektron-ssrf`.

## Targets

| Target | Invariants asserted on every input |
| :--- | :--- |
| `fuzz_parse_strict` | Totality (zero panics) + exact DOM / `JsonTape` / `parse_into` parity |
| `fuzz_evaluate_json` | Totality + exact `evaluate_json` vs `evaluate_tape` parity |
| `fuzz_canonicalize` | RFC 8785 idempotence (`canonicalize(parse(canonicalize(v))) == canonicalize(v)`) + DOM/Tape digest parity |
| `fuzz_ssrf` | Totality of `parse_ip`, `parse_ip_lenient`, `classify_ip_or_cidr_lenient`, `extract_host`, `normalize_ssrf_host` |
| `fuzz_redact_secrets` | Totality + idempotence (`redact_secrets(&redact_secrets(s)) == redact_secrets(s)`) |
| `fuzz_audit_markers` | Totality of `audit_tool_description` and `audit_tool_schema` |
| `fuzz_path_traversal` | Totality of `path_traversal_reason` and `path_has_prefix` |
| `fuzz_differential_serde` | External differential vs `serde_json` (unidirectional: strict parser accepts ⇒ `serde_json` accepts) |

Seed corpora are versioned under `corpus/<target>/` (42 seeds / 8 targets). The CI fuzz job is prepared but not yet proven on a GitHub runner.

## Running locally

```bash
cargo install cargo-fuzz
rustup toolchain install nightly
cargo +nightly fuzz run fuzz_parse_strict -- -max_total_time=300
cargo +nightly fuzz run fuzz_evaluate_json -- -max_total_time=300
```
