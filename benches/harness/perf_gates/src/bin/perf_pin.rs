// Item 21 Test #25: pin 500 tool definitions <= 1 s.
use selektron_core::{parse_strict, pin_from_definition, tool_digest, ToolDefinition};
use std::time::Instant;

fn main() {
    let schema =
        parse_strict(r#"{"type":"object","properties":{"path":{"type":"string"}}}"#).unwrap();
    let defs: Vec<ToolDefinition> = (0..500)
        .map(|i| ToolDefinition {
            name: format!("tool_{i:04}"),
            description: "Read a file safely under the allowed prefix.".to_string(),
            input_schema: schema.clone(),
        })
        .collect();
    let t0 = Instant::now();
    let mut pins = Vec::with_capacity(defs.len());
    for def in &defs {
        let d = tool_digest(def).unwrap();
        pins.push(pin_from_definition(def, &d));
    }
    let elapsed_ms = t0.elapsed().as_millis();
    println!("perf_pin 500_tools={elapsed_ms}ms count={}", pins.len());
    assert!(elapsed_ms <= 1_000, "perf_pin FAIL: {elapsed_ms}ms > 1,000ms");
}
