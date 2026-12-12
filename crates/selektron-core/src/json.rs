//! Strict JSON parsing and RFC 8785 (JCS) canonicalization.
//!
//! ECO-01 (single source): the parser, the zero-DOM SWAR [`JsonTape`]
//! internals and the canonicalizer live in `jsonlatch`; this module is a
//! thin adapter that preserves selektron-core's public API and behaviour.
//! There is no local copy of the parser/canonicalizer anymore — a fix in
//! `jsonlatch` is the fix here. The unit tests that used to live in the
//! copied file now live once, in `jsonlatch`.
//!
//! # W5-B: integers beyond 2^53 stay verbatim in selektron digests
//!
//! `jsonlatch` canonicalizes strict RFC 8785 by default (JSN-01): an
//! integer literal beyond 2^53 is serialized as the ECMAScript double it
//! rounds to, so `9007199254740993` and `9007199254740993.0` share one
//! canonical form and digest. Selektron's pin/tool digests deliberately
//! do the opposite (decision W5-B): the exact literal is preserved
//! verbatim, so two spellings that round to the same double still produce
//! different digests and any change is detected as drift (fail-closed;
//! the cost is a possible false drift, never a missed one). Every
//! canonicalize/digest entry point in this adapter therefore uses
//! `jsonlatch`'s explicit verbatim opt-in
//! (`canonicalize_bigint_verbatim` / `digest_json_bigint_verbatim` /
//! `JsonTape::digest_bigint_verbatim`), preserving selektron's historical
//! digests bit-for-bit. Switching selektron to strict RFC 8785 digests
//! would be a deliberate, announced digest-breaking change — not a side
//! effect of ECO-01.
//!
//! The `serde::Deserialize` implementation for [`JsonValue`] (from
//! `jsonlatch`, default features) exists only so [`crate::policy::Policy`]
//! and [`crate::manifest::Manifest`] can be built from an already
//! strictly-parsed value via `serde_json::from_value`. Deserializing
//! those structs directly from raw text with `serde_json::from_str`
//! bypasses duplicate-key rejection and is NOT a supported entry point;
//! use `Policy::from_json` / `Manifest::from_json`.

use crate::error::CoreError;

pub use jsonlatch::{format_es6_number, sha256_hex, utf16_cmp, JsonValue, TapeNode};

/// Serialize a value in selektron's canonical form: RFC 8785 (JCS) —
/// object keys sorted by UTF-16 code units, `-0.0` as `0`, no
/// insignificant whitespace — except that integer literals beyond 2^53
/// are preserved verbatim (W5-B, see module docs; this deviates from
/// RFC 8785 §3.2.2.3 on purpose). Rejects duplicate object keys,
/// non-finite numbers and nesting beyond [`crate::MAX_JSON_DEPTH`].
pub fn canonicalize(value: &JsonValue) -> Result<String, CoreError> {
    Ok(jsonlatch::canonicalize_bigint_verbatim(value)?)
}

/// SHA-256 hex digest (lowercase) of [`canonicalize`]'s output (W5-B
/// verbatim beyond 2^53).
pub fn digest_json(value: &JsonValue) -> Result<String, CoreError> {
    Ok(jsonlatch::digest_json_bigint_verbatim(value)?)
}

/// Digest of the `{description, input_schema, name}` tool object, in exact
/// canonical key order (`"description" < "input_schema" < "name"`), with
/// W5-B verbatim integers. ECO-01: formerly a zero-clone streaming
/// special case inside the copied canonicalizer; now it builds the object
/// and delegates to [`digest_json`], so the digest is by construction the
/// same one the general path produces (including depth accounting: the
/// schema sits one level below the wrapper object, as before).
pub(crate) fn digest_tool_fields(
    name: &str,
    description: &str,
    input_schema: &JsonValue,
) -> Result<String, CoreError> {
    digest_json(&JsonValue::Object(vec![
        (
            "description".to_string(),
            JsonValue::String(description.to_string()),
        ),
        ("input_schema".to_string(), input_schema.clone()),
        ("name".to_string(), JsonValue::String(name.to_string())),
    ]))
}

/// Convert a [`JsonValue`] to `serde_json::Value` (used to feed
/// `serde_json::from_value` for policy/manifest structs). Fails on
/// non-finite numbers, which the strict parser never produces.
pub fn json_to_serde(value: &JsonValue) -> Result<serde_json::Value, CoreError> {
    Ok(jsonlatch::json_to_serde(value)?)
}

/// Move-converting variant of [`json_to_serde`]: avoids deep cloning every
/// key/string during `Policy::from_json` and `Manifest::from_json`.
pub(crate) fn json_into_serde(value: JsonValue) -> Result<serde_json::Value, CoreError> {
    Ok(jsonlatch::json_into_serde(value)?)
}

/// Strictly parse a JSON document: duplicate keys, non-finite numbers,
/// lone surrogates, unescaped control characters and nesting beyond
/// [`crate::MAX_JSON_DEPTH`] are rejected; `-0.0` is normalized to `0.0`;
/// integer literals beyond 2^53 are preserved exactly as
/// [`JsonValue::BigInt`].
pub fn parse_strict(input: &str) -> Result<JsonValue, CoreError> {
    Ok(jsonlatch::parse_strict(input)?)
}

/// [`parse_strict`] over raw bytes. Total over arbitrary bytes: invalid
/// UTF-8 is rejected, never panics.
pub fn parse_strict_bytes(input: &[u8]) -> Result<JsonValue, CoreError> {
    Ok(jsonlatch::parse_strict_bytes(input)?)
}

/// Zero-copy flat tape over a strictly-parsed document (implemented by
/// `jsonlatch`). This wrapper exists for exactly one reason: the inherent
/// `canonicalize`/`digest` methods of `jsonlatch::JsonTape` are strict
/// RFC 8785, while selektron's tape digest has always been W5-B verbatim
/// (see module docs). The wrapper delegates everything else unchanged and
/// keeps [`JsonTape::digest`] bit-identical to [`digest_json`] of the
/// materialized value.
pub struct JsonTape<'a> {
    inner: jsonlatch::JsonTape<'a>,
}

impl<'a> JsonTape<'a> {
    /// A reusable tape with room for `capacity` nodes (see
    /// [`JsonTape::parse_into`]).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: jsonlatch::JsonTape::with_capacity(capacity),
        }
    }

    /// Re-parse `input` into this tape, reusing its allocation. Same
    /// strictness as [`parse_strict_tape`].
    pub fn parse_into(&mut self, input: &'a str) -> Result<(), CoreError> {
        Ok(self.inner.parse_into(input)?)
    }

    /// All tape nodes in pre-order traversal order.
    #[must_use]
    pub fn nodes(&self) -> &[TapeNode<'a>] {
        self.inner.nodes()
    }

    /// The root node of the parsed document, if present.
    #[must_use]
    pub fn root(&self) -> Option<&TapeNode<'a>> {
        self.inner.root()
    }

    /// `true` iff the root value is a JSON object.
    #[must_use]
    pub fn is_object(&self) -> bool {
        self.inner.is_object()
    }

    /// Materialize this tape into an owned [`JsonValue`] tree.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        self.inner.to_json_value()
    }

    /// Selektron canonical form of the taped document (W5-B verbatim
    /// beyond 2^53, as [`canonicalize`]), without materializing a
    /// [`JsonValue`] tree.
    pub fn canonicalize(&self) -> Result<String, CoreError> {
        Ok(self
            .inner
            .canonicalize_with_options(jsonlatch::CanonicalizeOptions::bigint_verbatim())?)
    }

    /// SHA-256 hex digest of [`JsonTape::canonicalize`]'s output (W5-B
    /// verbatim beyond 2^53), identical to [`digest_json`] of
    /// [`JsonTape::to_json_value`].
    pub fn digest(&self) -> Result<String, CoreError> {
        Ok(self.inner.digest_bigint_verbatim()?)
    }
}

/// Strictly parse a JSON document into a zero-copy flat [`JsonTape`]:
/// identical security and validation rules as [`parse_strict`].
pub fn parse_strict_tape(input: &str) -> Result<JsonTape<'_>, CoreError> {
    Ok(JsonTape {
        inner: jsonlatch::parse_strict_tape(input)?,
    })
}

/// Strictly parse raw UTF-8 JSON bytes into a zero-copy flat [`JsonTape`].
/// Total over arbitrary bytes: never panics.
pub fn parse_strict_tape_bytes(input: &[u8]) -> Result<JsonTape<'_>, CoreError> {
    Ok(JsonTape {
        inner: jsonlatch::parse_strict_tape_bytes(input)?,
    })
}

/// Index of the next sibling after the node at `idx` in a pre-order tape
/// (containers skip their whole subtree). Glue over the public
/// [`TapeNode`] shape; the tape itself is `jsonlatch`'s.
#[inline]
pub(crate) fn next_tape_sibling(nodes: &[TapeNode<'_>], idx: usize) -> usize {
    match nodes.get(idx) {
        Some(TapeNode::Array { end_idx, .. } | TapeNode::Object { end_idx, .. }) => *end_idx,
        Some(_) => idx + 1,
        None => nodes.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ECO-01 / W5-B: selektron canonicalization and digests keep integer
    /// literals beyond 2^53 verbatim, even though jsonlatch's default is
    /// strict RFC 8785. The two spellings of the same double must keep
    /// producing different digests (false drift is fail-closed; a missed
    /// drift would not be), on the DOM and tape paths alike.
    #[test]
    fn eco01_w5b_bigint_verbatim_preserved_dom_and_tape() {
        let literal = parse_strict("9007199254740993").unwrap();
        let float_spelling = parse_strict("9007199254740993.0").unwrap();
        assert_eq!(canonicalize(&literal).unwrap(), "9007199254740993");
        assert_eq!(canonicalize(&float_spelling).unwrap(), "9007199254740992");
        assert_ne!(
            digest_json(&literal).unwrap(),
            digest_json(&float_spelling).unwrap()
        );
        assert_eq!(
            digest_json(&literal).unwrap(),
            sha256_hex(b"9007199254740993")
        );
        let tape = parse_strict_tape("9007199254740993").unwrap();
        assert_eq!(tape.canonicalize().unwrap(), "9007199254740993");
        assert_eq!(tape.digest().unwrap(), digest_json(&literal).unwrap());
        // Control at exactly 2^53: verbatim and strict agree.
        let at_limit = parse_strict("9007199254740992").unwrap();
        assert_eq!(canonicalize(&at_limit).unwrap(), "9007199254740992");
    }

    /// ECO-01: `digest_tool_fields` (formerly the streaming special case
    /// in the copied canonicalizer) is exactly `digest_json` of the
    /// assembled tool object, W5-B integers included.
    #[test]
    fn eco01_digest_tool_fields_matches_general_digest() {
        let schema = parse_strict(r#"{"maximum":9007199254740993,"type":"integer"}"#).unwrap();
        let assembled = JsonValue::Object(vec![
            (
                "description".to_string(),
                JsonValue::String("d".to_string()),
            ),
            ("input_schema".to_string(), schema.clone()),
            ("name".to_string(), JsonValue::String("t".to_string())),
        ]);
        assert_eq!(
            digest_tool_fields("t", "d", &schema).unwrap(),
            digest_json(&assembled).unwrap()
        );
    }
}
