//! Strict JSON parsing and RFC 8785 (JCS) canonicalization.
//!
//! Two entry points exist for parsing:
//!
//! * [`parse_strict`] / [`parse_strict_bytes`] — the strict parser used by
//!   every supported entry point. It is a hand-written recursive-descent
//!   parser (the "pre-validation pass" of the spec): it rejects duplicate
//!   keys in the same object, non-finite numbers, lone surrogates, unescaped
//!   control characters and nesting beyond [`crate::MAX_JSON_DEPTH`], and it
//!   normalizes `-0.0` to `0.0`.
//! * The `serde::Deserialize` implementation for [`JsonValue`] exists only so
//!   [`crate::policy::Policy`] and [`crate::manifest::Manifest`] can be
//!   built from an already strictly-parsed value via
//!   `serde_json::from_value`. Deserializing those structs directly from raw
//!   text with `serde_json::from_str` bypasses duplicate-key rejection and
//!   is NOT a supported entry point; use `Policy::from_json` /
//!   `Manifest::from_json`.
//!
//! [`canonicalize`] implements RFC 8785 (JCS): object keys sorted
//! lexicographically by UTF-16 code units, `-0.0` normalized to `0.0`,
//! non-finite numbers rejected, strings escaped per ECMAScript
//! `JSON.stringify`, numbers formatted per ECMAScript `Number::toString`
//! (see [`format_es6_number`]).

use crate::error::{CoreError, JsonError};
use crate::MAX_JSON_DEPTH;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;

/// A JSON value. Object key order is insertion order as parsed; use
/// [`canonicalize`] for a deterministic (key-sorted) serialization.
///
/// Numbers are IEEE-754 `f64`, matching JCS/ECMAScript semantics: every JSON
/// number is a double, `-0.0` is normalized to `0.0` at parse time, and
/// non-finite values can never be constructed by the parser.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON number (always finite; `-0.0` normalized to `0.0`).
    Number(f64),
    /// JSON string.
    String(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object as insertion-ordered key/value pairs.
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// `true` iff this value is a JSON object.
    #[must_use]
    pub fn is_object(&self) -> bool {
        matches!(self, JsonValue::Object(_))
    }

    /// Look up a key in a JSON object; `None` for non-objects or absent keys.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// View as `&str` if this value is a JSON string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    /// View as `f64` if this value is a JSON number.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// View as `bool` if this value is a JSON boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Maximum nesting depth of this value (a scalar has depth 0, an array
    /// or object containing only scalars has depth 1).
    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            JsonValue::Array(items) => 1 + items.iter().map(JsonValue::depth).max().unwrap_or(0),
            JsonValue::Object(entries) => {
                1 + entries.iter().map(|(_, v)| v.depth()).max().unwrap_or(0)
            }
            _ => 0,
        }
    }
}

impl Serialize for JsonValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            JsonValue::Null => serializer.serialize_unit(),
            JsonValue::Bool(b) => serializer.serialize_bool(*b),
            JsonValue::Number(n) => serializer.serialize_f64(*n),
            JsonValue::String(s) => serializer.serialize_str(s),
            JsonValue::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            JsonValue::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

struct DepthSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for DepthSeed {
    type Value = JsonValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ValueVisitor {
            depth: usize,
        }

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = JsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<JsonValue, E> {
                Ok(JsonValue::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<JsonValue, E> {
                Ok(JsonValue::Number(v as f64))
            }

            fn visit_u64<E>(self, v: u64) -> Result<JsonValue, E> {
                Ok(JsonValue::Number(v as f64))
            }

            fn visit_f64<E>(self, v: f64) -> Result<JsonValue, E>
            where
                E: serde::de::Error,
            {
                if !v.is_finite() {
                    return Err(E::custom("non-finite number"));
                }
                Ok(JsonValue::Number(normalize_zero(v)))
            }

            fn visit_str<E>(self, v: &str) -> Result<JsonValue, E> {
                Ok(JsonValue::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> Result<JsonValue, E> {
                Ok(JsonValue::String(v))
            }

            fn visit_none<E>(self) -> Result<JsonValue, E> {
                Ok(JsonValue::Null)
            }

            fn visit_unit<E>(self) -> Result<JsonValue, E> {
                Ok(JsonValue::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<JsonValue, D::Error>
            where
                D: Deserializer<'de>,
            {
                DepthSeed { depth: self.depth }.deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<JsonValue, A::Error>
            where
                A: SeqAccess<'de>,
            {
                if self.depth + 1 > MAX_JSON_DEPTH {
                    return Err(A::Error::custom("JSON nesting exceeds the maximum depth"));
                }
                let mut items = Vec::new();
                while let Some(item) = seq.next_element_seed(DepthSeed {
                    depth: self.depth + 1,
                })? {
                    items.push(item);
                }
                Ok(JsonValue::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> Result<JsonValue, A::Error>
            where
                A: MapAccess<'de>,
            {
                if self.depth + 1 > MAX_JSON_DEPTH {
                    return Err(A::Error::custom("JSON nesting exceeds the maximum depth"));
                }
                let mut entries: Vec<(String, JsonValue)> = Vec::new();
                let mut seen: HashSet<String> = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(A::Error::custom(format!(
                            "duplicate key {key:?} in the same JSON object"
                        )));
                    }
                    let value = map.next_value_seed(DepthSeed {
                        depth: self.depth + 1,
                    })?;
                    entries.push((key, value));
                }
                Ok(JsonValue::Object(entries))
            }
        }

        deserializer.deserialize_any(ValueVisitor { depth: self.depth })
    }
}

impl<'de> Deserialize<'de> for JsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        DepthSeed { depth: 0 }.deserialize(deserializer)
    }
}

/// Normalize `-0.0` to `0.0`; every other value is unchanged.
fn normalize_zero(n: f64) -> f64 {
    if n == 0.0 {
        0.0
    } else {
        n
    }
}

/// Compare two strings lexicographically by UTF-16 code units, as required
/// by RFC 8785 §3.2.3. This differs from byte order for characters outside
/// the BMP: e.g. U+10000 (UTF-16 `D800 DC00`) sorts *before* U+FFFF
/// (UTF-16 `FFFF`), while UTF-8 byte order puts U+FFFF first.
#[must_use]
pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    let mut a_units = a.encode_utf16();
    let mut b_units = b.encode_utf16();
    loop {
        match (a_units.next(), b_units.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => match x.cmp(&y) {
                Ordering::Equal => continue,
                other => return other,
            },
        }
    }
}

/// Format an `f64` per ECMAScript `Number::toString` (RFC 8785 §3.2.2.3).
/// Returns `None` for non-finite values (callers must reject those);
/// `-0.0` formats as `"0"`.
#[must_use]
pub fn format_es6_number(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    if value == 0.0 {
        return Some("0".to_string());
    }
    let negative = value < 0.0;
    // Rust's `Display` for f64 is the shortest round-trip decimal and never
    // uses exponent notation, e.g. "123.45", "0.000001", "1000...0".
    let text = format!("{}", value.abs());
    let (int_part, frac_part) = match text.split_once('.') {
        Some((i, f)) => (i, f),
        None => (text.as_str(), ""),
    };
    let all = format!("{int_part}{frac_part}");
    let leading_zeros = all.bytes().take_while(|b| *b == b'0').count();
    let significant = &all[leading_zeros..];
    let trailing_zeros = significant.bytes().rev().take_while(|b| *b == b'0').count();
    let digits = &significant[..significant.len() - trailing_zeros];
    // Value = digits * 10^(n - k), where k = len(digits), n = decimal
    // exponent (position of the decimal point relative to the digits).
    let k = digits.len() as i64;
    let f = frac_part.len() as i64;
    let t = trailing_zeros as i64;
    let n = k + t - f;

    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let n = n as usize;
        out.push_str(&digits[..n]);
        out.push('.');
        out.push_str(&digits[n..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(digits);
    } else if k == 1 {
        out.push_str(digits);
        out.push('e');
        let exp = n - 1;
        out.push(if exp >= 0 { '+' } else { '-' });
        out.push_str(&exp.abs().to_string());
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(&digits[1..]);
        out.push('e');
        let exp = n - 1;
        out.push(if exp >= 0 { '+' } else { '-' });
        out.push_str(&exp.abs().to_string());
    }
    Some(out)
}

/// Write a string with JCS/ECMAScript escaping: `"` and `\` escaped, control
/// characters as `\b \t \n \f \r` or `\u00XX`, everything else (including
/// non-ASCII) emitted as UTF-8.
fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical(value: &JsonValue, depth: usize, out: &mut String) -> Result<(), CoreError> {
    // `depth` counts enclosing containers; a container here sits at
    // `depth + 1` and is rejected beyond MAX_JSON_DEPTH (same convention
    // as the parser, so programmatically built values are capped too).
    if depth > MAX_JSON_DEPTH {
        return Err(JsonError::DepthExceeded.into());
    }
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => {
            let text = format_es6_number(*n).ok_or(JsonError::NonFiniteNumber)?;
            out.push_str(&text);
        }
        JsonValue::String(s) => write_json_string(s, out),
        JsonValue::Array(items) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, depth + 1, out)?;
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            out.push('{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    if sorted[i - 1].0 == **key {
                        return Err(JsonError::DuplicateKey {
                            key: (*key).clone(),
                        }
                        .into());
                    }
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_canonical(val, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Serialize a value per RFC 8785 (JCS): object keys sorted by UTF-16 code
/// units, `-0.0` as `0.0`, no insignificant whitespace. Rejects duplicate
/// object keys, non-finite numbers and nesting beyond [`MAX_JSON_DEPTH`].
pub fn canonicalize(value: &JsonValue) -> Result<String, CoreError> {
    let mut out = String::new();
    write_canonical(value, 0, &mut out)?;
    Ok(out)
}

/// SHA-256 hex digest (lowercase) of the RFC 8785 canonical form of `value`.
/// Equal JSON values with different key order produce identical digests.
pub fn digest_json(value: &JsonValue) -> Result<String, CoreError> {
    let canonical = canonicalize(value)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Lowercase hex SHA-256 of raw bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Convert a [`JsonValue`] to `serde_json::Value` (used to feed
/// `serde_json::from_value` for policy/manifest structs). Fails on
/// non-finite numbers, which the strict parser never produces.
pub fn json_to_serde(value: &JsonValue) -> Result<serde_json::Value, CoreError> {
    match value {
        JsonValue::Null => Ok(serde_json::Value::Null),
        JsonValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        JsonValue::Number(n) => {
            // Emit integral values that are exactly representable as integers
            // (|n| < 2^53) as integer JSON numbers, so integer-typed fields
            // (e.g. `policy_version: 1`) deserialize through serde. Larger
            // or fractional values keep float representation; the canonical
            // form (which is what digests use) always goes through f64.
            if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                if *n >= 0.0 {
                    Ok(serde_json::Number::from(*n as u64).into())
                } else {
                    Ok(serde_json::Number::from(*n as i64).into())
                }
            } else {
                serde_json::Number::from_f64(*n)
                    .map(serde_json::Value::Number)
                    .ok_or(JsonError::NonFiniteNumber.into())
            }
        }
        JsonValue::String(s) => Ok(serde_json::Value::String(s.clone())),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_serde(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        JsonValue::Object(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                map.insert(k.clone(), json_to_serde(v)?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}

// ---------------------------------------------------------------------------
// Strict parser (hand-written recursive descent).
// ---------------------------------------------------------------------------

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Parser { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        // `depth` counts enclosing containers. A container parsed here sits
        // at depth `depth + 1`; deeper than MAX_JSON_DEPTH is an error, so
        // at most 64 levels of nesting are accepted (a scalar at depth 64
        // inside 64 containers is fine, a 65th container is not).
        self.skip_ws();
        match self.peek() {
            None => Err(JsonError::UnexpectedEof),
            Some(b'[') | Some(b'{') if depth + 1 > MAX_JSON_DEPTH => Err(JsonError::DepthExceeded),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => Ok(JsonValue::String(self.parse_string()?)),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(byte) => Err(JsonError::UnexpectedChar {
                pos: self.pos,
                byte,
            }),
        }
    }

    fn parse_literal(&mut self, literal: &[u8], value: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes.len() - self.pos < literal.len()
            || &self.bytes[self.pos..self.pos + literal.len()] != literal
        {
            return Err(JsonError::UnexpectedChar {
                pos: self.pos,
                byte: self.peek().unwrap_or(0),
            });
        }
        self.pos += literal.len();
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber { pos: start }),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { pos: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { pos: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = match std::str::from_utf8(&self.bytes[start..self.pos]) {
            Ok(t) => t,
            Err(_) => return Err(JsonError::InvalidNumber { pos: start }),
        };
        let number: f64 = match text.parse() {
            Ok(n) => n,
            Err(_) => return Err(JsonError::InvalidNumber { pos: start }),
        };
        if !number.is_finite() {
            return Err(JsonError::NonFiniteNumber);
        }
        Ok(JsonValue::Number(normalize_zero(number)))
    }

    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(b) => match (b as char).to_digit(16) {
                    Some(d) => d,
                    None => {
                        return Err(JsonError::InvalidEscape {
                            pos: self.pos.saturating_sub(1),
                        })
                    }
                },
                None => return Err(JsonError::UnexpectedEof),
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        // self.pos is at the opening quote.
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(b) => b,
                None => return Err(JsonError::UnexpectedEof),
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    let escape_pos = self.pos;
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"') => {
                            out.push(b'"');
                            self.pos += 1;
                        }
                        Some(b'\\') => {
                            out.push(b'\\');
                            self.pos += 1;
                        }
                        Some(b'/') => {
                            out.push(b'/');
                            self.pos += 1;
                        }
                        Some(b'b') => {
                            out.push(0x08);
                            self.pos += 1;
                        }
                        Some(b'f') => {
                            out.push(0x0C);
                            self.pos += 1;
                        }
                        Some(b'n') => {
                            out.push(b'\n');
                            self.pos += 1;
                        }
                        Some(b'r') => {
                            out.push(b'\r');
                            self.pos += 1;
                        }
                        Some(b't') => {
                            out.push(b'\t');
                            self.pos += 1;
                        }
                        Some(b'u') => {
                            self.pos += 1;
                            let unit = self.parse_hex4()?;
                            let code_point: u32 = if (0xD800..0xDC00).contains(&unit) {
                                // High surrogate: a low surrogate must follow.
                                if self.peek() != Some(b'\\')
                                    || self.bytes.get(self.pos + 1).copied() != Some(b'u')
                                {
                                    return Err(JsonError::LoneSurrogate { pos: escape_pos });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(JsonError::LoneSurrogate { pos: escape_pos });
                                }
                                0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(JsonError::LoneSurrogate { pos: escape_pos });
                            } else {
                                unit
                            };
                            match char::from_u32(code_point) {
                                Some(c) => {
                                    let mut buf = [0u8; 4];
                                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                                }
                                None => {
                                    return Err(JsonError::InvalidEscape { pos: escape_pos });
                                }
                            }
                        }
                        Some(_) => {
                            return Err(JsonError::InvalidEscape { pos: escape_pos });
                        }
                        None => return Err(JsonError::UnexpectedEof),
                    }
                }
                0x00..=0x1F => {
                    return Err(JsonError::ControlCharacter { pos: self.pos });
                }
                _ => {
                    out.push(byte);
                    self.pos += 1;
                }
            }
        }
        match String::from_utf8(out) {
            Ok(s) => Ok(s),
            Err(_) => Err(JsonError::InvalidUtf8),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        // self.pos is at '['.
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth + 1)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(byte) => {
                    return Err(JsonError::UnexpectedChar {
                        pos: self.pos,
                        byte,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        // self.pos is at '{'.
        self.pos += 1;
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::UnexpectedChar {
                    pos: self.pos,
                    byte: self.peek().unwrap_or(0),
                });
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(JsonError::DuplicateKey { key });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::UnexpectedChar {
                    pos: self.pos,
                    byte: self.peek().unwrap_or(0),
                });
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                Some(byte) => {
                    return Err(JsonError::UnexpectedChar {
                        pos: self.pos,
                        byte,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
        Ok(JsonValue::Object(entries))
    }
}

/// Strictly parse a JSON document: duplicate keys in the same object,
/// non-finite numbers, lone surrogates, unescaped control characters,
/// malformed syntax and nesting beyond [`MAX_JSON_DEPTH`] are all errors.
/// `-0.0` is normalized to `0.0`.
pub fn parse_strict(input: &str) -> Result<JsonValue, CoreError> {
    parse_strict_bytes(input.as_bytes())
}

/// Strictly parse JSON from raw bytes: the bytes must first be valid UTF-8.
/// Total over arbitrary bytes: never panics.
pub fn parse_strict_bytes(input: &[u8]) -> Result<JsonValue, CoreError> {
    let text = match std::str::from_utf8(input) {
        Ok(t) => t,
        Err(_) => return Err(JsonError::InvalidUtf8.into()),
    };
    let mut parser = Parser::new(text.as_bytes());
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingContent { pos: parser.pos }.into());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(pairs: &[(&str, JsonValue)]) -> JsonValue {
        JsonValue::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    #[test]
    fn duplicate_keys_rejected() {
        let err = parse_strict(r#"{"a": 1, "a": 2}"#).unwrap_err();
        assert!(matches!(
            err,
            CoreError::Json(JsonError::DuplicateKey { .. })
        ));
        // Same key in *different* (nested) objects is fine.
        assert!(parse_strict(r#"{"a": {"x": 1}, "b": {"x": 2}}"#).is_ok());
        // Duplicate in a nested object is rejected.
        assert!(parse_strict(r#"{"a": {"x": 1, "x": 2}}"#).is_err());
    }

    #[test]
    fn minus_zero_normalized_and_digest_invariant_to_key_order() {
        let value = parse_strict("-0.0").unwrap();
        assert_eq!(value, JsonValue::Number(0.0));
        assert_eq!(canonicalize(&value).unwrap(), "0");
        let a = parse_strict(r#"{"b": 1, "a": -0.0}"#).unwrap();
        let b = parse_strict(r#"{"a": 0.0, "b": 1}"#).unwrap();
        assert_eq!(canonicalize(&a).unwrap(), r#"{"a":0,"b":1}"#);
        assert_eq!(digest_json(&a).unwrap(), digest_json(&b).unwrap());
        // Digest is invariant to key order even with nested objects.
        let c = parse_strict(r#"{"z": {"y": 1, "x": 2}, "a": [3, 2, 1]}"#).unwrap();
        let d = parse_strict(r#"{"a": [3, 2, 1], "z": {"x": 2, "y": 1}}"#).unwrap();
        assert_eq!(digest_json(&c).unwrap(), digest_json(&d).unwrap());
    }

    #[test]
    fn canonical_key_sort_is_utf16_not_byte_order() {
        // U+10000 (UTF-16 D800 DC00) sorts before U+FFFF (UTF-16 FFFF),
        // opposite of UTF-8 byte order.
        let value = parse_strict("{\"￿\": 1, \"𐀀\": 2}").unwrap();
        assert_eq!(canonicalize(&value).unwrap(), "{\"𐀀\":2,\"￿\":1}");
        // Plain ASCII ordering.
        let value = obj(&[
            ("b", JsonValue::Number(1.0)),
            ("a", JsonValue::Number(2.0)),
            ("A", JsonValue::Number(3.0)),
        ]);
        assert_eq!(canonicalize(&value).unwrap(), r#"{"A":3,"a":2,"b":1}"#);
    }

    #[test]
    fn es6_number_vectors() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (1.5, "1.5"),
            (123.456, "123.456"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (0.000001, "0.000001"),
            (0.0000001, "1e-7"),
            (1.5e-10, "1.5e-10"),
            (123456789.123, "123456789.123"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (5e-324, "5e-324"),
            (100.0, "100"),
            (-42.25, "-42.25"),
        ];
        for (value, expected) in cases {
            assert_eq!(
                format_es6_number(*value).as_deref(),
                Some(*expected),
                "value {value}"
            );
        }
        assert_eq!(format_es6_number(f64::INFINITY), None);
        assert_eq!(format_es6_number(f64::NAN), None);
    }

    #[test]
    fn depth_cap_64() {
        let nested_64 = "[".repeat(64) + &"]".repeat(64);
        assert!(parse_strict(&nested_64).is_ok());
        let nested_65 = "[".repeat(65) + &"]".repeat(65);
        assert!(matches!(
            parse_strict(&nested_65).unwrap_err(),
            CoreError::Json(JsonError::DepthExceeded)
        ));
        // Canonicalization enforces the cap too, for programmatically built
        // values that bypassed the parser.
        let mut deep = JsonValue::Null;
        for _ in 0..70 {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(matches!(
            canonicalize(&deep).unwrap_err(),
            CoreError::Json(JsonError::DepthExceeded)
        ));
    }

    #[test]
    fn malformed_inputs_rejected() {
        assert!(parse_strict("1e999").is_err()); // overflows to infinity
        assert!(parse_strict("01").is_err());
        assert!(parse_strict("1.").is_err());
        assert!(parse_strict(".5").is_err());
        assert!(parse_strict("{'a': 1}").is_err());
        assert!(parse_strict("[1,]").is_err());
        assert!(parse_strict("{\"a\": 1} extra").is_err());
        assert!(parse_strict("").is_err());
        assert!(parse_strict("nul").is_err());
        assert!(parse_strict("\"\\uD800\"").is_err()); // lone high surrogate
        assert!(parse_strict("\"\\uDC00\"").is_err()); // lone low surrogate
        assert!(parse_strict("\"a\x01b\"").is_err()); // unescaped control char
        assert!(parse_strict("\"\\x\"").is_err()); // invalid escape
        assert!(parse_strict_bytes(&[0xff, 0xfe]).is_err()); // invalid UTF-8
                                                             // Valid surrogate pair round-trips.
        assert_eq!(
            parse_strict("\"\\uD83D\\uDE00\"").unwrap(),
            JsonValue::String("😀".to_string())
        );
        // -0 (integer form) normalizes too.
        assert_eq!(parse_strict("-0").unwrap(), JsonValue::Number(0.0));
    }

    #[test]
    fn canonical_string_escaping() {
        let value = JsonValue::String("a\"b\\c\nd\te\x01f".to_string());
        assert_eq!(
            canonicalize(&value).unwrap(),
            "\"a\\\"b\\\\c\\nd\\te\\u0001f\""
        );
        // Non-ASCII is emitted as UTF-8, not \u-escaped.
        assert_eq!(
            canonicalize(&JsonValue::String("héllo→".to_string())).unwrap(),
            "\"héllo→\""
        );
    }

    #[test]
    fn parse_strict_bytes_totality_spot_checks() {
        // Arbitrary bytes never panic; only Ok/Err come back.
        for bytes in [
            &b"\x00"[..],
            b"{",
            b"[[[[",
            b"\"\\u12",
            b"tru",
            b"-",
            b"1e",
            b"{}x",
        ] {
            let _ = parse_strict_bytes(bytes);
        }
    }

    #[test]
    fn large_object_duplicate_detection_is_linear_and_serde_enforces_depth() {
        let mut big = String::from("{");
        for i in 0..5000 {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!("\"k{i}\":{i}"));
        }
        big.push('}');
        assert!(parse_strict(&big).unwrap().is_object());
        let mut big_dup = big[..big.len() - 1].to_string();
        big_dup.push_str(",\"k0\":9}");
        assert!(matches!(
            parse_strict(&big_dup),
            Err(CoreError::Json(JsonError::DuplicateKey { .. }))
        ));
        let nested_64 = "[".repeat(64) + &"]".repeat(64);
        assert!(serde_json::from_str::<JsonValue>(&nested_64).is_ok());
        let nested_65 = "[".repeat(65) + &"]".repeat(65);
        assert!(serde_json::from_str::<JsonValue>(&nested_65).is_err());
    }
}
