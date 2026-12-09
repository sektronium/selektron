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
use std::borrow::Cow;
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
    /// Exact JSON integer whose magnitude exceeds 2^53 (9_007_199_254_740_992),
    /// preserved verbatim so pin/tool digests never collide beyond f64 precision (W5-B).
    BigInt(String),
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

    /// View as `f64` if this value is a JSON number (including `BigInt`).
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) => Some(*n),
            JsonValue::BigInt(s) => s.parse::<f64>().ok().filter(|n| n.is_finite()),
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
            JsonValue::BigInt(s) => {
                if let Ok(v) = s.parse::<i64>() {
                    serializer.serialize_i64(v)
                } else if let Ok(v) = s.parse::<u64>() {
                    serializer.serialize_u64(v)
                } else {
                    serializer.serialize_f64(s.parse::<f64>().unwrap_or(0.0))
                }
            }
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
                const MAX_SAFE: u64 = 9_007_199_254_740_992;
                if v.unsigned_abs() > MAX_SAFE {
                    Ok(JsonValue::BigInt(v.to_string()))
                } else {
                    Ok(JsonValue::Number(v as f64))
                }
            }

            fn visit_u64<E>(self, v: u64) -> Result<JsonValue, E> {
                const MAX_SAFE: u64 = 9_007_199_254_740_992;
                if v > MAX_SAFE {
                    Ok(JsonValue::BigInt(v.to_string()))
                } else {
                    Ok(JsonValue::Number(v as f64))
                }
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
                let mut seen: Option<HashSet<String>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if let Some(set) = seen.as_mut() {
                        if !set.insert(key.clone()) {
                            return Err(A::Error::custom(format!(
                                "duplicate key {key:?} in the same JSON object"
                            )));
                        }
                    } else if entries.iter().any(|(k, _)| k == &key) {
                        return Err(A::Error::custom(format!(
                            "duplicate key {key:?} in the same JSON object"
                        )));
                    } else if entries.len() == 16 {
                        let mut set = HashSet::with_capacity(32);
                        for (k, _) in &entries {
                            set.insert(k.clone());
                        }
                        set.insert(key.clone());
                        seen = Some(set);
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
#[inline]
pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    // V11-PERF: for pure ASCII strings (99.9% of JSON keys), UTF-8 byte order
    // is mathematically identical to UTF-16 code-unit order and uses memcmp.
    if a.is_ascii() && b.is_ascii() {
        return a.as_bytes().cmp(b.as_bytes());
    }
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
/// Format an exact `u64` into the tail of a 24-byte stack buffer, returning the
/// formatted ASCII slice (V11-PERF: zero heap allocation).
#[inline]
fn format_u64_stack(mut n: u64, negative: bool, buf: &mut [u8; 24]) -> &[u8] {
    let mut pos = buf.len();
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
        return &buf[pos..];
    }
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if negative {
        pos -= 1;
        buf[pos] = b'-';
    }
    &buf[pos..]
}

/// Write an `f64` per ECMAScript `Number::toString` directly to `out`, using a
/// zero-allocation stack buffer for exact safe integers `|v| <= 2^53` (V11-PERF).
#[inline]
fn write_es6_number_to<S: CanonicalSink>(value: f64, out: &mut S) -> Result<(), CoreError> {
    if !value.is_finite() {
        return Err(JsonError::NonFiniteNumber.into());
    }
    if value == 0.0 {
        out.write_byte(b'0');
        return Ok(());
    }
    let abs = value.abs();
    if abs <= 9_007_199_254_740_992.0 && abs.fract() == 0.0 {
        let mut buf = [0u8; 24];
        let slice = format_u64_stack(abs as u64, value < 0.0, &mut buf);
        out.write_bytes(slice);
        return Ok(());
    }
    let text = format_es6_number(value).ok_or(JsonError::NonFiniteNumber)?;
    out.write_str(&text);
    Ok(())
}

#[must_use]
pub fn format_es6_number(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    if value == 0.0 {
        return Some("0".to_string());
    }
    let abs = value.abs();
    if abs <= 9_007_199_254_740_992.0 && abs.fract() == 0.0 {
        let mut buf = [0u8; 24];
        let slice = format_u64_stack(abs as u64, value < 0.0, &mut buf);
        return std::str::from_utf8(slice).ok().map(str::to_owned);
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
    let mut k = k;
    let mut n = k + t - f;
    // W2-LOW-2: ECMAScript Number::toString (RFC 8785 §3.2.2.3) breaks exact
    // decimal midpoint ties toward the EVEN last digit. Rust's `Display` can
    // pick the odd neighbor on ties such as 1000000000000000.25 -> .3.
    let mut digits_owned = digits.to_string();
    let p = n - k;
    let last_odd = digits_owned
        .as_bytes()
        .last()
        .is_some_and(|b| !(b - b'0').is_multiple_of(2));
    if last_odd && (-24..=24).contains(&p) {
        if let Ok(d_odd) = digits_owned.parse::<u128>() {
            let bits = value.abs().to_bits();
            let raw_exp = ((bits >> 52) & 0x7ff) as i32;
            let mant = bits & 0x000f_ffff_ffff_ffff;
            let (sig, exp2): (u128, i32) = if raw_exp == 0 {
                (u128::from(mant), -1022 - 52)
            } else {
                (u128::from(mant | (1u64 << 52)), raw_exp - 1023 - 52)
            };
            let pow5 = |e: u32| -> Option<u128> { 5u128.checked_pow(e) };
            for d_cand in [d_odd.saturating_sub(1), d_odd.saturating_add(1)] {
                if d_cand == 0 || !d_cand.is_multiple_of(2) {
                    continue;
                }
                let Some(sum) = d_odd.checked_add(d_cand) else {
                    continue;
                };
                let (lhs_opt, rhs_opt) = if p < 0 {
                    (
                        pow5((-p) as u32).and_then(|f5| sig.checked_mul(f5)),
                        Some(sum),
                    )
                } else {
                    (Some(sig), pow5(p as u32).and_then(|f5| sum.checked_mul(f5)))
                };
                if let (Some(lhs_m), Some(rhs_m)) = (lhs_opt, rhs_opt) {
                    let shift = exp2 - (p as i32 - 1);
                    let is_tie = if (0..128).contains(&shift) {
                        lhs_m.checked_shl(shift as u32) == Some(rhs_m)
                    } else if (-127..0).contains(&shift) {
                        rhs_m.checked_shl((-shift) as u32) == Some(lhs_m)
                    } else {
                        false
                    };
                    if is_tie {
                        let cand_str = format!("{d_cand}e{p}");
                        if cand_str.parse::<f64>().ok() == Some(value.abs()) {
                            let s_new = d_cand.to_string();
                            let tz = s_new.bytes().rev().take_while(|b| *b == b'0').count();
                            digits_owned = s_new[..s_new.len() - tz].to_string();
                            n = p + s_new.len() as i64;
                            k = digits_owned.len() as i64;
                            break;
                        }
                    }
                }
            }
        }
    }
    let digits = digits_owned.as_str();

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
trait CanonicalSink {
    fn write_bytes(&mut self, bytes: &[u8]);
    #[inline]
    fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }
    #[inline]
    fn write_byte(&mut self, b: u8) {
        self.write_bytes(&[b]);
    }
}

impl CanonicalSink for String {
    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        if let Ok(s) = std::str::from_utf8(bytes) {
            self.push_str(s);
        }
    }
    #[inline]
    fn write_str(&mut self, s: &str) {
        self.push_str(s);
    }
    #[inline]
    fn write_byte(&mut self, b: u8) {
        self.push(b as char);
    }
}

struct Sha256Sink {
    hasher: Sha256,
}

impl Sha256Sink {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn finish_hex(self) -> String {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(64);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in digest {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }
}

impl CanonicalSink for Sha256Sink {
    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }
}

/// 64-bit portable SWAR (SIMD Within A Register, `#![forbid(unsafe_code)]`)
/// mask for JSON string special bytes: `< 0x20` (control), `b'"'` (0x22),
/// or `b'\\'` (0x5C). Because `word` is loaded via `u64::from_le_bytes`, the
/// lowest set bit of the returned mask is guaranteed to sit at
/// `8 * first_special_lane + 7` on both little-endian and big-endian CPUs,
/// enabling a single-instruction `tzcnt` (`mask.trailing_zeros() >> 3`) jump.
#[inline]
fn swar_json_str_special_mask(word: u64) -> u64 {
    const MASK_LO: u64 = 0x0101_0101_0101_0101;
    const MASK_HI: u64 = 0x8080_8080_8080_8080;
    const MASK_20: u64 = 0x2020_2020_2020_2020;
    const MASK_QUOTE: u64 = 0x2222_2222_2222_2222;
    const MASK_BSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

    let lt_20 = !((word | MASK_HI).wrapping_sub(MASK_20)) & !word & MASK_HI;
    let q = word ^ MASK_QUOTE;
    let has_q = q.wrapping_sub(MASK_LO) & !q & MASK_HI;
    let b = word ^ MASK_BSLASH;
    let has_b = b.wrapping_sub(MASK_LO) & !b & MASK_HI;
    lt_20 | has_q | has_b
}

/// 256-byte LUT for branchless detection of JSON string special bytes
/// (`< 0x20`, `b'"'`, or `b'\\'`).
const JSON_STR_SPECIAL_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut b = 0usize;
    while b < 0x20 {
        t[b] = 1;
        b += 1;
    }
    t[b'"' as usize] = 1;
    t[b'\\' as usize] = 1;
    t
};

/// 256-byte LUT for simple single-byte JSON string escapes (`\n`, `\t`, etc.):
/// `0` = invalid escape, `1` = `\uXXXX`, any other byte = exact unescaped ASCII byte.
const UNESCAPE_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    t[b'"' as usize] = b'"';
    t[b'\\' as usize] = b'\\';
    t[b'/' as usize] = b'/';
    t[b'b' as usize] = 0x08;
    t[b'f' as usize] = 0x0C;
    t[b'n' as usize] = b'\n';
    t[b'r' as usize] = b'\r';
    t[b't' as usize] = b'\t';
    t[b'u' as usize] = 1;
    t
};

/// Exact IEEE-754 binary64 powers of 10 (`10^0..=10^22`). Since `5^22 < 2^53`,
/// every entry is bit-exact in `f64`, making Clinger's (1990) single-rounding
/// fast float path provably bit-identical to `f64::from_str`.
const EXACT_POW10: [f64; 23] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
];

/// Find the exact index of the first byte `< 0x20`, `b'"'`, or `b'\\'` at or
/// after `i`, or `bytes.len()` if none exists (V13.1-SWAR: `as_chunks::<8>()` +
/// `as_chunks::<4>()` yields statically-typed `[u8; 8]` words with zero bounds
/// checks and zero `unsafe`).
#[inline]
fn swar_find_json_str_special(bytes: &[u8], start: usize) -> usize {
    let Some(rest) = bytes.get(start..) else {
        return bytes.len();
    };
    let mut offset = start;
    let (chunks8_all, rem8) = rest.as_chunks::<8>();
    let Some((first, tail8)) = chunks8_all.split_first() else {
        for &b in rem8 {
            if JSON_STR_SPECIAL_LUT[b as usize] != 0 {
                return offset;
            }
            offset += 1;
        }
        return bytes.len();
    };
    let m0 = swar_json_str_special_mask(u64::from_le_bytes(*first));
    if m0 != 0 {
        return offset + ((m0.trailing_zeros() as usize) >> 3);
    }
    offset += 8;
    let (blocks4, tail_rem) = tail8.as_chunks::<4>();
    for &[w0, w1, w2, w3] in blocks4 {
        let m0 = swar_json_str_special_mask(u64::from_le_bytes(w0));
        let m1 = swar_json_str_special_mask(u64::from_le_bytes(w1));
        let m2 = swar_json_str_special_mask(u64::from_le_bytes(w2));
        let m3 = swar_json_str_special_mask(u64::from_le_bytes(w3));
        if (m0 | m1 | m2 | m3) != 0 {
            if m0 != 0 {
                return offset + ((m0.trailing_zeros() as usize) >> 3);
            }
            if m1 != 0 {
                return offset + 8 + ((m1.trailing_zeros() as usize) >> 3);
            }
            if m2 != 0 {
                return offset + 16 + ((m2.trailing_zeros() as usize) >> 3);
            }
            return offset + 24 + ((m3.trailing_zeros() as usize) >> 3);
        }
        offset += 32;
    }
    for &w in tail_rem {
        let m = swar_json_str_special_mask(u64::from_le_bytes(w));
        if m != 0 {
            return offset + ((m.trailing_zeros() as usize) >> 3);
        }
        offset += 8;
    }
    for &b in rem8 {
        if JSON_STR_SPECIAL_LUT[b as usize] != 0 {
            return offset;
        }
        offset += 1;
    }
    bytes.len()
}

fn write_json_string_to<S: CanonicalSink>(s: &str, out: &mut S) {
    out.write_byte(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        i = swar_find_json_str_special(bytes, i);
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            _ => None,
        };
        if start < i {
            out.write_bytes(&bytes[start..i]);
        }
        if let Some(seq) = esc {
            out.write_bytes(seq);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let u = [
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ];
            out.write_bytes(&u);
        }
        i += 1;
        start = i;
    }
    if start < bytes.len() {
        out.write_bytes(&bytes[start..]);
    }
    out.write_byte(b'"');
}

fn write_canonical_to<S: CanonicalSink>(
    value: &JsonValue,
    depth: usize,
    out: &mut S,
) -> Result<(), CoreError> {
    if depth > MAX_JSON_DEPTH {
        return Err(JsonError::DepthExceeded.into());
    }
    match value {
        JsonValue::Null => out.write_str("null"),
        JsonValue::Bool(b) => out.write_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => {
            write_es6_number_to(*n, out)?;
        }
        JsonValue::BigInt(s) => out.write_str(s),
        JsonValue::String(s) => write_json_string_to(s, out),
        JsonValue::Array(items) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            out.write_byte(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.write_byte(b',');
                }
                write_canonical_to(item, depth + 1, out)?;
            }
            out.write_byte(b']');
        }
        JsonValue::Object(entries) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            let n = entries.len();
            if n == 0 {
                out.write_str("{}");
                return Ok(());
            }
            if n == 1 {
                out.write_byte(b'{');
                write_json_string_to(&entries[0].0, out);
                out.write_byte(b':');
                write_canonical_to(&entries[0].1, depth + 1, out)?;
                out.write_byte(b'}');
                return Ok(());
            }
            // V11-PERF: zero-alloc fast path when keys are already strictly
            // sorted in RFC 8785 UTF-16 order (simultaneously proves no duplicates).
            let already_strictly_sorted = entries
                .windows(2)
                .all(|w| utf16_cmp(&w[0].0, &w[1].0) == Ordering::Less);
            if already_strictly_sorted {
                out.write_byte(b'{');
                for (i, (key, val)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.write_byte(b',');
                    }
                    write_json_string_to(key, out);
                    out.write_byte(b':');
                    write_canonical_to(val, depth + 1, out)?;
                }
                out.write_byte(b'}');
                return Ok(());
            }
            // V11-PERF: stack-allocated index sort for small unsorted objects (<=16 keys).
            if n <= 16 {
                let mut order = [0usize; 16];
                for (slot, val) in order[..n].iter_mut().enumerate() {
                    *val = slot;
                }
                order[..n].sort_by(|&a, &b| utf16_cmp(&entries[a].0, &entries[b].0));
                out.write_byte(b'{');
                for (pos, &idx) in order[..n].iter().enumerate() {
                    if pos > 0 {
                        if entries[order[pos - 1]].0 == entries[idx].0 {
                            return Err(JsonError::DuplicateKey {
                                key: entries[idx].0.clone(),
                            }
                            .into());
                        }
                        out.write_byte(b',');
                    }
                    write_json_string_to(&entries[idx].0, out);
                    out.write_byte(b':');
                    write_canonical_to(&entries[idx].1, depth + 1, out)?;
                }
                out.write_byte(b'}');
                return Ok(());
            }
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            out.write_byte(b'{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    if sorted[i - 1].0 == **key {
                        return Err(JsonError::DuplicateKey {
                            key: (*key).clone(),
                        }
                        .into());
                    }
                    out.write_byte(b',');
                }
                write_json_string_to(key, out);
                out.write_byte(b':');
                write_canonical_to(val, depth + 1, out)?;
            }
            out.write_byte(b'}');
        }
    }
    Ok(())
}

/// Serialize a value per RFC 8785 (JCS): object keys sorted by UTF-16 code
/// units, `-0.0` as `0.0`, no insignificant whitespace. Rejects duplicate
/// object keys, non-finite numbers and nesting beyond [`MAX_JSON_DEPTH`].
pub fn canonicalize(value: &JsonValue) -> Result<String, CoreError> {
    let mut out = String::new();
    write_canonical_to(value, 0, &mut out)?;
    Ok(out)
}

/// SHA-256 hex digest (lowercase) of the RFC 8785 canonical form of `value`.
/// Streams directly into SHA-256 with zero intermediate canonical buffer.
pub fn digest_json(value: &JsonValue) -> Result<String, CoreError> {
    let mut sink = Sha256Sink::new();
    write_canonical_to(value, 0, &mut sink)?;
    Ok(sink.finish_hex())
}

/// Zero-clone streaming SHA-256 digest of `{description, input_schema, name}`
/// in exact RFC 8785 UTF-16 key order (`"description" < "input_schema" < "name"`),
/// avoiding deep cloning of `input_schema` and intermediate string allocation.
pub(crate) fn digest_tool_fields(
    name: &str,
    description: &str,
    input_schema: &JsonValue,
) -> Result<String, CoreError> {
    let mut sink = Sha256Sink::new();
    sink.write_str("{\"description\":");
    write_json_string_to(description, &mut sink);
    sink.write_str(",\"input_schema\":");
    write_canonical_to(input_schema, 1, &mut sink)?;
    sink.write_str(",\"name\":");
    write_json_string_to(name, &mut sink);
    sink.write_byte(b'}');
    Ok(sink.finish_hex())
}

/// Lowercase hex SHA-256 of raw bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Convert a [`JsonValue`] to `serde_json::Value` (used to feed
/// `serde_json::from_value` for policy/manifest structs). Fails on
/// non-finite numbers, which the strict parser never produces.
fn json_to_serde_bounded(value: &JsonValue, depth: usize) -> Result<serde_json::Value, CoreError> {
    if depth > MAX_JSON_DEPTH {
        return Err(JsonError::DepthExceeded.into());
    }
    match value {
        JsonValue::Null => Ok(serde_json::Value::Null),
        JsonValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        JsonValue::Number(n) => {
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
        JsonValue::BigInt(s) => {
            if let Ok(v) = s.parse::<i64>() {
                Ok(serde_json::Number::from(v).into())
            } else if let Ok(v) = s.parse::<u64>() {
                Ok(serde_json::Number::from(v).into())
            } else {
                let n: f64 = s.parse().map_err(|_| JsonError::NonFiniteNumber)?;
                serde_json::Number::from_f64(n)
                    .map(serde_json::Value::Number)
                    .ok_or(JsonError::NonFiniteNumber.into())
            }
        }
        JsonValue::String(s) => Ok(serde_json::Value::String(s.clone())),
        JsonValue::Array(items) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_serde_bounded(item, depth + 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        JsonValue::Object(entries) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                map.insert(k.clone(), json_to_serde_bounded(v, depth + 1)?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}

pub fn json_to_serde(value: &JsonValue) -> Result<serde_json::Value, CoreError> {
    json_to_serde_bounded(value, 0)
}

fn json_into_serde_bounded(value: JsonValue, depth: usize) -> Result<serde_json::Value, CoreError> {
    if depth > MAX_JSON_DEPTH {
        return Err(JsonError::DepthExceeded.into());
    }
    match value {
        JsonValue::Null => Ok(serde_json::Value::Null),
        JsonValue::Bool(b) => Ok(serde_json::Value::Bool(b)),
        JsonValue::Number(n) => {
            if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                if n >= 0.0 {
                    Ok(serde_json::Number::from(n as u64).into())
                } else {
                    Ok(serde_json::Number::from(n as i64).into())
                }
            } else {
                serde_json::Number::from_f64(n)
                    .map(serde_json::Value::Number)
                    .ok_or(JsonError::NonFiniteNumber.into())
            }
        }
        JsonValue::BigInt(s) => {
            if let Ok(v) = s.parse::<i64>() {
                Ok(serde_json::Number::from(v).into())
            } else if let Ok(v) = s.parse::<u64>() {
                Ok(serde_json::Number::from(v).into())
            } else {
                let n: f64 = s.parse().map_err(|_| JsonError::NonFiniteNumber)?;
                serde_json::Number::from_f64(n)
                    .map(serde_json::Value::Number)
                    .ok_or(JsonError::NonFiniteNumber.into())
            }
        }
        JsonValue::String(s) => Ok(serde_json::Value::String(s)),
        JsonValue::Array(items) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_into_serde_bounded(item, depth + 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        JsonValue::Object(entries) => {
            if depth + 1 > MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded.into());
            }
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                map.insert(k, json_into_serde_bounded(v, depth + 1)?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}

/// Move-converting variant of [`json_to_serde`] (V11-PERF / V11-STAB): avoids
/// deep cloning every key/string during `Policy::from_json` and
/// `Manifest::from_json` while enforcing [`MAX_JSON_DEPTH`].
pub(crate) fn json_into_serde(value: JsonValue) -> Result<serde_json::Value, CoreError> {
    json_into_serde_bounded(value, 0)
}

// ---------------------------------------------------------------------------
// Strict parser (hand-written recursive descent).
// ---------------------------------------------------------------------------

/// 256-byte LUT for branchless ASCII hex digit decoding in `\uXXXX` escapes
/// (`0xFF` = invalid).
const HEX_DIGIT_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut b = b'0';
    while b <= b'9' {
        t[b as usize] = b - b'0';
        b += 1;
    }
    let mut b = b'a';
    while b <= b'f' {
        t[b as usize] = 10 + (b - b'a');
        b += 1;
    }
    let mut b = b'A';
    while b <= b'F' {
        t[b as usize] = 10 + (b - b'A');
        b += 1;
    }
    t
};

enum ParsedNum<'a> {
    Float(f64),
    BigInt(&'a str),
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    fn new(src: &'a str) -> Self {
        Parser {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Compact-JSON-first whitespace skip (V10-JSON): single predictable branch
    /// when there is no whitespace; delegates to SWAR 8-space skip only when
    /// actual whitespace is encountered.
    #[inline]
    fn skip_ws(&mut self) {
        if self.pos >= self.bytes.len()
            || !matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            return;
        }
        self.skip_ws_slow();
    }

    #[cold]
    fn skip_ws_slow(&mut self) {
        const EIGHT_SPACES: u64 = 0x2020_2020_2020_2020;
        while self.pos + 8 <= self.bytes.len() {
            let word = u64::from_ne_bytes([
                self.bytes[self.pos],
                self.bytes[self.pos + 1],
                self.bytes[self.pos + 2],
                self.bytes[self.pos + 3],
                self.bytes[self.pos + 4],
                self.bytes[self.pos + 5],
                self.bytes[self.pos + 6],
                self.bytes[self.pos + 7],
            ]);
            if word == EIGHT_SPACES {
                self.pos += 8;
            } else {
                break;
            }
        }
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        match self.peek() {
            None => Err(JsonError::UnexpectedEof),
            Some(b'[') | Some(b'{') if depth + 1 > MAX_JSON_DEPTH => Err(JsonError::DepthExceeded),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => Ok(JsonValue::String(self.parse_string_cow()?.into_owned())),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-') | Some(b'0'..=b'9') => match self.parse_number_raw()? {
                ParsedNum::Float(n) => Ok(JsonValue::Number(n)),
                ParsedNum::BigInt(s) => Ok(JsonValue::BigInt(s.to_owned())),
            },
            Some(byte) => Err(JsonError::UnexpectedChar {
                pos: self.pos,
                byte,
            }),
        }
    }

    #[inline]
    fn parse_literal_bytes(&mut self, literal: &[u8]) -> Result<(), JsonError> {
        if self.bytes.len() - self.pos < literal.len()
            || &self.bytes[self.pos..self.pos + literal.len()] != literal
        {
            return Err(JsonError::UnexpectedChar {
                pos: self.pos,
                byte: self.peek().unwrap_or(0),
            });
        }
        self.pos += literal.len();
        Ok(())
    }

    #[inline]
    fn parse_literal(&mut self, literal: &[u8], value: JsonValue) -> Result<JsonValue, JsonError> {
        self.parse_literal_bytes(literal)?;
        Ok(value)
    }

    /// Strict RFC 8259 number parser with fast inline integer accumulation
    /// (V10-JSON): integers `<= 15` digits (always `< 2^53`) convert directly
    /// from `u64` in ~3 ns with zero `f64::from_str`, zero `i128::from_str`,
    /// and zero redundant UTF-8 validation. Exact `BigInt` (`|v| > 2^53`),
    /// `-0.0 -> 0.0`, and `NonFiniteNumber` semantics are 100% preserved.
    #[inline]
    fn parse_number_raw(&mut self) -> Result<ParsedNum<'a>, JsonError> {
        const MAX_SAFE_INT: u64 = 9_007_199_254_740_992;
        let start = self.pos;
        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = start;

        let is_neg = if p < len && bytes[p] == b'-' {
            p += 1;
            true
        } else {
            false
        };

        let mut acc: u64 = 0;
        let mut int_digits: usize;
        let mut sig_digits: usize;
        if p >= len {
            return Err(JsonError::InvalidNumber { pos: start });
        }
        match bytes[p] {
            b'0' => {
                p += 1;
                int_digits = 1;
                sig_digits = 0;
            }
            b @ b'1'..=b'9' => {
                acc = (b - b'0') as u64;
                int_digits = 1;
                sig_digits = 1;
                p += 1;
                while p < len {
                    let d = bytes[p];
                    if d.is_ascii_digit() {
                        if sig_digits < 19 {
                            acc = acc * 10 + (d - b'0') as u64;
                        }
                        int_digits += 1;
                        sig_digits += 1;
                        p += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => return Err(JsonError::InvalidNumber { pos: start }),
        }

        let mut is_float = false;
        let mut frac_digits: usize = 0;
        if p < len && bytes[p] == b'.' {
            is_float = true;
            p += 1;
            if p >= len || !bytes[p].is_ascii_digit() {
                return Err(JsonError::InvalidNumber { pos: start });
            }
            while p < len {
                let d = bytes[p];
                if d.is_ascii_digit() {
                    let v = (d - b'0') as u64;
                    if sig_digits > 0 || v != 0 {
                        if sig_digits < 19 {
                            acc = acc * 10 + v;
                        }
                        sig_digits += 1;
                    }
                    frac_digits += 1;
                    p += 1;
                } else {
                    break;
                }
            }
        }
        let mut exp_val: i32 = 0;
        let mut exp_overflow = false;
        if p < len && matches!(bytes[p], b'e' | b'E') {
            is_float = true;
            p += 1;
            let exp_neg = if p < len && bytes[p] == b'-' {
                p += 1;
                true
            } else {
                if p < len && bytes[p] == b'+' {
                    p += 1;
                }
                false
            };
            if p >= len || !bytes[p].is_ascii_digit() {
                return Err(JsonError::InvalidNumber { pos: start });
            }
            while p < len {
                let d = bytes[p];
                if d.is_ascii_digit() {
                    if exp_val < 10_000 {
                        exp_val = exp_val * 10 + (d - b'0') as i32;
                    } else {
                        exp_overflow = true;
                    }
                    p += 1;
                } else {
                    break;
                }
            }
            if exp_neg {
                exp_val = -exp_val;
            }
        }
        self.pos = p;

        if !is_float {
            if int_digits <= 15 {
                if acc == 0 {
                    return Ok(ParsedNum::Float(0.0));
                }
                let f = acc as f64;
                return Ok(ParsedNum::Float(if is_neg { -f } else { f }));
            }
            if int_digits == 16 {
                if acc <= MAX_SAFE_INT {
                    let f = acc as f64;
                    return Ok(ParsedNum::Float(if is_neg { -f } else { f }));
                }
                return Ok(ParsedNum::BigInt(&self.src[start..p]));
            }
            // 17+ digit pure integer: always > 2^53; still verify finite in f64
            // (matches strict JSON rejection of 400-digit overflow integers).
            let text = &self.src[start..p];
            let number: f64 = text
                .parse()
                .map_err(|_| JsonError::InvalidNumber { pos: start })?;
            if !number.is_finite() {
                return Err(JsonError::NonFiniteNumber);
            }
            return Ok(ParsedNum::BigInt(text));
        }

        // V13-PERF Clinger (1990) exact IEEE-754 fast path:
        // When `acc == 0` -> exact `0.0`.
        // When `sig_digits <= 15` (`acc < 10^15 < 2^53`) and `net_exp in -22..=22`,
        // both `acc as f64` and `EXACT_POW10[|net_exp|]` are exact in binary64, so
        // one IEEE-754 mul/div is provably bit-for-bit identical to `f64::from_str`.
        if acc == 0 {
            return Ok(ParsedNum::Float(0.0));
        }
        if sig_digits <= 15 && !exp_overflow && frac_digits <= 10_000 {
            let net_exp = exp_val - (frac_digits as i32);
            if (-22..=22).contains(&net_exp) {
                let f = if net_exp >= 0 {
                    (acc as f64) * EXACT_POW10[net_exp as usize]
                } else {
                    (acc as f64) / EXACT_POW10[(-net_exp) as usize]
                };
                return Ok(ParsedNum::Float(if is_neg { -f } else { f }));
            }
        }

        // Fallback for high-precision / large-exponent floats: std Eisel-Lemire.
        let text = &self.src[start..p];
        let number: f64 = text
            .parse()
            .map_err(|_| JsonError::InvalidNumber { pos: start })?;
        if !number.is_finite() {
            return Err(JsonError::NonFiniteNumber);
        }
        Ok(ParsedNum::Float(normalize_zero(number)))
    }

    #[inline]
    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(JsonError::UnexpectedEof);
            };
            let d = HEX_DIGIT_LUT[b as usize];
            if d == 0xFF {
                return Err(JsonError::InvalidEscape {
                    pos: self.pos.saturating_sub(1),
                });
            }
            value = (value << 4) | (d as u32);
            self.pos += 1;
        }
        Ok(value)
    }

    /// Parse a JSON string with SWAR `tzcnt` exact-offset scanning (V10-JSON):
    /// returns `Cow::Borrowed(&self.src[start..end])` with ZERO heap allocation
    /// for escape-free strings (99%+ of keys and values).
    #[inline]
    fn parse_string_cow(&mut self) -> Result<Cow<'a, str>, JsonError> {
        self.pos += 1;
        let start = self.pos;
        let idx = swar_find_json_str_special(self.bytes, start);
        if idx >= self.bytes.len() {
            self.pos = idx;
            return Err(JsonError::UnexpectedEof);
        }
        match self.bytes[idx] {
            b'"' => {
                self.pos = idx + 1;
                Ok(Cow::Borrowed(&self.src[start..idx]))
            }
            b'\\' => {
                self.pos = idx;
                self.parse_string_escaped(start).map(Cow::Owned)
            }
            _ => {
                self.pos = idx;
                Err(JsonError::ControlCharacter { pos: idx })
            }
        }
    }

    /// Unescape loop for JSON strings containing `\` (V13-PERF):
    /// deliberately NOT `#[cold]` so LLVM optimizes/unrolls escape-dense
    /// strings, uses 256-byte `UNESCAPE_LUT` dispatch, keeps cursor `p` in a
    /// register, and avoids early reallocation churn.
    fn parse_string_escaped(&mut self, start: usize) -> Result<String, JsonError> {
        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = self.pos;
        let prefix_len = p - start;
        let mut out: Vec<u8> = Vec::with_capacity(prefix_len.max(256) + 64);
        out.extend_from_slice(&bytes[start..p]);
        loop {
            if p >= len {
                self.pos = p;
                return Err(JsonError::UnexpectedEof);
            }
            match bytes[p] {
                b'"' => {
                    self.pos = p + 1;
                    return String::from_utf8(out).map_err(|_| JsonError::InvalidUtf8);
                }
                b'\\' => {
                    let escape_pos = p;
                    p += 1;
                    if p >= len {
                        self.pos = p;
                        return Err(JsonError::UnexpectedEof);
                    }
                    let mapped = UNESCAPE_LUT[bytes[p] as usize];
                    if mapped > 1 {
                        out.push(mapped);
                        p += 1;
                    } else if mapped == 1 {
                        self.pos = p + 1;
                        let unit = self.parse_hex4()?;
                        let code_point: u32 = if (0xD800..0xDC00).contains(&unit) {
                            if self.peek() != Some(b'\\')
                                || bytes.get(self.pos + 1).copied() != Some(b'u')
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
                        p = self.pos;
                    } else {
                        self.pos = p;
                        return Err(JsonError::InvalidEscape { pos: escape_pos });
                    }
                }
                _ => {
                    self.pos = p;
                    return Err(JsonError::ControlCharacter { pos: p });
                }
            }
            let chunk_start = p;
            let tail = &bytes[chunk_start..];
            let probe = tail.len().min(16);
            let mut rel = 0usize;
            for &b in &tail[..probe] {
                if JSON_STR_SPECIAL_LUT[b as usize] != 0 {
                    break;
                }
                rel += 1;
            }
            p = if rel == probe && chunk_start + rel < len {
                swar_find_json_str_special(bytes, chunk_start + rel)
            } else {
                chunk_start + rel
            };
            if p > chunk_start {
                out.extend_from_slice(&bytes[chunk_start..p]);
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(Vec::new()));
        }
        let mut items = Vec::with_capacity(4);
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
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(Vec::new()));
        }
        let mut entries: Vec<(String, JsonValue)> = Vec::with_capacity(4);
        // V13-PERF: keep borrowed `&'a str` slices for escape-free keys 0..16
        // on the stack so spilling to `HashSet<Cow<'a, str>>` at key 17 performs
        // ZERO String clones while preserving randomized SipHash HashDoS safety.
        let mut first16_borrowed: [Option<&'a str>; 16] = [None; 16];
        let mut seen: Option<HashSet<Cow<'a, str>>> = None;
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::UnexpectedChar {
                    pos: self.pos,
                    byte: self.peek().unwrap_or(0),
                });
            }
            let key_cow = self.parse_string_cow()?;
            if let Some(set) = seen.as_mut() {
                if !set.insert(key_cow.clone()) {
                    return Err(JsonError::DuplicateKey {
                        key: key_cow.into_owned(),
                    });
                }
            } else if entries.iter().any(|(k, _)| k.as_str() == key_cow.as_ref()) {
                return Err(JsonError::DuplicateKey {
                    key: key_cow.into_owned(),
                });
            } else if entries.len() < 16 {
                if let Cow::Borrowed(s) = key_cow {
                    first16_borrowed[entries.len()] = Some(s);
                }
            } else {
                let mut set = HashSet::with_capacity(64);
                for (idx, (k, _)) in entries.iter().enumerate() {
                    if let Some(borrowed) = first16_borrowed[idx] {
                        set.insert(Cow::Borrowed(borrowed));
                    } else {
                        set.insert(Cow::Owned(k.clone()));
                    }
                }
                set.insert(key_cow.clone());
                seen = Some(set);
            }
            let key = key_cow.into_owned();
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

    // -----------------------------------------------------------------------
    // Zero-copy flat-tape strict parser (V10-JSON): 1 contiguous Vec<TapeNode>
    // + reused key scratch stack, 0 per-object/per-array/per-string heap allocs.
    // -----------------------------------------------------------------------

    fn parse_value_tape(
        &mut self,
        depth: usize,
        nodes: &mut Vec<TapeNode<'a>>,
        key_stack: &mut Vec<Cow<'a, str>>,
    ) -> Result<(), JsonError> {
        self.skip_ws();
        match self.peek() {
            None => Err(JsonError::UnexpectedEof),
            Some(b'[') | Some(b'{') if depth + 1 > MAX_JSON_DEPTH => Err(JsonError::DepthExceeded),
            Some(b'n') => {
                self.parse_literal_bytes(b"null")?;
                nodes.push(TapeNode::Null);
                Ok(())
            }
            Some(b't') => {
                self.parse_literal_bytes(b"true")?;
                nodes.push(TapeNode::Bool(true));
                Ok(())
            }
            Some(b'f') => {
                self.parse_literal_bytes(b"false")?;
                nodes.push(TapeNode::Bool(false));
                Ok(())
            }
            Some(b'"') => {
                let s = self.parse_string_cow()?;
                nodes.push(TapeNode::String(s));
                Ok(())
            }
            Some(b'[') => self.parse_array_tape(depth, nodes, key_stack),
            Some(b'{') => self.parse_object_tape(depth, nodes, key_stack),
            Some(b'-') | Some(b'0'..=b'9') => match self.parse_number_raw()? {
                ParsedNum::Float(n) => {
                    nodes.push(TapeNode::Number(n));
                    Ok(())
                }
                ParsedNum::BigInt(s) => {
                    nodes.push(TapeNode::BigInt(s));
                    Ok(())
                }
            },
            Some(byte) => Err(JsonError::UnexpectedChar {
                pos: self.pos,
                byte,
            }),
        }
    }

    fn parse_array_tape(
        &mut self,
        depth: usize,
        nodes: &mut Vec<TapeNode<'a>>,
        key_stack: &mut Vec<Cow<'a, str>>,
    ) -> Result<(), JsonError> {
        self.pos += 1;
        let header_idx = nodes.len();
        nodes.push(TapeNode::Array { len: 0, end_idx: 0 });
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            let end_idx = nodes.len();
            nodes[header_idx] = TapeNode::Array { len: 0, end_idx };
            return Ok(());
        }
        let mut count = 0usize;
        loop {
            self.parse_value_tape(depth + 1, nodes, key_stack)?;
            count += 1;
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
        let end_idx = nodes.len();
        nodes[header_idx] = TapeNode::Array {
            len: count,
            end_idx,
        };
        Ok(())
    }

    fn parse_object_tape(
        &mut self,
        depth: usize,
        nodes: &mut Vec<TapeNode<'a>>,
        key_stack: &mut Vec<Cow<'a, str>>,
    ) -> Result<(), JsonError> {
        self.pos += 1;
        let header_idx = nodes.len();
        nodes.push(TapeNode::Object { len: 0, end_idx: 0 });
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            let end_idx = nodes.len();
            nodes[header_idx] = TapeNode::Object { len: 0, end_idx };
            return Ok(());
        }
        // V13-PERF: check duplicate keys <= 16 directly on a tiny stack array
        // of `&'a str` for escape-free keys (zero heap `key_stack` allocation on
        // 99% of JSON documents!); only falls back to `key_stack` for escaped keys
        // or spills to `HashSet<Cow<'a, str>>` at 17+ keys.
        let mut stack_keys: [&'a str; 16] = [""; 16];
        let mut stack_count = 0usize;
        let key_base = key_stack.len();
        let mut seen: Option<HashSet<Cow<'a, str>>> = None;
        let mut count = 0usize;
        let result: Result<(), JsonError> = (|| {
            loop {
                self.skip_ws();
                if self.peek() != Some(b'"') {
                    return Err(JsonError::UnexpectedChar {
                        pos: self.pos,
                        byte: self.peek().unwrap_or(0),
                    });
                }
                let key = self.parse_string_cow()?;
                if let Some(set) = seen.as_mut() {
                    if !set.insert(key.clone()) {
                        return Err(JsonError::DuplicateKey {
                            key: key.into_owned(),
                        });
                    }
                } else {
                    let key_str = key.as_ref();
                    if stack_keys[..stack_count].contains(&key_str)
                        || key_stack[key_base..].iter().any(|k| k.as_ref() == key_str)
                    {
                        return Err(JsonError::DuplicateKey {
                            key: key.into_owned(),
                        });
                    }
                    let total_seen = stack_count + (key_stack.len() - key_base);
                    if total_seen == 16 {
                        let mut set = HashSet::with_capacity(64);
                        for &sk in &stack_keys[..stack_count] {
                            set.insert(Cow::Borrowed(sk));
                        }
                        for k in &key_stack[key_base..] {
                            set.insert(k.clone());
                        }
                        set.insert(key.clone());
                        seen = Some(set);
                    } else if let Cow::Borrowed(s) = key {
                        stack_keys[stack_count] = s;
                        stack_count += 1;
                    } else {
                        key_stack.push(key.clone());
                    }
                }
                nodes.push(TapeNode::String(key));
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(JsonError::UnexpectedChar {
                        pos: self.pos,
                        byte: self.peek().unwrap_or(0),
                    });
                }
                self.pos += 1;
                self.parse_value_tape(depth + 1, nodes, key_stack)?;
                count += 1;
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
            Ok(())
        })();
        key_stack.truncate(key_base);
        result?;
        let end_idx = nodes.len();
        nodes[header_idx] = TapeNode::Object {
            len: count,
            end_idx,
        };
        Ok(())
    }
}

/// One node in a flat, zero-copy [`JsonTape`] (V10-JSON).
///
/// Container nodes carry their element/pair count `len` and exclusive `end_idx`
/// in the tape slice so skipping any nested subtree is $O(1)$.
#[derive(Debug, Clone, PartialEq)]
pub enum TapeNode<'a> {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// IEEE 754 `f64` (`-0.0` normalized to `0.0`).
    Number(f64),
    /// Exact integer literal outside `[-2^53, 2^53]`, borrowed directly from input.
    BigInt(&'a str),
    /// String value or object key; `Cow::Borrowed` whenever escape-free.
    String(Cow<'a, str>),
    /// Array header followed by `len` child subtrees up to `end_idx`.
    Array {
        /// Number of array elements.
        len: usize,
        /// Exclusive index in the tape where this array ends.
        end_idx: usize,
    },
    /// Object header followed by `len` `(TapeNode::String(key), value)` pairs up to `end_idx`.
    Object {
        /// Number of key-value pairs.
        len: usize,
        /// Exclusive index in the tape where this object ends.
        end_idx: usize,
    },
}

/// Flat, contiguous, zero-copy strict JSON tape (V10-JSON).
///
/// Enforces the exact same strict validation rules as [`parse_strict`]
/// (duplicate keys, non-finite numbers, lone surrogates, unescaped control
/// characters, nesting `<= MAX_JSON_DEPTH`, exact `BigInt`, `-0.0 -> 0.0`)
/// while storing the entire document in a single contiguous `Vec<TapeNode<'a>>`.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonTape<'a> {
    nodes: Vec<TapeNode<'a>>,
}

impl<'a> JsonTape<'a> {
    /// All tape nodes in pre-order traversal order.
    #[must_use]
    pub fn nodes(&self) -> &[TapeNode<'a>] {
        &self.nodes
    }

    /// The root node of the parsed document, if present.
    #[must_use]
    pub fn root(&self) -> Option<&TapeNode<'a>> {
        self.nodes.first()
    }

    /// `true` iff the root value is a JSON object.
    #[must_use]
    pub fn is_object(&self) -> bool {
        matches!(self.nodes.first(), Some(TapeNode::Object { .. }))
    }

    /// Materialize this tape into an owned [`JsonValue`] tree.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        if self.nodes.is_empty() {
            return JsonValue::Null;
        }
        let (val, _) = materialize_tape_node(&self.nodes, 0);
        val
    }

    /// Compute the RFC 8785 (JCS) SHA-256 hex digest directly from the flat
    /// tape without allocating a [`JsonValue`] tree or canonical string buffer.
    pub fn digest(&self) -> Result<String, CoreError> {
        if self.nodes.is_empty() {
            return Err(JsonError::UnexpectedEof.into());
        }
        let mut sink = Sha256Sink::new();
        let _ = write_tape_canonical_to(&self.nodes, 0, &mut sink)?;
        Ok(sink.finish_hex())
    }
}

#[inline]
pub(crate) fn next_tape_sibling(nodes: &[TapeNode<'_>], idx: usize) -> usize {
    match nodes.get(idx) {
        Some(TapeNode::Array { end_idx, .. } | TapeNode::Object { end_idx, .. }) => *end_idx,
        Some(_) => idx + 1,
        None => nodes.len(),
    }
}

fn materialize_tape_node(nodes: &[TapeNode<'_>], idx: usize) -> (JsonValue, usize) {
    match nodes.get(idx) {
        None | Some(TapeNode::Null) => (JsonValue::Null, idx + 1),
        Some(TapeNode::Bool(b)) => (JsonValue::Bool(*b), idx + 1),
        Some(TapeNode::Number(n)) => (JsonValue::Number(*n), idx + 1),
        Some(TapeNode::BigInt(s)) => (JsonValue::BigInt((*s).to_owned()), idx + 1),
        Some(TapeNode::String(s)) => (JsonValue::String(s.as_ref().to_owned()), idx + 1),
        Some(TapeNode::Array { len, end_idx }) => {
            let mut items = Vec::with_capacity(*len);
            let mut cur = idx + 1;
            while cur < *end_idx && cur < nodes.len() {
                let (item, next) = materialize_tape_node(nodes, cur);
                items.push(item);
                cur = next;
            }
            (JsonValue::Array(items), *end_idx)
        }
        Some(TapeNode::Object { len, end_idx }) => {
            let mut entries = Vec::with_capacity(*len);
            let mut cur = idx + 1;
            while cur < *end_idx && cur < nodes.len() {
                let key = match nodes.get(cur) {
                    Some(TapeNode::String(k)) => k.as_ref().to_owned(),
                    _ => break,
                };
                let (val, next) = materialize_tape_node(nodes, cur + 1);
                entries.push((key, val));
                cur = next;
            }
            (JsonValue::Object(entries), *end_idx)
        }
    }
}

fn write_tape_canonical_to<S: CanonicalSink>(
    nodes: &[TapeNode<'_>],
    idx: usize,
    out: &mut S,
) -> Result<usize, CoreError> {
    match nodes.get(idx) {
        None => Err(JsonError::UnexpectedEof.into()),
        Some(TapeNode::Null) => {
            out.write_str("null");
            Ok(idx + 1)
        }
        Some(TapeNode::Bool(b)) => {
            out.write_str(if *b { "true" } else { "false" });
            Ok(idx + 1)
        }
        Some(TapeNode::Number(n)) => {
            write_es6_number_to(*n, out)?;
            Ok(idx + 1)
        }
        Some(TapeNode::BigInt(s)) => {
            out.write_str(s);
            Ok(idx + 1)
        }
        Some(TapeNode::String(s)) => {
            write_json_string_to(s.as_ref(), out);
            Ok(idx + 1)
        }
        Some(TapeNode::Array { end_idx, .. }) => {
            out.write_byte(b'[');
            let mut cur = idx + 1;
            let mut first = true;
            while cur < *end_idx && cur < nodes.len() {
                if !first {
                    out.write_byte(b',');
                }
                first = false;
                cur = write_tape_canonical_to(nodes, cur, out)?;
            }
            out.write_byte(b']');
            Ok(*end_idx)
        }
        Some(TapeNode::Object { len, end_idx }) => {
            if *len == 0 {
                out.write_str("{}");
                return Ok(*end_idx);
            }
            if *len <= 16 {
                let mut stack_pairs: [(&str, usize); 16] = [("", 0); 16];
                let mut count = 0usize;
                let mut cur = idx + 1;
                while cur < *end_idx && cur < nodes.len() && count < 16 {
                    let key = match nodes.get(cur) {
                        Some(TapeNode::String(k)) => k.as_ref(),
                        _ => break,
                    };
                    let val_idx = cur + 1;
                    stack_pairs[count] = (key, val_idx);
                    count += 1;
                    cur = next_tape_sibling(nodes, val_idx);
                }
                let slice = &mut stack_pairs[..count];
                if count > 1
                    && !slice
                        .windows(2)
                        .all(|w| utf16_cmp(w[0].0, w[1].0) == Ordering::Less)
                {
                    slice.sort_by(|a, b| utf16_cmp(a.0, b.0));
                }
                out.write_byte(b'{');
                for (i, (key, val_idx)) in slice.iter().enumerate() {
                    if i > 0 {
                        out.write_byte(b',');
                    }
                    write_json_string_to(key, out);
                    out.write_byte(b':');
                    let _ = write_tape_canonical_to(nodes, *val_idx, out)?;
                }
                out.write_byte(b'}');
                return Ok(*end_idx);
            }
            let mut pairs: Vec<(&str, usize)> = Vec::with_capacity(*len);
            let mut cur = idx + 1;
            while cur < *end_idx && cur < nodes.len() {
                let key = match nodes.get(cur) {
                    Some(TapeNode::String(k)) => k.as_ref(),
                    _ => break,
                };
                let val_idx = cur + 1;
                pairs.push((key, val_idx));
                cur = next_tape_sibling(nodes, val_idx);
            }
            pairs.sort_by(|a, b| utf16_cmp(a.0, b.0));
            out.write_byte(b'{');
            for (i, (key, val_idx)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.write_byte(b',');
                }
                write_json_string_to(key, out);
                out.write_byte(b':');
                let _ = write_tape_canonical_to(nodes, *val_idx, out)?;
            }
            out.write_byte(b'}');
            Ok(*end_idx)
        }
    }
}

/// Strictly parse a JSON document into an owned [`JsonValue`]: duplicate keys
/// in the same object, non-finite numbers, lone surrogates, unescaped control
/// characters, malformed syntax and nesting beyond [`MAX_JSON_DEPTH`] are all
/// errors. `-0.0` is normalized to `0.0`.
pub fn parse_strict(input: &str) -> Result<JsonValue, CoreError> {
    let mut parser = Parser::new(input);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingContent { pos: parser.pos }.into());
    }
    Ok(value)
}

/// Strictly parse JSON from raw bytes into an owned [`JsonValue`]: the bytes
/// must first be valid UTF-8. Total over arbitrary bytes: never panics.
pub fn parse_strict_bytes(input: &[u8]) -> Result<JsonValue, CoreError> {
    let text = match std::str::from_utf8(input) {
        Ok(t) => t,
        Err(_) => return Err(JsonError::InvalidUtf8.into()),
    };
    parse_strict(text)
}

/// Strictly parse a JSON document into a zero-copy flat [`JsonTape`] (V10-JSON):
/// identical security & validation rules as [`parse_strict`], with a single
/// contiguous tape allocation and zero per-string heap allocations on
/// escape-free text.
impl<'a> JsonTape<'a> {
    /// Allocate an empty tape with pre-reserved capacity for reuse via
    /// [`JsonTape::parse_into`] (zero heap allocations per frame for proxies
    /// and high-QPS servers, V13-PERF).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(capacity),
        }
    }

    /// Clear this tape and strictly parse `input` into its existing backing
    /// allocation, enforcing identical strict security rules as
    /// [`parse_strict`] with zero per-frame tape allocations on steady state.
    pub fn parse_into(&mut self, input: &'a str) -> Result<(), CoreError> {
        self.nodes.clear();
        let mut key_stack = Vec::new();
        let mut parser = Parser::new(input);
        let res = parser.parse_value_tape(0, &mut self.nodes, &mut key_stack);
        if let Err(err) = res {
            self.nodes.clear();
            return Err(err.into());
        }
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            self.nodes.clear();
            return Err(JsonError::TrailingContent { pos: parser.pos }.into());
        }
        Ok(())
    }
}

pub fn parse_strict_tape(input: &str) -> Result<JsonTape<'_>, CoreError> {
    let sample = &input.as_bytes()[..input.len().min(64)];
    let mut struct_hits = 0usize;
    for &b in sample {
        if matches!(b, b',' | b':' | b'{' | b'[') {
            struct_hits += 1;
        }
    }
    let est_nodes = if struct_hits <= 3 {
        16
    } else {
        (input.len() / 16).clamp(32, 65_536)
    };
    let mut nodes = Vec::with_capacity(est_nodes);
    let mut key_stack = Vec::new();
    let mut parser = Parser::new(input);
    parser.parse_value_tape(0, &mut nodes, &mut key_stack)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingContent { pos: parser.pos }.into());
    }
    Ok(JsonTape { nodes })
}

/// Strictly parse raw UTF-8 JSON bytes into a zero-copy flat [`JsonTape`].
/// Total over arbitrary bytes: never panics.
pub fn parse_strict_tape_bytes(input: &[u8]) -> Result<JsonTape<'_>, CoreError> {
    let text = match std::str::from_utf8(input) {
        Ok(t) => t,
        Err(_) => return Err(JsonError::InvalidUtf8.into()),
    };
    parse_strict_tape(text)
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
