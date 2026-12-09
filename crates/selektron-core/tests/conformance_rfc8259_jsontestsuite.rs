//! External-standard conformance suite: RFC 8259 & `nst/JSONTestSuite`
//! categories (`y_*` must accept, `n_*` must reject, strict `i_*` security
//! contract: reject lone surrogates, reject non-finite overflow, reject depth
//! > 64, reject duplicate object keys, reject invalid UTF-8).
//!
//! Verified identically across `parse_strict_bytes`, `parse_strict_tape_bytes`,
//! and steady-state reusable `JsonTape::parse_into`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    digest_json, parse_strict_bytes, parse_strict_tape_bytes, JsonTape, MAX_JSON_DEPTH,
};

#[test]
fn conformance_rfc8259_y_must_accept_vectors() {
    let y_cases: &[(&str, &[u8])] = &[
        ("y_array_arraysWithSpaces", b"[[]   ]"),
        ("y_array_empty", b"[]"),
        ("y_array_empty_string", br#"[""]"#),
        ("y_array_ending_with_newline", b"[\"a\"]\n"),
        ("y_array_false", b"[false]"),
        ("y_array_heterogeneous", b"[null, 1, \"1\", {}]"),
        ("y_array_null", b"[null]"),
        ("y_array_with_1_and_newline", b"[1\n]"),
        ("y_array_with_leading_space", b" [1]"),
        ("y_array_with_several_null", b"[1,null,null,null,2]"),
        ("y_array_with_trailing_space", b"[2] "),
        ("y_number", b"[123e65]"),
        ("y_number_0e_plus_1", b"[0e+1]"),
        ("y_number_0e1", b"[0e1]"),
        ("y_number_after_space", b"[ 4]"),
        ("y_number_double_close_to_zero", b"[-0.000000000000000000000000000000000000000000000000000000000000000000000000000001]"),
        ("y_number_int_with_exp", b"[20e1]"),
        ("y_number_minus_zero", b"[-0]"),
        ("y_number_negative_int", b"[-123]"),
        ("y_number_negative_one", b"[-1]"),
        ("y_number_negative_zero", b"[-0]"),
        ("y_number_real_capital_e", b"[1E22]"),
        ("y_number_real_capital_e_neg_exp", b"[1E-2]"),
        ("y_number_real_capital_e_pos_exp", b"[1E+2]"),
        ("y_number_real_exponent", b"[123e45]"),
        ("y_number_real_fraction_exponent", b"[123.456e78]"),
        ("y_number_real_neg_exp", b"[1e-2]"),
        ("y_number_real_pos_exponent", b"[1e+2]"),
        ("y_number_simple_int", b"[123]"),
        ("y_number_simple_real", b"[123.456789]"),
        ("y_object", br#"{"asd":"sdf", "dfg":"fgh"}"#),
        ("y_object_basic", br#"{"asd":"sdf"}"#),
        ("y_object_empty", b"{}"),
        ("y_object_empty_key", br#"{"":0}"#),
        ("y_object_escaped_null_in_key", br#"{"foo\u0000bar": 42}"#),
        ("y_object_extreme_numbers", b"{ \"min\": -1.0e+28, \"max\": 1.0e+28 }"),
        ("y_object_long_strings", br#"{"x":[{"id": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}], "id": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}"#),
        ("y_object_simple", br#"{"a":[]}"#),
        ("y_object_string_unicode", "{\"title\":\"\\u041f\\u043e\\u043b\\u0442\\u043e\\u0440\\u0430 \\u0417\\u0435\\u043c\\u043b\\u0435\\u043a\\u043e\\u043f\\u0430\" }".as_bytes()),
        ("y_object_with_newlines", b"{\n\"a\": \"b\"\n}"),
        ("y_string_1_2_3_bytes_utf8_sequences", br#"["\u0060\u012a\u12AB"]"#),
        ("y_string_accepted_surrogate_pair", br#"["\uD801\udc37"]"#),
        ("y_string_accepted_surrogate_pairs", br#"["\ud83d\ude39\ud83d\udc8d"]"#),
        ("y_string_allowed_escapes", br#"["\"\\\/\b\f\n\r\t"]"#),
        ("y_string_backslash_and_u_escaped_zero", br#"["\\u0000"]"#),
        ("y_string_backslash_doublequotes", br#"["\""]"#),
        ("y_string_comments", br#"["a/*b*/c/*d//e"]"#),
        ("y_string_double_escape_a", br#"["\\a"]"#),
        ("y_string_double_escape_n", br#"["\\n"]"#),
        ("y_string_escaped_control_character", br#"["\u0012"]"#),
        ("y_string_escaped_noncharacter", br#"["\uFFFF"]"#),
        ("y_string_in_array", br#"["asd"]"#),
        ("y_string_in_array_with_leading_space", b"[ \"asd\"]"),
        ("y_string_last_surrogates_1_and_2", br#"["\uDBFF\uDFFF"]"#),
        ("y_string_nbsp_uescaped", br#"["new\u00A0line"]"#),
        ("y_string_nonchar_in_utf8_u_10ffff", "[\"\u{10FFFF}\"]".as_bytes()),
        ("y_string_null_escape", br#"["\u0000"]"#),
        ("y_string_one_byte_utf_8", br#"["\u002c"]"#),
        ("y_string_pi", "[\"\u{03C0}\"]".as_bytes()),
        ("y_string_space", b"\" \""),
        ("y_string_surrogates_u_1d11e_musical_g_clef", br#"["\uD834\uDd1e"]"#),
        ("y_string_three_byte_utf_8", br#"["\u0821"]"#),
        ("y_string_two_byte_utf_8", br#"["\u0123"]"#),
        ("y_string_u_2028_line_sep", "[\"\u{2028}\"]".as_bytes()),
        ("y_string_u_2029_par_sep", "[\"\u{2029}\"]".as_bytes()),
        ("y_string_uEscape", br#"["\u0061\u30af\u30EA\u30b9"]"#),
        ("y_string_unescaped_char_delete", b"[\"\x7f\"]"),
        ("y_string_unicode", br#"["\uA66D"]"#),
        ("y_string_unicode_2", "[\"\u{2342}\u{3234}\u{2342}\"]".as_bytes()),
        ("y_string_unicode_u_10fffe_nonchar", br#"["\uDBFF\uDFFE"]"#),
        ("y_string_unicode_u_1fffe_nonchar", br#"["\uD83F\uDFFE"]"#),
        ("y_string_utf8", "[\"\u{20AC}\u{1D11E}\"]".as_bytes()),
        ("y_structure_lonely_false", b"false"),
        ("y_structure_lonely_int", b"42"),
        ("y_structure_lonely_negative_real", b"-0.1"),
        ("y_structure_lonely_null", b"null"),
        ("y_structure_lonely_string", b"\"asd\""),
        ("y_structure_lonely_true", b"true"),
        ("y_structure_string_empty", b"\"\""),
        ("y_structure_trailing_newline", b"[\"a\"]\n"),
        ("y_structure_true_in_array", b"[true]"),
        ("y_structure_whitespace_array", b" [] "),
    ];

    let mut reusable = JsonTape::with_capacity(64);
    for (name, raw) in y_cases {
        let dom = parse_strict_bytes(raw)
            .unwrap_or_else(|e| panic!("y-vector {name} rejected by DOM: {e}"));
        let tape = parse_strict_tape_bytes(raw)
            .unwrap_or_else(|e| panic!("y-vector {name} rejected by Tape: {e}"));
        let text = std::str::from_utf8(raw).unwrap();
        reusable
            .parse_into(text)
            .unwrap_or_else(|e| panic!("y-vector {name} rejected by parse_into: {e}"));
        assert_eq!(dom, tape.to_json_value(), "DOM != Tape on {name}");
        assert_eq!(dom, reusable.to_json_value(), "DOM != parse_into on {name}");
        assert_eq!(
            digest_json(&dom).unwrap(),
            tape.digest().unwrap(),
            "digest DOM != Tape on {name}"
        );
    }
}

#[test]
fn conformance_rfc8259_n_and_strict_i_must_reject_vectors() {
    let n_and_strict_i: &[(&str, &[u8])] = &[
        ("n_array_1_true_without_comma", b"[1 true]"),
        ("n_array_colon_instead_of_comma", b"[\"\": 1]"),
        ("n_array_comma_after_close", b"[\"\"],"),
        ("n_array_comma_and_number", b"[,1]"),
        ("n_array_double_comma", b"[1,,2]"),
        ("n_array_double_extra_comma", b"[\"x\",,]"),
        ("n_array_extra_close", b"[\"x\"]]"),
        ("n_array_extra_comma", b"[\"\",]"),
        ("n_array_incomplete", b"[\"x\""),
        ("n_array_incomplete_invalid_value", b"[x"),
        ("n_array_items_separated_by_semicolon", b"[1:2]"),
        ("n_array_just_comma", b"[,]"),
        ("n_array_just_minus", b"[-]"),
        ("n_array_missing_value", b"[   , \"\"]"),
        ("n_array_number_and_comma", b"[1,]"),
        ("n_array_unclosed", b"[\"\""),
        ("n_array_unclosed_trailing_comma", b"[1,"),
        ("n_incomplete_false", b"[fals]"),
        ("n_incomplete_null", b"[nul]"),
        ("n_incomplete_true", b"[tru]"),
        ("n_multidigit_number_then_00", b"123\x00"),
        ("n_number_plus_plus", b"[++1234]"),
        ("n_number_plus_1", b"[+1]"),
        ("n_number_plus_Inf", b"[+Inf]"),
        ("n_number_minus_01", b"[-01]"),
        ("n_number_minus_1_dot", b"[-1.]"),
        ("n_number_minus_2_dot", b"[-2.]"),
        ("n_number_minus_NaN", b"[-NaN]"),
        ("n_number_dot_minus_1", b"[.-1]"),
        ("n_number_dot_2e_minus_3", b"[.2e-3]"),
        ("n_number_0_dot_1_dot_2", b"[0.1.2]"),
        ("n_number_0_dot_3e_plus", b"[0.3e+]"),
        ("n_number_0_dot_3e", b"[0.3e]"),
        ("n_number_0_dot_e1", b"[0.e1]"),
        ("n_number_0_capital_E", b"[0E]"),
        ("n_number_0_capital_E_plus", b"[0E+]"),
        ("n_number_0_e", b"[0e]"),
        ("n_number_0_e_plus", b"[0e+]"),
        ("n_number_0_e_underscore_1", b"[0e_1]"),
        ("n_number_1_000", b"[1 000.0]"),
        ("n_number_1_dot_0e_minus", b"[1.0e-]"),
        ("n_number_1_dot_0e", b"[1.0e]"),
        ("n_number_1_dot_0e_plus", b"[1.0e+]"),
        ("n_number_1eE2", b"[1eE2]"),
        ("n_number_2_dot_e_plus_3", b"[2.e+3]"),
        ("n_number_2_dot_e_minus_3", b"[2.e-3]"),
        ("n_number_2_dot_e3", b"[2.e3]"),
        ("n_number_9_dot_e_plus", b"[9.e+]"),
        ("n_number_Inf", b"[Inf]"),
        ("n_number_NaN", b"[NaN]"),
        ("n_number_u_ff11_fullwidth_digit_one", "[\u{FF11}]".as_bytes()),
        ("n_number_expression", b"[1+2]"),
        ("n_number_hex_1_digit", b"[0x1]"),
        ("n_number_hex_2_digits", b"[0x42]"),
        ("n_number_infinity", b"[Infinity]"),
        ("n_number_invalid_plus_minus", b"[0e+-1]"),
        ("n_number_invalid_negative_real", b"[-123.123foo]"),
        ("n_number_minus_infinity", b"[-Infinity]"),
        ("n_number_minus_sign_with_trailing_garbage", b"[-foo]"),
        ("n_number_minus_space_1", b"[- 1]"),
        ("n_number_neg_int_starting_with_zero", b"[-012]"),
        ("n_number_neg_real_without_int_part", b"[-.123]"),
        ("n_number_neg_with_garbage_at_end", b"[-1x]"),
        ("n_number_real_garbage_after_e", b"[1ea]"),
        ("n_number_real_without_fractional_part", b"[1.]"),
        ("n_number_starting_with_dot", b"[.123]"),
        ("n_number_with_alpha", b"[1.2a-3]"),
        ("n_number_with_leading_zero", b"[012]"),
        ("n_object_bad_value", b"[\"x\", truth]"),
        ("n_object_bracket_key", b"{[: \"x\"}"),
        ("n_object_comma_instead_of_colon", b"{\"x\", null}"),
        ("n_object_double_colon", b"{\"x\"::\"b\"}"),
        ("n_object_garbage_at_end", b"{\"a\":\"a\" 123}"),
        ("n_object_key_with_single_quotes", b"{key: 'value'}"),
        ("n_object_missing_colon", b"{\"a\" b}"),
        ("n_object_missing_key", b"{:\"b\"}"),
        ("n_object_missing_semicolon", b"{\"a\" \"b\"}"),
        ("n_object_missing_value", b"{\"a\":"),
        ("n_object_no_colon", b"{\"a\""),
        ("n_object_non_string_key", b"{1:1}"),
        ("n_object_repeated_null_null", b"{1:1,2:2}"),
        ("n_object_several_trailing_commas", b"{\"id\":0,,,,,}"),
        ("n_object_single_quote", b"{'a':0}"),
        ("n_object_trailing_comma", b"{\"id\":0,}"),
        ("n_object_trailing_comment", b"{\"a\":\"b\"}/**/"),
        ("n_object_trailing_comment_slash_open", b"{\"a\":\"b\"}//"),
        ("n_object_two_commas_in_a_row", b"{\"a\":\"b\",,\"c\":\"d\"}"),
        ("n_object_unquoted_key", b"{a: \"b\"}"),
        ("n_object_unterminated_value", b"{\"a\":\"a"),
        ("n_object_with_single_string", b"{ \"foo\" : \"bar\", \"a\" }"),
        ("n_object_with_trailing_garbage", b"{\"a\":\"b\"}#"),
        ("n_single_space", b" "),
        ("n_string_1_surrogate_then_escape", br#"["\uD800\"]"#),
        ("n_string_1_surrogate_then_escape_u", br#"["\uD800\u"]"#),
        ("n_string_1_surrogate_then_escape_u1", br#"["\uD800\u1"]"#),
        ("n_string_1_surrogate_then_escape_u1x", br#"["\uD800\u1x"]"#),
        ("n_string_accentuated_char_no_quotes", "[\u{00E9}]".as_bytes()),
        ("n_string_backslash_00", b"[\"\\\x00\"]"),
        ("n_string_escape_x", br#"["\x00"]"#),
        ("n_string_escaped_backslash_bad", br#"["\\\"]"#),
        ("n_string_escaped_ctrl_char_tab", b"[\"\\\t\"]"),
        ("n_string_escaped_emoji", "[\"\\\u{1F300}\"]".as_bytes()),
        ("n_string_incomplete_escape", br#"["\"]"#),
        ("n_string_incomplete_escaped_character", br#"["\u00A"]"#),
        ("n_string_incomplete_surrogate", br#"["\uD834\uDd"]"#),
        ("n_string_incomplete_surrogate_escape_invalid", br#"["\uD800\uD800\x"]"#),
        ("n_string_invalid_utf_8_in_escape", b"[\"\\u\xe5\"]"),
        ("n_string_invalid_backslash_esc", br#"["\a"]"#),
        ("n_string_invalid_unicode_escape", br#"["\uqqqq"]"#),
        ("n_string_leading_uescaped_thinspace", br#"[\u0020"asd"]"#),
        ("n_string_no_quotes_with_bad_escape", br#"[\n]"#),
        ("n_string_single_doublequote", b"\""),
        ("n_string_single_quote", b"['single quote']"),
        ("n_string_single_string_no_double_quotes", b"abc"),
        ("n_string_start_escape_unclosed", br#"["\"#),
        ("n_string_unescaped_crtl_char", b"[\"a\x00a\"]"),
        ("n_string_unescaped_newline", b"[\"new\nline\"]"),
        ("n_string_unescaped_tab", b"[\"\t\"]"),
        ("n_structure_UTF8_BOM_no_data", b"\xEF\xBB\xBF"),
        ("n_structure_BOM_before_object", b"\xEF\xBB\xBF{}"),
        ("n_structure_angle_bracket_dot", b"<.>"),
        ("n_structure_angle_bracket_null", b"[<null>]"),
        ("n_structure_array_trailing_garbage", b"[1]x"),
        ("n_structure_array_with_extra_array_close", b"[1]]"),
        ("n_structure_array_with_unclosed_string", b"[\"asd]"),
        ("n_structure_ascii_unicode_identifier", b"a\xc3\xa5"),
        ("n_structure_capitalized_True", b"[True]"),
        ("n_structure_close_unopened_array", b"1]"),
        ("n_structure_comma_instead_of_closing_brace", b"{\"x\": true,"),
        ("n_structure_double_array", b"[][]]"),
        ("n_structure_end_array", b"]"),
        ("n_structure_no_data", b""),
        ("n_structure_null_byte_outside_string", b"[\x00]"),
        ("n_structure_number_with_trailing_garbage", b"2@"),
        ("n_structure_object_followed_by_closing_object", b"{}}"),
        ("n_structure_object_unclosed_no_value", b"{\"\":\""),
        ("n_structure_object_with_comment", b"{\"a\":/*comment*/\"b\"}"),
        ("n_structure_object_with_trailing_garbage", b"{\"a\": true} \"x\""),
        ("n_structure_open_array_apostrophe", b"['"),
        ("n_structure_open_array_comma", b"[,"),
        ("n_structure_open_array_open_object", b"[{"),
        ("n_structure_open_array_open_string", b"[\"a"),
        ("n_structure_open_array_string", b"[\"a\""),
        ("n_structure_open_object", b"{"),
        ("n_structure_open_object_close_array", b"{]"),
        ("n_structure_open_object_comma", b"{,"),
        ("n_structure_open_object_open_array", b"{["),
        ("n_structure_open_object_open_string", b"{\"a"),
        ("n_structure_open_object_string_with_apostrophes", b"{'a'"),
        ("n_structure_single_point", b"\xE2\x81\xA0"),
        ("n_structure_single_star", b"*"),
        ("n_structure_trailing_hash", b"{\"a\":\"b\"}#"),
        ("n_structure_unclosed_array", b"[1"),
        ("n_structure_unclosed_object", b"{\"asd\":\"asd\""),
        ("n_structure_whitespace_formfeed", b"[\x0c]"),
        // Strict `i_*` security contract (selektron deliberately fails closed):
        ("i_number_double_huge_neg_exp_overflow", b"[123.456e789]"),
        ("i_number_huge_exp", b"[0.4e00669999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999969999999006]"),
        ("i_number_neg_int_huge_exp", b"[-1e+9999]"),
        ("i_number_pos_double_huge_exp", b"[1.5e+9999]"),
        ("i_number_real_pos_overflow", b"[1e500]"),
        ("i_object_key_lone_2nd_surrogate", br#"{"\uDFAA":0}"#),
        ("i_string_1st_surrogate_but_2nd_missing", br#"["\uDADA"]"#),
        ("i_string_1st_valid_surrogate_2nd_invalid", br#"["\uD888\u1234"]"#),
        ("i_string_UTF_16LE_with_BOM", b"\xff\xfe[\x00\"\x00\xe9\x00\"\x00]\x00"),
        ("i_string_UTF_8_invalid_sequence", b"[\"\xe6\x97\xa5\xd1\x88\xfa\"]"),
        ("i_string_incomplete_surrogate_and_escape_valid", br#"["\uD800\n"]"#),
        ("i_string_incomplete_surrogate_pair", br#"["\uDd1ea"]"#),
        ("i_string_incomplete_surrogates_escape_valid", br#"["\uD800\uD800\n"]"#),
        ("i_string_invalid_lonely_surrogate", br#"["\ud800"]"#),
        ("i_string_invalid_surrogate", br#"["\ud800abc"]"#),
        ("i_string_inverted_surrogates_u_1d11e", br#"["\uDd1e\uD834"]"#),
        ("i_string_iso_latin_1", b"[\"\xe9\"]"),
        ("i_string_lone_second_surrogate", br#"["\uDFAA"]"#),
        ("i_string_lone_utf8_continuation_byte", b"[\"\x81\"]"),
        ("i_string_not_in_unicode_range", b"[\"\xf4\xbf\xbf\xbf\"]"),
        ("i_string_overlong_sequence_2_bytes", b"[\"\xc0\xaf\"]"),
        ("i_string_overlong_sequence_6_bytes", b"[\"\xfc\x83\xbf\xbf\xbf\xbf\"]"),
        ("i_string_truncated_utf_8", b"[\"\xe0\xff\"]"),
        ("i_object_duplicate_key_strict", br#"{"a":1,"a":2}"#),
        ("i_object_duplicate_key_escaped_strict", br#"{"\u0061":1,"a":2}"#),
    ];

    let mut reusable = JsonTape::with_capacity(64);
    for (name, raw) in n_and_strict_i {
        assert!(
            parse_strict_bytes(raw).is_err(),
            "vector {name} MUST be rejected by DOM"
        );
        assert!(
            parse_strict_tape_bytes(raw).is_err(),
            "vector {name} MUST be rejected by Tape"
        );
        if let Ok(text) = std::str::from_utf8(raw) {
            assert!(
                reusable.parse_into(text).is_err(),
                "vector {name} MUST be rejected by parse_into"
            );
            assert!(
                reusable.nodes().is_empty(),
                "reusable tape must reset empty on failure ({name})"
            );
        }
    }

    let ok_depth = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_bytes(ok_depth.as_bytes()).is_ok());
    assert!(parse_strict_tape_bytes(ok_depth.as_bytes()).is_ok());

    let bad_depth = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(parse_strict_bytes(bad_depth.as_bytes()).is_err());
    assert!(parse_strict_tape_bytes(bad_depth.as_bytes()).is_err());
}
