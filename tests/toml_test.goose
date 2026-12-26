// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification suite for pure-Goose streaming TOML 1.0 subset parser and 1:1 JSON bridge.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import toml from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

fn test_toml_scalars_and_strings(t: lit::T&) {
    t.run("Basic, literal, multiline strings, unicode escapes, ints, floats, bools") { sub =>
        var src: u8[>..] = [];
        src.append("# Leading comment\n");
        src.append("title = \"Pinion \\\"v1\\\"\\n\\t\\u00E9\\U0001F600\"\n");
        src.append("lit = 'C:\\Users\\raw\\n'\n");
        src.append("ml_basic = \"\"\"\n");
        src.append("line1\\\n");
        src.append("   line2 \"\" still inside\"\"\"\"\"\n");
        src.append("ml_lit = '''\r\n");
        src.append("raw '' quotes\r\n");
        src.append("end'''\n");
        src.append("dec_pos = +1_000_000\n");
        src.append("dec_neg = -9223372036854775808\n");
        src.append("dec_max = 9223372036854775807\n");
        src.append("hex_v = 0xdead_beef\n");
        src.append("oct_v = 0o755\n");
        src.append("bin_v = 0b1010_0101\n");
        src.append("flt_a = 3.14_15\n");
        src.append("flt_b = -1e-5\n");
        src.append("flt_c = +6.022E+23\n");
        src.append("b_true = true\n");
        src.append("b_false = false\n");

        var doc = toml::Doc { .. };
        let lim = toml::Limits { .. };
        let err = toml::parse(doc, src[..], lim);
        sub.assert_eq(err, toml::Error.Ok, "valid scalars parse");
        sub.assert_eq(doc.valid, true, "doc valid");

        let title, ok_t = toml::get_str(doc, 0, "title");
        sub.assert_eq(ok_t, true, "title found");
        sub.assert_eq(
            title == "Pinion \"v1\"\n\t\xC3\xA9\xF0\x9F\x98\x80",
            true,
            "basic escapes + UTF-8",
        );

        let lit_s, ok_l = toml::get_str(doc, 0, "lit");
        sub.assert_eq(ok_l && lit_s == "C:\\Users\\raw\\n", true, "literal string raw");

        let mlb, ok_mlb = toml::get_str(doc, 0, "ml_basic");
        sub.assert_eq(ok_mlb, true, "ml_basic found");
        sub.assert_eq(
            mlb == "line1line2 \"\" still inside\"\"",
            true,
            "multiline basic trim + 5 quotes",
        );

        let mll, ok_mll = toml::get_str(doc, 0, "ml_lit");
        sub.assert_eq(ok_mll, true, "ml_lit found");
        sub.assert_eq(mll == "raw '' quotes\nend", true, "multiline literal normalizes CRLF to LF");

        let v_pos, ok_pos = toml::get_i64(doc, 0, "dec_pos");
        sub.assert_eq(ok_pos && v_pos == 1000000, true, "dec_pos");
        let v_neg, ok_neg = toml::get_i64(doc, 0, "dec_neg");
        sub.assert_eq(ok_neg && v_neg == -9223372036854775807 - 1, true, "i64::MIN");
        let v_max, ok_max = toml::get_i64(doc, 0, "dec_max");
        sub.assert_eq(ok_max && v_max == 9223372036854775807, true, "i64::MAX");
        let v_hex, ok_hex = toml::get_i64(doc, 0, "hex_v");
        sub.assert_eq(ok_hex && v_hex == 0xdeadbeef, true, "hex_v");
        let v_oct, ok_oct = toml::get_i64(doc, 0, "oct_v");
        sub.assert_eq(ok_oct && v_oct == 493, true, "oct_v");
        let v_bin, ok_bin = toml::get_i64(doc, 0, "bin_v");
        sub.assert_eq(ok_bin && v_bin == 165, true, "bin_v");

        let fa, ok_fa = toml::get_f64(doc, 0, "flt_a");
        sub.assert_eq(ok_fa && fa > 3.1414 && fa < 3.1416, true, "flt_a");
        let fb, ok_fb = toml::get_f64(doc, 0, "flt_b");
        sub.assert_eq(ok_fb && fb < -9e-6 && fb > -1.1e-5, true, "flt_b");
        let fc, ok_fc = toml::get_f64(doc, 0, "flt_c");
        sub.assert_eq(ok_fc && fc > 6.0e23, true, "flt_c");

        let bt, ok_bt = toml::get_bool(doc, 0, "b_true");
        sub.assert_eq(ok_bt && bt == true, true, "b_true");
        let bf, ok_bf = toml::get_bool(doc, 0, "b_false");
        sub.assert_eq(ok_bf && bf == false, true, "b_false");
    };
}

fn test_toml_tables_arrays_and_inline(t: lit::T&) {
    t.run("Nested tables, dotted keys, arrays of tables, depth-8 inline tables") { sub =>
        var src: u8[>..] = [];
        src.append("[a.b]\n");
        src.append("x = 1\n");
        src.append("[a]\n");
        src.append("y = 2\n");
        src.append("opts = [\n");
        src.append("  { value = \"auto\", label = \"Follow Anser\" }, # trailing comment\n");
        src.append("  { value = \"dark\", nested = { k.m = 7 } },\n");
        src.append("]\n");
        src.append("[[items]]\n");
        src.append("name = \"first\"\n");
        src.append("tags = [\"a\", \"b\",]\n");
        src.append("[[items]]\n");
        src.append("name = \"second\"\n");
        src.append("[items.meta]\n");
        src.append("count = 42\n");
        src.append("[deep]\n");
        src.append("d = [[[[[[[1]]]]]]]\n");

        var doc = toml::Doc { .. };
        let err = toml::parse(doc, src[..], toml::Limits { .. });
        sub.assert_eq(err, toml::Error.Ok, "complex tables and depth-8 arrays parse");

        let a_nid, ok_a = toml::get_table(doc, 0, "a");
        sub.assert_eq(ok_a, true, "table a exists");
        let ay, ok_ay = toml::get_i64(doc, a_nid, "y");
        sub.assert_eq(ok_ay && ay == 2, true, "a.y == 2");
        let ab_nid, ok_ab = toml::get_table(doc, a_nid, "b");
        sub.assert_eq(ok_ab, true, "table a.b exists");
        let abx, ok_abx = toml::get_i64(doc, ab_nid, "x");
        sub.assert_eq(ok_abx && abx == 1, true, "a.b.x == 1");

        let items_nid, ok_items = toml::get_array(doc, 0, "items");
        sub.assert_eq(ok_items, true, "items array exists");
        var children: u32[>..] = [];
        toml::iter_children(doc, items_nid, children);
        sub.assert_eq(children.len, 2, "2 array-of-table elements");

        let n0, ok_n0 = toml::get_str(doc, children[0], "name");
        sub.assert_eq(ok_n0 && n0 == "first", true, "items[0].name");
        let n1, ok_n1 = toml::get_str(doc, children[1], "name");
        sub.assert_eq(ok_n1 && n1 == "second", true, "items[1].name");
        let meta_nid, ok_meta = toml::get_table(doc, children[1], "meta");
        sub.assert_eq(ok_meta, true, "items[1].meta exists");
        let cnt, ok_cnt = toml::get_i64(doc, meta_nid, "count");
        sub.assert_eq(ok_cnt && cnt == 42, true, "items[1].meta.count == 42");
    };
}

fn test_toml_fail_closed_rejections(t: lit::T&) {
    t.run("Rejects depth 9, dup keys, immutability violations, surrogates, datetimes, inf/nan") { sub =>
        var doc = toml::Doc { .. };
        let lim = toml::Limits { .. };

        sub.assert_eq(
            toml::parse(doc, "a = [[[[[[[[[1]]]]]]]]]\n", lim),
            toml::Error.DepthLimitExceeded,
            "depth 9 array rejected",
        );
        sub.assert_eq(doc.valid, false, "rolled back invalid doc");
        sub.assert_eq(doc.nodes.len, 0, "nodes cleared on rollback");

        sub.assert_eq(
            toml::parse(doc, "a = {b={c={d={e={f={g={h={i=1}}}}}}}}\n", lim),
            toml::Error.DepthLimitExceeded,
            "depth 9 inline table rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "k = 1\nk = 2\n", lim),
            toml::Error.DuplicateKey,
            "duplicate key rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "[a]\nx = 1\n[a]\ny = 2\n", lim),
            toml::Error.TableRedefined,
            "explicit table reopen rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "a.b = 1\n[a]\nc = 2\n", lim),
            toml::Error.TableRedefined,
            "dotted-sealed table header reopen rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "[a.b]\nx = 1\n[a]\nb.y = 2\n", lim),
            toml::Error.TableImmutable,
            "explicit subtable dotted reopen rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "a = { b = 1 }\na.c = 2\n", lim),
            toml::Error.TableImmutable,
            "inline table dotted mutation rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "s = \"\\uD800\"\n", lim),
            toml::Error.InvalidUnicodeScalar,
            "UTF-16 surrogate rejected",
        );
        sub.assert_eq(
            toml::parse(doc, "s = \"\\U00110000\"\n", lim),
            toml::Error.InvalidUnicodeScalar,
            "out-of-range scalar rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "d = 2026-12-26\n", lim),
            toml::Error.UnsupportedDatetime,
            "local date rejected",
        );
        sub.assert_eq(
            toml::parse(doc, "d = 2026-12-26T10:00:00Z\n", lim),
            toml::Error.UnsupportedDatetime,
            "offset datetime rejected",
        );
        sub.assert_eq(
            toml::parse(doc, "t = 12:30:00\n", lim),
            toml::Error.UnsupportedDatetime,
            "local time rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "x = inf\n", lim),
            toml::Error.UnsupportedFloatSpecial,
            "inf rejected",
        );
        sub.assert_eq(
            toml::parse(doc, "x = -nan\n", lim),
            toml::Error.UnsupportedFloatSpecial,
            "-nan rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "\xEF\xBB\xBFa = 1\n", lim),
            toml::Error.InvalidUtf8,
            "UTF-8 BOM rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "a = \"hi\x07\"\n", lim),
            toml::Error.ControlChar,
            "control byte rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "a = { b = 1, }\n", lim),
            toml::Error.SyntaxError,
            "inline table trailing comma rejected",
        );

        sub.assert_eq(
            toml::parse(doc, "n = 9223372036854775808\n", lim),
            toml::Error.NumberOverflow,
            "i64 positive overflow rejected",
        );
    };
}

fn test_toml_json_bridge_equivalence(t: lit::T&) {
    t.run("1:1 canonical JSON roundtrip, duplicate JSON key and null rejections") { sub =>
        var toml_src: u8[>..] = [];
        toml_src.append("[package]\n");
        toml_src.append("schema = 1\n");
        toml_src.append("name = \"Demo\"\n");
        toml_src.append("flag = true\n");
        toml_src.append("ratio = 1.5\n");
        toml_src.append("[[items]]\n");
        toml_src.append("id = \"a\"\n");
        toml_src.append("nums = [1, 2, 3]\n");

        var d1 = toml::Doc { .. };
        var d2 = toml::Doc { .. };
        let lim = toml::Limits { .. };
        sub.assert_eq(toml::parse(d1, toml_src[..], lim), toml::Error.Ok, "toml_parse ok");

        var j1: u8[>..] = [];
        sub.assert_eq(
            toml::to_canonical_json(d1, j1),
            toml::Error.Ok,
            "canonical json 1 ok",
        );
        sub.assert_eq(
            toml::parse_json(d2, j1[..], lim),
            toml::Error.Ok,
            "json_to_toml_doc ok",
        );

        var j2: u8[>..] = [];
        sub.assert_eq(
            toml::to_canonical_json(d2, j2),
            toml::Error.Ok,
            "canonical json 2 ok",
        );
        sub.assert_eq(j1[..] == j2[..], true, "TOML -> JSON -> TomlDoc -> JSON byte-identical");

        // Surrogate pair in JSON string unescapes cleanly.
        sub.assert_eq(
            toml::parse_json(d2, "{\"emoji\": \"\\uD83D\\uDE00\"}", lim),
            toml::Error.Ok,
            "JSON surrogate pair decoded",
        );
        let emo, ok_emo = toml::get_str(d2, 0, "emoji");
        sub.assert_eq(ok_emo && emo == "\xF0\x9F\x98\x80", true, "emoji matches UTF-8");

        let cid, ok_c = toml::get_child(d2, 0, "emoji");
        sub.assert_eq(ok_c && cid != toml::NODE_NONE, true, "get_child returns valid node id");
        sub.assert_eq(toml::node_key(d2, cid) == "emoji", true, "node_key matches");
        let nstr, ok_ns = toml::node_str(d2, cid);
        sub.assert_eq(ok_ns && nstr == "\xF0\x9F\x98\x80", true, "node_str matches");
        sub.assert_eq(toml::error_name(toml::Error.Ok) == "Ok", true, "error_name works");

        sub.assert_eq(
            toml::parse_json(d2, "{\"a\": null}", lim),
            toml::Error.NullNotAllowed,
            "JSON null rejected",
        );

        sub.assert_eq(
            toml::parse_json(d2, "{\"a\": 1, \"a\": 2}", lim),
            toml::Error.DuplicateKey,
            "duplicate JSON key rejected",
        );

        sub.assert_eq(
            toml::parse_json(d2, "{\"a\":[[[[[[[[1]]]]]]]]}", lim),
            toml::Error.DepthLimitExceeded,
            "depth 9 JSON rejected",
        );
    };
}

fn main() {
    var runner = lit::new_runner("goose-toml TOML 1.0 & JSON Bridge Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. TOML Scalars and Strings", test_toml_scalars_and_strings);
    lit::run_case(runner, "2. Tables, Arrays, and Inline Tables", test_toml_tables_arrays_and_inline);
    lit::run_case(runner, "3. Fail-Closed TOML Rejections", test_toml_fail_closed_rejections);
    lit::run_case(runner, "4. TOML <-> JSON 1:1 Equivalence", test_toml_json_bridge_equivalence);
    let ok = lit::finish(runner);
    assert(ok);
}
