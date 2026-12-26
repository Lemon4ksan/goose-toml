// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Self-contained RFC 8259 JSON cursor and 1:1 `json_to_toml_doc` bridge enforcing identical `TomlLimits`.
namespace toml;

import std;

import .types;
import .lex;

checkfree inline fn jb_is_ws(c: u8) -> bool {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

checkfree fn jb_skip_ws(src: const u8[:], pos: i64&) {
    var p = pos;
    guard p >= 0 else { return; }
    while p < src.len && jb_is_ws(src[p]) {
        p = p + 1;
    }
    pos = p;
}

checkfree fn jb_consume_byte(src: const u8[:], pos: i64&, expected: u8) -> bool {
    jb_skip_ws(src, pos);
    let p = pos;
    guard p >= 0 && p < src.len && src[p] == expected else { return false; }
    pos = p + 1;
    return true;
}

checkfree fn jb_parse_hex4(src: const u8[:], pos: i64) -> u32, bool {
    guard pos >= 0 && pos <= src.len - 4 else { return 0, false; }
    let s = src[pos..pos + 4];
    guard s.len == 4 else { return 0, false; }
    let d0, ok0 = hex_nibble(s[0]);
    let d1, ok1 = hex_nibble(s[1]);
    let d2, ok2 = hex_nibble(s[2]);
    let d3, ok3 = hex_nibble(s[3]);
    guard ok0 && ok1 && ok2 && ok3 else { return 0, false; }
    return ((d0 as u32) << 12) | ((d1 as u32) << 8) | ((d2 as u32) << 4) | d3, true;
}

checkfree fn jb_decode_unicode_escape(src: const u8[:], pos: i64&) -> u32, TomlError {
    let p = pos;
    let hi, ok_hi = jb_parse_hex4(src, p);
    guard ok_hi else { return 0, TomlError.InvalidEscape; }
    let next_p = p + 4;
    if hi >= 0xD800 && hi <= 0xDBFF {
        guard next_p >= 0 && next_p <= src.len - 6 else {
            return 0, TomlError.InvalidUnicodeScalar;
        }
        let pair = src[next_p..next_p + 2];
        guard pair.len == 2 && pair[0] == '\\' && pair[1] == 'u' else {
            return 0, TomlError.InvalidUnicodeScalar;
        }
        let lo, ok_lo = jb_parse_hex4(src, next_p + 2);
        guard ok_lo && lo >= 0xDC00 && lo <= 0xDFFF else {
            return 0, TomlError.InvalidUnicodeScalar;
        }
        pos = next_p + 6;
        let cp = 0x10000 + (((hi - 0xD800) << 10) | (lo - 0xDC00));
        return cp, TomlError.Ok;
    }
    guard hi < 0xDC00 || hi > 0xDFFF else { return 0, TomlError.InvalidUnicodeScalar; }
    pos = next_p;
    return hi, TomlError.Ok;
}

checkfree fn jb_decode_escape(src: const u8[:], pos: i64&, out: u8[>..]&) -> TomlError {
    let p = pos;
    guard p >= 0 && p < src.len else { return TomlError.UnterminatedString; }
    let esc = src[p];
    pos = p + 1;
    match esc {
        '"' => { out.push('"'); return TomlError.Ok; },
        '\\' => { out.push('\\'); return TomlError.Ok; },
        '/' => { out.push('/'); return TomlError.Ok; },
        'b' => { out.push(0x08); return TomlError.Ok; },
        'f' => { out.push(0x0C); return TomlError.Ok; },
        'n' => { out.push('\n'); return TomlError.Ok; },
        'r' => { out.push('\r'); return TomlError.Ok; },
        't' => { out.push('\t'); return TomlError.Ok; },
        'u' => {
            let cp, err = jb_decode_unicode_escape(src, pos);
            guard err == TomlError.Ok else { return err; }
            push_utf8_cp(out, cp);
            return TomlError.Ok;
        },
        _ => { return TomlError.InvalidEscape; },
    }
}

checkfree fn jb_parse_string(
    src:     const u8[:],
    pos:     i64&,
    max_len: u64,
    out:     u8[>..]&,
) -> TomlError {
    let saved_pos = pos;
    let saved_out = out.len;
    var committed = false;
    defer if !committed {
        pos = saved_pos;
        while out.len > saved_out { out.pop(); }
    };

    jb_skip_ws(src, pos);
    let q0 = pos;
    guard q0 >= 0 && q0 < src.len && src[q0] == '"' else { return TomlError.SyntaxError; }
    pos = q0 + 1;

    loop {
        let p = pos;
        guard p >= 0 && p < src.len else { break; }
        let c = src[p];
        if c == '"' {
            pos = p + 1;
            committed = true;
            return TomlError.Ok;
        }
        guard c >= 0x20 else { return TomlError.ControlChar; }
        if c == '\\' {
            pos = p + 1;
            let err = jb_decode_escape(src, pos, out);
            guard err == TomlError.Ok else { return err; }
        } else {
            out.push(c);
            pos = p + 1;
        }
        guard ((out.len - saved_out) as u64) <= max_len else {
            return TomlError.StringLimitExceeded;
        }
    }
    return TomlError.UnterminatedString;
}

checkfree fn jb_parse_u64_dec(s: const u8[:]) -> u64, bool {
    guard s.len > 0 && s.len <= 20 else { return 0, false; }
    var acc: u64 = 0;
    let max_div10: u64 = 1844674407370955161;
    for c in s {
        guard c >= '0' && c <= '9' else { return 0, false; }
        let d = (c - '0') as u64;
        guard acc < max_div10 || (acc == max_div10 && d <= 5) else { return 0, false; }
        acc = acc * 10 + d;
    }
    return acc, true;
}

checkfree fn jb_parse_i64(src: const u8[:], pos: i64&) -> i64, TomlError {
    let saved = pos;
    jb_skip_ws(src, pos);
    var p = pos;
    guard p >= 0 && p < src.len else {
        pos = saved;
        return 0, TomlError.InvalidNumber;
    }
    var neg = false;
    if src[p] == '-' {
        neg = true;
        p = p + 1;
    }
    guard p < src.len && src[p] >= '0' && src[p] <= '9' else {
        pos = saved;
        return 0, TomlError.InvalidNumber;
    }
    let start = p;
    if src[p] == '0' {
        p = p + 1;
        if p < src.len && src[p] >= '0' && src[p] <= '9' {
            pos = saved;
            return 0, TomlError.InvalidNumber;
        }
    } else {
        while p < src.len && src[p] >= '0' && src[p] <= '9' {
            p = p + 1;
        }
    }
    guard start <= p && p <= src.len else {
        pos = saved;
        return 0, TomlError.InvalidNumber;
    }
    let mag, ok = jb_parse_u64_dec(src[start..p]);
    guard ok else {
        pos = saved;
        return 0, TomlError.NumberOverflow;
    }
    let max_pos: u64 = 9223372036854775807;
    let max_neg: u64 = 9223372036854775808;
    pos = p;
    if neg {
        if mag == max_neg {
            return -9223372036854775807 - 1, TomlError.Ok;
        }
        guard mag <= max_pos else {
            pos = saved;
            return 0, TomlError.NumberOverflow;
        }
        return -(mag as! i64), TomlError.Ok;
    }
    guard mag <= max_pos else {
        pos = saved;
        return 0, TomlError.NumberOverflow;
    }
    return mag as! i64, TomlError.Ok;
}

checkfree fn jb_scan_number_span(src: const u8[:], pos: i64&) -> StrSpan, bool, TomlError {
    let saved = pos;
    jb_skip_ws(src, pos);
    var p = pos;
    guard p >= 0 && p < src.len else {
        pos = saved;
        return StrSpan { .. }, false, TomlError.InvalidNumber;
    }
    let start = p;
    if src[p] == '-' { p = p + 1; }
    guard p < src.len && src[p] >= '0' && src[p] <= '9' else {
        pos = saved;
        return StrSpan { .. }, false, TomlError.InvalidNumber;
    }
    if src[p] == '0' {
        p = p + 1;
        if p < src.len && src[p] >= '0' && src[p] <= '9' {
            pos = saved;
            return StrSpan { .. }, false, TomlError.InvalidNumber;
        }
    } else {
        while p < src.len && src[p] >= '0' && src[p] <= '9' {
            p = p + 1;
        }
    }
    var is_float = false;
    if p < src.len && src[p] == '.' {
        is_float = true;
        p = p + 1;
        guard p < src.len && src[p] >= '0' && src[p] <= '9' else {
            pos = saved;
            return StrSpan { .. }, false, TomlError.InvalidNumber;
        }
        while p < src.len && src[p] >= '0' && src[p] <= '9' {
            p = p + 1;
        }
    }
    if p < src.len && (src[p] == 'e' || src[p] == 'E') {
        is_float = true;
        p = p + 1;
        if p < src.len && (src[p] == '+' || src[p] == '-') { p = p + 1; }
        guard p < src.len && src[p] >= '0' && src[p] <= '9' else {
            pos = saved;
            return StrSpan { .. }, false, TomlError.InvalidNumber;
        }
        while p < src.len && src[p] >= '0' && src[p] <= '9' {
            p = p + 1;
        }
    }
    guard (start as u64) <= 0xFFFFFFFF && ((p - start) as u64) <= 0xFFFFFFFF else {
        pos = saved;
        return StrSpan { .. }, false, TomlError.StringLimitExceeded;
    }
    pos = p;
    return StrSpan { off: start as! u32, len: (p - start) as! u32 }, is_float, TomlError.Ok;
}

fn jb_parse_value(
    doc:         TomlDoc&,
    src:         const u8[:],
    pos:         i64&,
    parent_nid:  u32,
    has_key:     bool,
    key_slice:   const u8[:],
    cur_depth:   i64,
    limits:      TomlLimits,
    str_scratch: u8[>..]&,
) -> u32, bool, TomlError {
    jb_skip_ws(src, pos);
    let p = pos;
    guard p >= 0 && p < src.len else { return TOML_NODE_NONE, false, TomlError.SyntaxError; }
    let c = src[p];

    if c == '{' {
        guard cur_depth < limits.max_depth else {
            return TOML_NODE_NONE, false, TomlError.DepthLimitExceeded;
        }
        pos = p + 1;
        let nd = TomlNode {
            kind:   TomlValKind.Table,
            origin: TomlTableOrigin.ExplicitHeader,
            ..
        };
        var nid: u32 = TOML_NODE_NONE;
        var err = TomlError.Ok;
        if has_key {
            nid, err = toml_add_keyed_child(doc, parent_nid, key_slice, nd, limits);
        } else {
            nid, err = toml_alloc_child(doc, parent_nid, nd, limits);
        }
        return nid, true, err;
    }

    if c == '[' {
        guard cur_depth < limits.max_depth else {
            return TOML_NODE_NONE, false, TomlError.DepthLimitExceeded;
        }
        pos = p + 1;
        let nd = TomlNode {
            kind:   TomlValKind.Array,
            origin: TomlTableOrigin.None,
            ..
        };
        var nid: u32 = TOML_NODE_NONE;
        var err = TomlError.Ok;
        if has_key {
            nid, err = toml_add_keyed_child(doc, parent_nid, key_slice, nd, limits);
        } else {
            nid, err = toml_alloc_child(doc, parent_nid, nd, limits);
        }
        return nid, false, err;
    }

    if c == '"' {
        str_scratch.clear();
        let rem: u64 = if (doc.str_buf.len as u64) <= limits.max_str_bytes {
            limits.max_str_bytes - (doc.str_buf.len as u64)
        } else {
            0
        };
        let serr = jb_parse_string(src, pos, rem, str_scratch);
        guard serr == TomlError.Ok else { return TOML_NODE_NONE, false, serr; }
        let sp, ierr = toml_intern_bytes(doc, str_scratch[..], limits);
        guard ierr == TomlError.Ok else { return TOML_NODE_NONE, false, ierr; }
        let nd = TomlNode {
            kind:    TomlValKind.String,
            str_off: sp.off,
            str_len: sp.len,
            ..
        };
        var aerr = TomlError.Ok;
        if has_key {
            let _, e1 = toml_add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = toml_alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return TOML_NODE_NONE, false, aerr;
    }

    if c == 't' && p <= src.len - 4 && src[p..p + 4] == "true" {
        pos = p + 4;
        let nd = TomlNode { kind: TomlValKind.Bool, bool_val: true, .. };
        var aerr = TomlError.Ok;
        if has_key {
            let _, e1 = toml_add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = toml_alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return TOML_NODE_NONE, false, aerr;
    }

    if c == 'f' && p <= src.len - 5 && src[p..p + 5] == "false" {
        pos = p + 5;
        let nd = TomlNode { kind: TomlValKind.Bool, bool_val: false, .. };
        var aerr = TomlError.Ok;
        if has_key {
            let _, e1 = toml_add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = toml_alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return TOML_NODE_NONE, false, aerr;
    }

    if c == 'n' && p <= src.len - 4 && src[p..p + 4] == "null" {
        pos = p + 4;
        return TOML_NODE_NONE, false, TomlError.NullNotAllowed;
    }

    if c == '-' || (c >= '0' && c <= '9') {
        let num_start = pos;
        let span, is_flt, serr = jb_scan_number_span(src, pos);
        guard serr == TomlError.Ok else { return TOML_NODE_NONE, false, serr; }
        var nd = TomlNode { .. };
        if is_flt {
            let raw = span_slice(src, span);
            let fv, ok = parse_flt(raw);
            guard ok else { return TOML_NODE_NONE, false, TomlError.InvalidNumber; }
            guard fv == fv && (fv - fv) == 0.0 else {
                return TOML_NODE_NONE, false, TomlError.NumberOverflow;
            }
            nd.kind = TomlValKind.Float;
            nd.flt_val = fv;
        } else {
            var ipos = num_start;
            let iv, ierr = jb_parse_i64(src, ipos);
            guard ierr == TomlError.Ok else { return TOML_NODE_NONE, false, ierr; }
            nd.kind = TomlValKind.Int;
            nd.int_val = iv;
        }
        var aerr = TomlError.Ok;
        if has_key {
            let _, e1 = toml_add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = toml_alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return TOML_NODE_NONE, false, aerr;
    }

    return TOML_NODE_NONE, false, TomlError.SyntaxError;
}

// Parses an RFC 8259 JSON object into the exact same flat SoA `TomlDoc` under identical `TomlLimits`,
// rejecting duplicate keys and explicit `null` values fail-closed.
fn json_to_toml_doc(doc: TomlDoc&, src: const u8[:], limits: TomlLimits) -> TomlError {
    toml_doc_reset(doc, limits);
    var committed = false;
    defer if !committed {
        toml_clear_preserving_err(doc);
    };

    guard (src.len as u64) <= limits.max_input_bytes else {
        return toml_set_err(doc, TomlError.InputTooLarge, 1, 1);
    }

    var vline: u32 = 1;
    var vcol:  u32 = 1;
    let verr = toml_validate_utf8_and_controls(src, vline, vcol);
    guard verr == TomlError.Ok else {
        return toml_set_err(doc, verr, vline, vcol);
    }

    var pos: i64 = 0;
    guard jb_consume_byte(src, pos, '{') else {
        return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
    }

    var frames: TomlParseFrame[..9] = [];
    frames.push(TomlParseFrame {
        container_nid: 0,
        is_inline_tbl: true,
        expect_sep:    false,
    });
    var key_buf:     u8[>..] = [];
    var str_scratch: u8[>..] = [];

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else {
            return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
        }
        let fr = frames[top];
        jb_skip_ws(src, pos);
        let p = pos;
        guard p >= 0 && p < src.len else {
            return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
        }
        let ch = src[p];

        if fr.is_inline_tbl {
            if ch == '}' {
                pos = p + 1;
                frames.pop();
                if frames.len > 0 {
                    let pt = frames.len - 1;
                    if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
                }
                continue;
            }
            if fr.expect_sep {
                guard ch == ',' else {
                    return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
                }
                pos = p + 1;
                jb_skip_ws(src, pos);
                let np = pos;
                guard np >= 0 && np < src.len && src[np] != '}' else {
                    return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
                }
                frames[top].expect_sep = false;
            }

            key_buf.clear();
            let kerr = jb_parse_string(src, pos, limits.max_key_len, key_buf);
            guard kerr == TomlError.Ok else {
                let mapped = if kerr == TomlError.StringLimitExceeded {
                    TomlError.KeyLimitExceeded
                } else {
                    kerr
                };
                return toml_set_err(doc, mapped, 1, 1);
            }
            guard jb_consume_byte(src, pos, ':') else {
                return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
            }

            let child_depth = frames.len - 1;
            let open_nid, is_obj, verr2 = jb_parse_value(
                doc, src, pos, fr.container_nid, true, key_buf[..], child_depth, limits,
                str_scratch,
            );
            guard verr2 == TomlError.Ok else {
                return toml_set_err(doc, verr2, 1, 1);
            }
            if open_nid != TOML_NODE_NONE {
                guard frames.len <= TOML_MAX_DEPTH else {
                    return toml_set_err(doc, TomlError.DepthLimitExceeded, 1, 1);
                }
                frames.push(TomlParseFrame {
                    container_nid: open_nid,
                    is_inline_tbl: is_obj,
                    expect_sep:    false,
                });
            } else {
                frames[top].expect_sep = true;
            }
            continue;
        }

        if ch == ']' {
            pos = p + 1;
            frames.pop();
            if frames.len > 0 {
                let pt = frames.len - 1;
                if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
            }
            continue;
        }
        if fr.expect_sep {
            guard ch == ',' else {
                return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
            }
            pos = p + 1;
            jb_skip_ws(src, pos);
            let nap = pos;
            guard nap >= 0 && nap < src.len && src[nap] != ']' else {
                return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
            }
            frames[top].expect_sep = false;
        }

        let child_depth = frames.len - 1;
        let elem_nid, is_obj, eerr = jb_parse_value(
            doc, src, pos, fr.container_nid, false, "", child_depth, limits, str_scratch,
        );
        guard eerr == TomlError.Ok else {
            return toml_set_err(doc, eerr, 1, 1);
        }
        if elem_nid != TOML_NODE_NONE {
            guard frames.len <= TOML_MAX_DEPTH else {
                return toml_set_err(doc, TomlError.DepthLimitExceeded, 1, 1);
            }
            frames.push(TomlParseFrame {
                container_nid: elem_nid,
                is_inline_tbl: is_obj,
                expect_sep:    false,
            });
        } else {
            frames[top].expect_sep = true;
        }
    }

    jb_skip_ws(src, pos);
    guard pos == src.len else {
        return toml_set_err(doc, TomlError.SyntaxError, 1, 1);
    }

    doc.valid = true;
    committed = true;
    return TomlError.Ok;
}
