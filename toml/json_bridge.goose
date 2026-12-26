// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Self-contained RFC 8259 JSON cursor and 1:1 `parse_json` bridge enforcing identical `Limits`.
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

checkfree fn jb_decode_unicode_escape(src: const u8[:], pos: i64&) -> u32, Error {
    let p = pos;
    let hi, ok_hi = jb_parse_hex4(src, p);
    guard ok_hi else { return 0, Error.InvalidEscape; }
    let next_p = p + 4;
    if hi >= 0xD800 && hi <= 0xDBFF {
        guard next_p >= 0 && next_p <= src.len - 6 else {
            return 0, Error.InvalidUnicodeScalar;
        }
        let pair = src[next_p..next_p + 2];
        guard pair.len == 2 && pair[0] == '\\' && pair[1] == 'u' else {
            return 0, Error.InvalidUnicodeScalar;
        }
        let lo, ok_lo = jb_parse_hex4(src, next_p + 2);
        guard ok_lo && lo >= 0xDC00 && lo <= 0xDFFF else {
            return 0, Error.InvalidUnicodeScalar;
        }
        pos = next_p + 6;
        let cp = 0x10000 + (((hi - 0xD800) << 10) | (lo - 0xDC00));
        return cp, Error.Ok;
    }
    guard hi < 0xDC00 || hi > 0xDFFF else { return 0, Error.InvalidUnicodeScalar; }
    pos = next_p;
    return hi, Error.Ok;
}

checkfree fn jb_decode_escape(src: const u8[:], pos: i64&, out: u8[>..]&) -> Error {
    let p = pos;
    guard p >= 0 && p < src.len else { return Error.UnterminatedString; }
    let esc = src[p];
    pos = p + 1;
    match esc {
        '"' => { out.push('"'); return Error.Ok; },
        '\\' => { out.push('\\'); return Error.Ok; },
        '/' => { out.push('/'); return Error.Ok; },
        'b' => { out.push(0x08); return Error.Ok; },
        'f' => { out.push(0x0C); return Error.Ok; },
        'n' => { out.push('\n'); return Error.Ok; },
        'r' => { out.push('\r'); return Error.Ok; },
        't' => { out.push('\t'); return Error.Ok; },
        'u' => {
            let cp, err = jb_decode_unicode_escape(src, pos);
            guard err == Error.Ok else { return err; }
            push_utf8_cp(out, cp);
            return Error.Ok;
        },
        _ => { return Error.InvalidEscape; },
    }
}

checkfree fn jb_parse_string(
    src:     const u8[:],
    pos:     i64&,
    max_len: u64,
    out:     u8[>..]&,
) -> Error {
    let saved_pos = pos;
    let saved_out = out.len;
    var committed = false;
    defer if !committed {
        pos = saved_pos;
        while out.len > saved_out { out.pop(); }
    };

    jb_skip_ws(src, pos);
    let q0 = pos;
    guard q0 >= 0 && q0 < src.len && src[q0] == '"' else { return Error.SyntaxError; }
    pos = q0 + 1;

    loop {
        let p = pos;
        guard p >= 0 && p < src.len else { break; }
        let c = src[p];
        if c == '"' {
            pos = p + 1;
            committed = true;
            return Error.Ok;
        }
        guard c >= 0x20 else { return Error.ControlChar; }
        if c == '\\' {
            pos = p + 1;
            let err = jb_decode_escape(src, pos, out);
            guard err == Error.Ok else { return err; }
        } else {
            out.push(c);
            pos = p + 1;
        }
        guard ((out.len - saved_out) as u64) <= max_len else {
            return Error.StringLimitExceeded;
        }
    }
    return Error.UnterminatedString;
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

checkfree fn jb_parse_i64(src: const u8[:], pos: i64&) -> i64, Error {
    let saved = pos;
    jb_skip_ws(src, pos);
    var p = pos;
    guard p >= 0 && p < src.len else {
        pos = saved;
        return 0, Error.InvalidNumber;
    }
    var neg = false;
    if src[p] == '-' {
        neg = true;
        p = p + 1;
    }
    guard p < src.len && src[p] >= '0' && src[p] <= '9' else {
        pos = saved;
        return 0, Error.InvalidNumber;
    }
    let start = p;
    if src[p] == '0' {
        p = p + 1;
        if p < src.len && src[p] >= '0' && src[p] <= '9' {
            pos = saved;
            return 0, Error.InvalidNumber;
        }
    } else {
        while p < src.len && src[p] >= '0' && src[p] <= '9' {
            p = p + 1;
        }
    }
    guard start <= p && p <= src.len else {
        pos = saved;
        return 0, Error.InvalidNumber;
    }
    let mag, ok = jb_parse_u64_dec(src[start..p]);
    guard ok else {
        pos = saved;
        return 0, Error.NumberOverflow;
    }
    let max_pos: u64 = 9223372036854775807;
    let max_neg: u64 = 9223372036854775808;
    pos = p;
    if neg {
        if mag == max_neg {
            return -9223372036854775807 - 1, Error.Ok;
        }
        guard mag <= max_pos else {
            pos = saved;
            return 0, Error.NumberOverflow;
        }
        return -(mag as! i64), Error.Ok;
    }
    guard mag <= max_pos else {
        pos = saved;
        return 0, Error.NumberOverflow;
    }
    return mag as! i64, Error.Ok;
}

checkfree fn jb_scan_number_span(src: const u8[:], pos: i64&) -> StrSpan, bool, Error {
    let saved = pos;
    jb_skip_ws(src, pos);
    var p = pos;
    guard p >= 0 && p < src.len else {
        pos = saved;
        return StrSpan { .. }, false, Error.InvalidNumber;
    }
    let start = p;
    if src[p] == '-' { p = p + 1; }
    guard p < src.len && src[p] >= '0' && src[p] <= '9' else {
        pos = saved;
        return StrSpan { .. }, false, Error.InvalidNumber;
    }
    if src[p] == '0' {
        p = p + 1;
        if p < src.len && src[p] >= '0' && src[p] <= '9' {
            pos = saved;
            return StrSpan { .. }, false, Error.InvalidNumber;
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
            return StrSpan { .. }, false, Error.InvalidNumber;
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
            return StrSpan { .. }, false, Error.InvalidNumber;
        }
        while p < src.len && src[p] >= '0' && src[p] <= '9' {
            p = p + 1;
        }
    }
    guard (start as u64) <= 0xFFFFFFFF && ((p - start) as u64) <= 0xFFFFFFFF else {
        pos = saved;
        return StrSpan { .. }, false, Error.StringLimitExceeded;
    }
    pos = p;
    return StrSpan { off: start as! u32, len: (p - start) as! u32 }, is_float, Error.Ok;
}

fn jb_parse_value(
    doc:         Doc&,
    src:         const u8[:],
    pos:         i64&,
    parent_nid:  u32,
    has_key:     bool,
    key_slice:   const u8[:],
    cur_depth:   i64,
    limits:      Limits,
    str_scratch: u8[>..]&,
) -> u32, bool, Error {
    jb_skip_ws(src, pos);
    let p = pos;
    guard p >= 0 && p < src.len else { return NODE_NONE, false, Error.SyntaxError; }
    let c = src[p];

    if c == '{' {
        guard cur_depth < limits.max_depth else {
            return NODE_NONE, false, Error.DepthLimitExceeded;
        }
        pos = p + 1;
        let nd = Node {
            kind:   ValKind.Table,
            origin: TableOrigin.ExplicitHeader,
            ..
        };
        var nid: u32 = NODE_NONE;
        var err = Error.Ok;
        if has_key {
            nid, err = add_keyed_child(doc, parent_nid, key_slice, nd, limits);
        } else {
            nid, err = alloc_child(doc, parent_nid, nd, limits);
        }
        return nid, true, err;
    }

    if c == '[' {
        guard cur_depth < limits.max_depth else {
            return NODE_NONE, false, Error.DepthLimitExceeded;
        }
        pos = p + 1;
        let nd = Node {
            kind:   ValKind.Array,
            origin: TableOrigin.None,
            ..
        };
        var nid: u32 = NODE_NONE;
        var err = Error.Ok;
        if has_key {
            nid, err = add_keyed_child(doc, parent_nid, key_slice, nd, limits);
        } else {
            nid, err = alloc_child(doc, parent_nid, nd, limits);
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
        guard serr == Error.Ok else { return NODE_NONE, false, serr; }
        let sp, ierr = intern_bytes(doc, str_scratch[..], limits);
        guard ierr == Error.Ok else { return NODE_NONE, false, ierr; }
        let nd = Node {
            kind:    ValKind.String,
            str_off: sp.off,
            str_len: sp.len,
            ..
        };
        var aerr = Error.Ok;
        if has_key {
            let _, e1 = add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return NODE_NONE, false, aerr;
    }

    if c == 't' && p <= src.len - 4 && src[p..p + 4] == "true" {
        pos = p + 4;
        let nd = Node { kind: ValKind.Bool, bool_val: true, .. };
        var aerr = Error.Ok;
        if has_key {
            let _, e1 = add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return NODE_NONE, false, aerr;
    }

    if c == 'f' && p <= src.len - 5 && src[p..p + 5] == "false" {
        pos = p + 5;
        let nd = Node { kind: ValKind.Bool, bool_val: false, .. };
        var aerr = Error.Ok;
        if has_key {
            let _, e1 = add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return NODE_NONE, false, aerr;
    }

    if c == 'n' && p <= src.len - 4 && src[p..p + 4] == "null" {
        pos = p + 4;
        return NODE_NONE, false, Error.NullNotAllowed;
    }

    if c == '-' || (c >= '0' && c <= '9') {
        let num_start = pos;
        let span, is_flt, serr = jb_scan_number_span(src, pos);
        guard serr == Error.Ok else { return NODE_NONE, false, serr; }
        var nd = Node { .. };
        if is_flt {
            let raw = span_slice(src, span);
            let fv, ok = parse_flt(raw);
            guard ok else { return NODE_NONE, false, Error.InvalidNumber; }
            guard fv == fv && (fv - fv) == 0.0 else {
                return NODE_NONE, false, Error.NumberOverflow;
            }
            nd.kind = ValKind.Float;
            nd.flt_val = fv;
        } else {
            var ipos = num_start;
            let iv, ierr = jb_parse_i64(src, ipos);
            guard ierr == Error.Ok else { return NODE_NONE, false, ierr; }
            nd.kind = ValKind.Int;
            nd.int_val = iv;
        }
        var aerr = Error.Ok;
        if has_key {
            let _, e1 = add_keyed_child(doc, parent_nid, key_slice, nd, limits);
            aerr = e1;
        } else {
            let _, e2 = alloc_child(doc, parent_nid, nd, limits);
            aerr = e2;
        }
        return NODE_NONE, false, aerr;
    }

    return NODE_NONE, false, Error.SyntaxError;
}

// Parses an RFC 8259 JSON object into the exact same flat SoA `Doc` under identical `Limits`,
// rejecting duplicate keys and explicit `null` values fail-closed.
fn parse_json(doc: Doc&, src: const u8[:], limits: Limits) -> Error {
    doc_reset(doc, limits);
    var committed = false;
    defer if !committed {
        clear_preserving_err(doc);
    };

    guard (src.len as u64) <= limits.max_input_bytes else {
        return set_err(doc, Error.InputTooLarge, 1, 1);
    }

    var vline: u32 = 1;
    var vcol:  u32 = 1;
    let verr = validate_utf8_and_controls(src, vline, vcol);
    guard verr == Error.Ok else {
        return set_err(doc, verr, vline, vcol);
    }

    var pos: i64 = 0;
    guard jb_consume_byte(src, pos, '{') else {
        return set_err(doc, Error.SyntaxError, 1, 1);
    }

    var frames: ParseFrame[..9] = [];
    frames.push(ParseFrame {
        container_nid: 0,
        is_inline_tbl: true,
        expect_sep:    false,
    });
    var key_buf:     u8[>..] = [];
    var str_scratch: u8[>..] = [];

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else {
            return set_err(doc, Error.SyntaxError, 1, 1);
        }
        let fr = frames[top];
        jb_skip_ws(src, pos);
        let p = pos;
        guard p >= 0 && p < src.len else {
            return set_err(doc, Error.SyntaxError, 1, 1);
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
                    return set_err(doc, Error.SyntaxError, 1, 1);
                }
                pos = p + 1;
                jb_skip_ws(src, pos);
                let np = pos;
                guard np >= 0 && np < src.len && src[np] != '}' else {
                    return set_err(doc, Error.SyntaxError, 1, 1);
                }
                frames[top].expect_sep = false;
            }

            key_buf.clear();
            let kerr = jb_parse_string(src, pos, limits.max_key_len, key_buf);
            guard kerr == Error.Ok else {
                let mapped = if kerr == Error.StringLimitExceeded {
                    Error.KeyLimitExceeded
                } else {
                    kerr
                };
                return set_err(doc, mapped, 1, 1);
            }
            guard jb_consume_byte(src, pos, ':') else {
                return set_err(doc, Error.SyntaxError, 1, 1);
            }

            let child_depth = frames.len - 1;
            let open_nid, is_obj, verr2 = jb_parse_value(
                doc, src, pos, fr.container_nid, true, key_buf[..], child_depth, limits,
                str_scratch,
            );
            guard verr2 == Error.Ok else {
                return set_err(doc, verr2, 1, 1);
            }
            if open_nid != NODE_NONE {
                guard frames.len <= MAX_DEPTH else {
                    return set_err(doc, Error.DepthLimitExceeded, 1, 1);
                }
                frames.push(ParseFrame {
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
                return set_err(doc, Error.SyntaxError, 1, 1);
            }
            pos = p + 1;
            jb_skip_ws(src, pos);
            let nap = pos;
            guard nap >= 0 && nap < src.len && src[nap] != ']' else {
                return set_err(doc, Error.SyntaxError, 1, 1);
            }
            frames[top].expect_sep = false;
        }

        let child_depth = frames.len - 1;
        let elem_nid, is_obj, eerr = jb_parse_value(
            doc, src, pos, fr.container_nid, false, "", child_depth, limits, str_scratch,
        );
        guard eerr == Error.Ok else {
            return set_err(doc, eerr, 1, 1);
        }
        if elem_nid != NODE_NONE {
            guard frames.len <= MAX_DEPTH else {
                return set_err(doc, Error.DepthLimitExceeded, 1, 1);
            }
            frames.push(ParseFrame {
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
        return set_err(doc, Error.SyntaxError, 1, 1);
    }

    doc.valid = true;
    committed = true;
    return Error.Ok;
}
