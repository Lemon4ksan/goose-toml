// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Self-contained zero-stack RFC 8259 JSON cursor and 1:1 `parse_json` bridge enforcing `Limits`.
namespace toml;

import std;

import .types;
import .lex;

checkfree inline fn jb_is_ws(c: u8) -> bool {
    return (BYTE_CLASS[c as i64] & CLS_JSON_WS) != 0;
}

checkfree inline fn jb_skip_ws(src: const u8[:], pos: i64&) {
    let n = src.len;
    var p = pos;
    guard p >= 0 && p < n && jb_is_ws(src[p]) else { return; }
    while p < n && jb_is_ws(src[p]) {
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

checkfree fn jb_decode_escape<B>(src: const u8[:], pos: i64&, out: B&, max_end: i64) -> Error {
    let p = pos;
    guard p >= 0 && p < src.len else { return Error.UnterminatedString; }
    let esc = src[p];
    pos = p + 1;
    match esc {
        '"' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push('"'); },
        '\\' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push('\\'); },
        '/' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push('/'); },
        'b' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push(0x08); },
        'f' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push(0x0C); },
        'n' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push('\n'); },
        'r' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push('\r'); },
        't' => { guard out.len + 1 <= max_end else { return Error.StringLimitExceeded; }; out.push('\t'); },
        'u' => {
            let cp, err = jb_decode_unicode_escape(src, pos);
            guard err == Error.Ok else { return err; }
            guard out.len + 4 <= max_end else { return Error.StringLimitExceeded; }
            push_utf8_cp(out, cp);
        },
        _ => { return Error.InvalidEscape; },
    }
    return Error.Ok;
}

// 64-bit SWAR scanner finding the next `"`, `\`, or control byte `< 0x20` inside a JSON string.
checkfree fn jb_swar_find_str_stop(src: const u8[:], start: i64) -> i64 {
    let n = src.len;
    var p = start;
    guard p >= 0 else { return n; }
    while p <= n - 8 {
        let w = read_le_u64(src, p);
        let hit = swar_ascii_ctrl_mask(w) | swar_eq_mask(w, '"') | swar_eq_mask(w, '\\');
        if hit != 0 {
            return p + (ctz(hit) >> 3);
        }
        p = p + 8;
    }
    while p < n {
        if (BYTE_CLASS[src[p] as i64] & CLS_JSON_ESC) != 0 { return p; }
        p = p + 1;
    }
    return n;
}

checkfree fn jb_append_chunk<B>(
    src:       const u8[:],
    pos:       i64&,
    run_start: i64,
    stop:      i64,
    out:       B&,
    max_end:   i64,
) -> Error {
    if stop <= run_start { return Error.Ok; }
    guard run_start >= 0 && stop <= src.len else { return Error.UnterminatedString; }
    let rlen = stop - run_start;
    guard out.len + rlen <= max_end else { return Error.StringLimitExceeded; }
    out.append(src[run_start..stop]);
    pos = stop;
    return Error.Ok;
}

// Parses the body of a JSON string starting right after the opening `"` into `out`.
checkfree fn jb_parse_string_body<B>(
    src:     const u8[:],
    pos:     i64&,
    max_end: i64,
    out:     B&,
) -> Error {
    let n = src.len;
    loop {
        let run_start = pos;
        guard run_start >= 0 && run_start < n else { break; }
        let p = jb_swar_find_str_stop(src, run_start);
        let cerr = jb_append_chunk(src, pos, run_start, p, out, max_end);
        guard cerr == Error.Ok else { return cerr; }
        let cp = pos;
        guard cp >= 0 && cp < n else { break; }
        let c = src[cp];
        if c == '"' {
            pos = cp + 1;
            return Error.Ok;
        }
        guard c >= 0x20 else { return Error.ControlChar; }
        pos = cp + 1;
        let err = jb_decode_escape(src, pos, out, max_end);
        guard err == Error.Ok else { return err; }
    }
    return Error.UnterminatedString;
}

// Parses a JSON string directly into `out` (SWAR fast-path for unescaped strings, rollback on escaped error).
checkfree fn jb_parse_string<B>(
    src:     const u8[:],
    pos:     i64&,
    max_len: i64,
    out:     B&,
) -> Error {
    let n = src.len;
    jb_skip_ws(src, pos);
    let q0 = pos;
    guard q0 >= 0 && q0 < n && src[q0] == '"' else { return Error.SyntaxError; }
    let start = q0 + 1;
    let p = jb_swar_find_str_stop(src, start);
    if p >= start && p < n && src[p] == '"' {
        let slen = p - start;
        guard slen <= max_len else { return Error.StringLimitExceeded; }
        out.append(src[start..p]);
        pos = p + 1;
        return Error.Ok;
    }

    let saved_out = out.len;
    let max_end = saved_out + max_len;
    var committed = false;
    defer if !committed {
        pos = q0;
        while out.len > saved_out { out.pop(); }
    };

    pos = start;
    let berr = jb_parse_string_body(src, pos, max_end, out);
    guard berr == Error.Ok else { return berr; }
    committed = true;
    return Error.Ok;
}

checkfree fn jb_parse_i64_digits(s: const u8[:], neg: bool) -> i64, bool {
    guard s.len > 0 && s.len <= 19 else { return 0, false; }
    var neg_acc: i64 = 0;
    let min_div10:  i64 = -922337203685477580;
    let max_last_d: i64 = if neg { 8 } else { 7 };
    for c in s {
        guard c >= '0' && c <= '9' else { return 0, false; }
        let d: i64 = c - '0';
        guard neg_acc > min_div10 || (neg_acc == min_div10 && d <= max_last_d) else {
            return 0, false;
        }
        neg_acc = neg_acc * 10 - d;
    }
    return if neg { neg_acc } else { -neg_acc }, true;
}

checkfree fn jb_skip_digits(src: const u8[:], p: i64&) -> bool {
    let n = src.len;
    var i = p;
    guard i >= 0 && i < n && src[i] >= '0' && src[i] <= '9' else { return false; }
    while i < n && src[i] >= '0' && src[i] <= '9' {
        i = i + 1;
    }
    p = i;
    return true;
}

checkfree fn jb_scan_int_part(src: const u8[:], p: i64&) -> bool {
    let n = src.len;
    var i = p;
    guard i >= 0 && i < n else { return false; }
    if src[i] == '-' { i = i + 1; }
    guard i < n && src[i] >= '0' && src[i] <= '9' else { return false; }
    if src[i] == '0' {
        i = i + 1;
        guard !(i < n && src[i] >= '0' && src[i] <= '9') else { return false; }
        p = i;
        return true;
    }
    p = i;
    return jb_skip_digits(src, p);
}

checkfree fn jb_scan_frac_exp(src: const u8[:], p: i64&) -> bool, bool {
    let n = src.len;
    var i = p;
    var is_flt = false;
    if i >= 0 && i < n && src[i] == '.' {
        is_flt = true;
        i = i + 1;
        guard jb_skip_digits(src, i) else { return false, false; }
    }
    if i >= 0 && i < n && (src[i] == 'e' || src[i] == 'E') {
        is_flt = true;
        i = i + 1;
        if i >= 0 && i < n && (src[i] == '+' || src[i] == '-') { i = i + 1; }
        guard jb_skip_digits(src, i) else { return false, false; }
    }
    p = i;
    return is_flt, true;
}

checkfree fn jb_scan_number_span(src: const u8[:], pos: i64&) -> StrSpan, bool, Error {
    let saved = pos;
    jb_skip_ws(src, pos);
    let start = pos;
    var p = start;
    guard jb_scan_int_part(src, p) else {
        pos = saved;
        return StrSpan { .. }, false, Error.InvalidNumber;
    }
    let is_float, ok_fe = jb_scan_frac_exp(src, p);
    guard ok_fe else {
        pos = saved;
        return StrSpan { .. }, false, Error.InvalidNumber;
    }
    guard (start as u64) <= 0xFFFFFFFF && ((p - start) as u64) <= 0xFFFFFFFF else {
        pos = saved;
        return StrSpan { .. }, false, Error.StringLimitExceeded;
    }
    pos = p;
    return StrSpan { off: start as! u32, len: (p - start) as! u32 }, is_float, Error.Ok;
}

checkfree fn jb_attach_node(
    doc:        Doc&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    nd:         Node,
    limits:     Limits,
) -> u32, Error {
    if has_key {
        return add_keyed_child(doc, parent_nid, key_slice, nd, limits);
    }
    return alloc_child(doc, parent_nid, nd, limits);
}

checkfree fn jb_parse_i64_tok(tok: const u8[:]) -> i64, bool {
    guard tok.len > 0 else { return 0, false; }
    if tok[0] == '-' {
        return jb_parse_i64_digits(tok[1..], true);
    }
    return jb_parse_i64_digits(tok, false);
}

fn jb_parse_number_node(
    doc:        Doc&,
    src:        const u8[:],
    pos:        i64&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    limits:     Limits,
) -> Error {
    let span, is_flt, serr = jb_scan_number_span(src, pos);
    guard serr == Error.Ok else { return serr; }
    let tok = span_slice(src, span);
    var nd = Node { .. };
    if is_flt {
        let fv, ok = parse_flt(tok);
        guard ok else { return Error.InvalidNumber; }
        guard fv == fv && (fv - fv) == 0.0 else { return Error.NumberOverflow; }
        nd.kind = ValKind.Float;
        nd.flt_val = fv;
    } else {
        let iv, ok = jb_parse_i64_tok(tok);
        guard ok else { return Error.NumberOverflow; }
        nd.kind = ValKind.Int;
        nd.int_val = iv;
    }
    let _, aerr = jb_attach_node(doc, parent_nid, has_key, key_slice, nd, limits);
    return aerr;
}

checkfree fn jb_parse_string_node(
    doc:        Doc&,
    src:        const u8[:],
    pos:        i64&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    limits:     Limits,
) -> Error {
    let str_start = doc.str_buf.len;
    let lim_str: i64 = limits.max_str_bytes;
    let rem:     i64 = if doc.str_buf.len <= lim_str { lim_str - doc.str_buf.len } else { 0 };
    let serr = jb_parse_string(src, pos, rem, doc.str_buf);
    guard serr == Error.Ok else { return serr; }
    let slen = doc.str_buf.len - str_start;
    let nd = Node {
        kind:    ValKind.String,
        str_off: str_start as! u32,
        str_len: slen as! u32,
        ..
    };
    let _, aerr = jb_attach_node(doc, parent_nid, has_key, key_slice, nd, limits);
    return aerr;
}

checkfree fn jb_parse_keyword_node(
    doc:        Doc&,
    src:        const u8[:],
    pos:        i64&,
    p:          i64,
    c:          u8,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    limits:     Limits,
) -> Error {
    if c == 't' && p <= src.len - 4 && src[p..p + 4] == "true" {
        pos = p + 4;
        let _, err = jb_attach_node(
            doc, parent_nid, has_key, key_slice, Node { kind: ValKind.Bool, bool_val: true, .. },
            limits,
        );
        return err;
    }
    if c == 'f' && p <= src.len - 5 && src[p..p + 5] == "false" {
        pos = p + 5;
        let _, err = jb_attach_node(
            doc, parent_nid, has_key, key_slice, Node { kind: ValKind.Bool, bool_val: false, .. },
            limits,
        );
        return err;
    }
    if c == 'n' && p <= src.len - 4 && src[p..p + 4] == "null" {
        pos = p + 4;
        return Error.NullNotAllowed;
    }
    return Error.SyntaxError;
}

checkfree fn jb_open_container(
    doc:        Doc&,
    pos:        i64&,
    p:          i64,
    is_obj:     bool,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    cur_depth:  i64,
    limits:     Limits,
) -> u32, bool, Error {
    guard cur_depth < limits.max_depth else { return NODE_NONE, false, Error.DepthLimitExceeded; }
    pos = p + 1;
    let nd = Node {
        kind:   if is_obj { ValKind.Table } else { ValKind.Array },
        origin: if is_obj { TableOrigin.ExplicitHeader } else { TableOrigin.None },
        ..
    };
    let nid, err = jb_attach_node(doc, parent_nid, has_key, key_slice, nd, limits);
    return nid, is_obj, err;
}

fn jb_parse_value(
    doc:        Doc&,
    src:        const u8[:],
    pos:        i64&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    cur_depth:  i64,
    limits:     Limits,
) -> u32, bool, Error {
    jb_skip_ws(src, pos);
    let p = pos;
    guard p >= 0 && p < src.len else { return NODE_NONE, false, Error.SyntaxError; }
    let c = src[p];

    if c == '{' || c == '[' {
        return jb_open_container(
            doc, pos, p, c == '{', parent_nid, has_key, key_slice, cur_depth, limits,
        );
    }
    if c == '"' {
        let err = jb_parse_string_node(doc, src, pos, parent_nid, has_key, key_slice, limits);
        return NODE_NONE, false, err;
    }
    if c == '-' || (c >= '0' && c <= '9') {
        let err = jb_parse_number_node(doc, src, pos, parent_nid, has_key, key_slice, limits);
        return NODE_NONE, false, err;
    }
    let err = jb_parse_keyword_node(doc, src, pos, p, c, parent_nid, has_key, key_slice, limits);
    return NODE_NONE, false, err;
}

checkfree fn jb_pop_frame(frames: ParseFrame[..9]&) {
    frames.pop();
    if frames.len > 0 {
        let pt = frames.len - 1;
        if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
    }
}

checkfree fn jb_push_or_mark_frame(
    frames:   ParseFrame[..9]&,
    top:      i64,
    open_nid: u32,
    is_obj:   bool,
) -> Error {
    if open_nid != NODE_NONE {
        guard frames.len <= MAX_DEPTH else { return Error.DepthLimitExceeded; }
        frames.push(ParseFrame {
            container_nid: open_nid,
            is_inline_tbl: is_obj,
            expect_sep:    false,
        });
        return Error.Ok;
    }
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    frames[top].expect_sep = true;
    return Error.Ok;
}

checkfree fn jb_consume_obj_sep(
    src:    const u8[:],
    pos:    i64&,
    frames: ParseFrame[..9]&,
    top:    i64,
    p:      i64,
    ch:     u8,
) -> Error {
    guard ch == ',' else { return Error.SyntaxError; }
    pos = p + 1;
    jb_skip_ws(src, pos);
    let np = pos;
    guard np >= 0 && np < src.len && src[np] != '}' else { return Error.SyntaxError; }
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    frames[top].expect_sep = false;
    return Error.Ok;
}

// Fast-path zero-copy JSON key parser; only touches `key_buf` if the key contains escapes.
checkfree fn jb_parse_key(
    src:      const u8[:],
    pos:      i64&,
    key_buf:  u8[..256]&,
    max_klen: i64,
) -> const u8[:], Error {
    let n = src.len;
    jb_skip_ws(src, pos);
    let q0 = pos;
    guard q0 >= 0 && q0 < n && src[q0] == '"' else { return "", Error.SyntaxError; }
    let start = q0 + 1;
    let stop = jb_swar_find_str_stop(src, start);
    if stop >= start && stop < n && src[stop] == '"' {
        let klen = stop - start;
        guard klen <= max_klen else { return "", Error.KeyLimitExceeded; }
        pos = stop + 1;
        return src[start..stop], Error.Ok;
    }

    key_buf.clear();
    let kerr = jb_parse_string(src, pos, max_klen, key_buf);
    guard kerr == Error.Ok else {
        return "", if kerr == Error.StringLimitExceeded { Error.KeyLimitExceeded } else { kerr };
    }
    return key_buf[..], Error.Ok;
}

fn jb_step_object(
    doc:     Doc&,
    src:     const u8[:],
    pos:     i64&,
    key_buf: u8[..256]&,
    frames:  ParseFrame[..9]&,
    top:     i64,
    limits:  Limits,
) -> Error {
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    let fr = frames[top];
    let p = pos;
    guard p >= 0 && p < src.len else { return Error.SyntaxError; }
    let ch = src[p];

    if ch == '}' {
        pos = p + 1;
        jb_pop_frame(frames);
        return Error.Ok;
    }
    if fr.expect_sep {
        let serr = jb_consume_obj_sep(src, pos, frames, top, p, ch);
        guard serr == Error.Ok else { return serr; }
    }

    let kmax = if (limits.max_key_len as i64) <= 256 { limits.max_key_len as i64 } else { 256 };
    let key_slice, kerr = jb_parse_key(src, pos, key_buf, kmax);
    guard kerr == Error.Ok else { return kerr; }
    guard jb_consume_byte(src, pos, ':') else { return Error.SyntaxError; }

    let open_nid, is_obj, verr = jb_parse_value(
        doc, src, pos, fr.container_nid, true, key_slice, frames.len - 1, limits,
    );
    guard verr == Error.Ok else { return verr; }
    return jb_push_or_mark_frame(frames, top, open_nid, is_obj);
}

fn jb_step_array(
    doc:    Doc&,
    src:    const u8[:],
    pos:    i64&,
    frames: ParseFrame[..9]&,
    top:    i64,
    limits: Limits,
) -> Error {
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    let fr = frames[top];
    let p = pos;
    guard p >= 0 && p < src.len else { return Error.SyntaxError; }
    let ch = src[p];

    if ch == ']' {
        pos = p + 1;
        jb_pop_frame(frames);
        return Error.Ok;
    }
    if fr.expect_sep {
        guard ch == ',' else { return Error.SyntaxError; }
        pos = p + 1;
        jb_skip_ws(src, pos);
        let nap = pos;
        guard nap >= 0 && nap < src.len && src[nap] != ']' else { return Error.SyntaxError; }
        frames[top].expect_sep = false;
    }

    let elem_nid, is_obj, eerr = jb_parse_value(
        doc, src, pos, fr.container_nid, false, "", frames.len - 1, limits,
    );
    guard eerr == Error.Ok else { return eerr; }
    return jb_push_or_mark_frame(frames, top, elem_nid, is_obj);
}

// Parses an RFC 8259 JSON object into flat SoA `Doc` with zero local data stacks,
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

    var frames:  ParseFrame[..9] = [];
    var key_buf: u8[..256]       = [];
    frames.push(ParseFrame {
        container_nid: 0,
        is_inline_tbl: true,
        expect_sep:    false,
    });

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else {
            return set_err(doc, Error.SyntaxError, 1, 1);
        }
        jb_skip_ws(src, pos);
        let serr = if frames[top].is_inline_tbl {
            jb_step_object(doc, src, pos, key_buf, frames, top, limits)
        } else {
            jb_step_array(doc, src, pos, frames, top, limits)
        };
        guard serr == Error.Ok else {
            return set_err(doc, serr, 1, 1);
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
