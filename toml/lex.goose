// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Checkfree 64-bit SWAR UTF-8 validator, LUT scanners, string unescapers, and TOML 1.0 number lexer.
namespace toml;

import std;

import .types;

// Tracks cursor byte offset and 1-based line/column coordinates across TOML source.
struct Cursor {
    pos:  i64 = 0,
    line: u32 = 1,
    col:  u32 = 1,
}

checkfree inline fn is_ws(b: u8) -> bool {
    return (BYTE_CLASS[b as i64] & CLS_WS) != 0;
}

checkfree inline fn is_bare_key_byte(b: u8) -> bool {
    return (BYTE_CLASS[b as i64] & CLS_BARE) != 0;
}

checkfree inline fn is_digit(b: u8) -> bool {
    return (BYTE_CLASS[b as i64] & CLS_DIGIT) != 0;
}

checkfree inline fn is_ctrl_byte(b: u8) -> bool {
    return (BYTE_CLASS[b as i64] & CLS_CTRL) != 0;
}

// Validates a 3-byte UTF-8 sequence starting at `src[p]`.
checkfree fn validate_utf8_3(src: const u8[:], p: i64, b0: u8) -> Error {
    guard p >= 0 && p + 2 < src.len else { return Error.InvalidUtf8; }
    let b1 = src[p + 1];
    let b2 = src[p + 2];
    guard (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 else { return Error.InvalidUtf8; }
    guard !(b0 == 0xE0 && b1 < 0xA0) && !(b0 == 0xED && b1 >= 0xA0) else {
        return Error.InvalidUtf8;
    }
    return Error.Ok;
}

// Validates a 4-byte UTF-8 sequence starting at `src[p]`.
checkfree fn validate_utf8_4(src: const u8[:], p: i64, b0: u8) -> Error {
    guard p >= 0 && p + 3 < src.len else { return Error.InvalidUtf8; }
    let b1 = src[p + 1];
    let b2 = src[p + 2];
    let b3 = src[p + 3];
    guard (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80 else {
        return Error.InvalidUtf8;
    }
    guard !(b0 == 0xF0 && b1 < 0x90) && !(b0 == 0xF4 && b1 > 0x8F) else {
        return Error.InvalidUtf8;
    }
    return Error.Ok;
}

// Validates a non-ASCII UTF-8 sequence starting at `src[i]`, advancing `i` on success.
checkfree fn validate_utf8_multibyte(src: const u8[:], i: i64&) -> Error {
    let p = i;
    let n = src.len;
    guard p >= 0 && p < n else { return Error.InvalidUtf8; }
    let b0 = src[p];
    if b0 >= 0xC2 && b0 <= 0xDF {
        guard p + 1 < n && (src[p + 1] & 0xC0) == 0x80 else { return Error.InvalidUtf8; }
        i = p + 2;
        return Error.Ok;
    }
    if b0 >= 0xE0 && b0 <= 0xEF {
        let err = validate_utf8_3(src, p, b0);
        guard err == Error.Ok else { return err; }
        i = p + 3;
        return Error.Ok;
    }
    if b0 >= 0xF0 && b0 <= 0xF4 {
        let err = validate_utf8_4(src, p, b0);
        guard err == Error.Ok else { return err; }
        i = p + 4;
        return Error.Ok;
    }
    return Error.InvalidUtf8;
}

// Cold path: computes 1-based `(err_line, err_col)` for an error at byte index `err_pos`.
checkfree fn compute_line_col(
    src:      const u8[:],
    err_pos:  i64,
    err_line: u32&,
    err_col:  u32&,
) {
    var line: u32 = 1;
    var col:  u32 = 1;
    let lim = if err_pos < src.len { err_pos } else { src.len };
    for k in lim {
        let b = src[k];
        if b == '\n' {
            line = line + 1;
            col = 1;
        } else if b != '\r' && (b & 0xC0) != 0x80 {
            col = col + 1;
        }
    }
    err_line = line;
    err_col = col;
}

// Validates one byte at `src[i]` that stopped the SWAR fast-skip (`\r`, control, DEL, or UTF-8).
checkfree fn validate_slow_byte(src: const u8[:], i: i64&) -> Error {
    let p = i;
    let n = src.len;
    guard p >= 0 && p < n else { return Error.Ok; }
    let b0 = src[p];
    if b0 >= 0x80 {
        return validate_utf8_multibyte(src, i);
    }
    if b0 == '\r' {
        guard p + 1 < n && src[p + 1] == '\n' else { return Error.ControlChar; }
        i = p + 2;
        return Error.Ok;
    }
    guard !is_ctrl_byte(b0) else { return Error.ControlChar; }
    i = p + 1;
    return Error.Ok;
}

// Validates UTF-8 (rejecting BOM) and bare control bytes using a 64-bit SWAR fast path
// that clears 8 printable ASCII + `\n`/`\t` bytes per cycle without branching.
checkfree fn validate_utf8_and_controls(
    src:      const u8[:],
    err_line: u32&,
    err_col:  u32&,
) -> Error {
    err_line = 1;
    err_col = 1;
    let n = src.len;
    if n >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF {
        return Error.InvalidUtf8;
    }

    var i: i64 = 0;
    while i >= 0 && i < n {
        while i <= n - 8 {
            let w = read_le_u64(src, i);
            let ok_ws = swar_eq_mask(w, '\n') | swar_eq_mask(w, '\t');
            let bad = swar_ctrl_or_non_ascii_mask(w) & (~ok_ws);
            if bad != 0 {
                i = i + (ctz(bad) >> 3);
                break;
            }
            i = i + 8;
        }
        guard i >= 0 && i < n else { break; }
        let err = validate_slow_byte(src, i);
        guard err == Error.Ok else {
            compute_line_col(src, i, err_line, err_col);
            return err;
        }
    }
    return Error.Ok;
}

// Skips horizontal whitespace (' ' and '\t') only.
checkfree inline fn skip_ws(src: const u8[:], cur: Cursor&) {
    let n = src.len;
    var p = cur.pos;
    guard p >= 0 && p < n && is_ws(src[p]) else { return; }
    var col = cur.col;
    while p < n && is_ws(src[p]) {
        p = p + 1;
        col = col + 1;
    }
    cur.pos = p;
    cur.col = col;
}

// Skips '#' comment through end of line using 64-bit SWAR scanning for `\n` or `\r`.
checkfree fn skip_comment(src: const u8[:], cur: Cursor&) {
    let n = src.len;
    var p = cur.pos;
    guard p >= 0 && p < n && src[p] == '#' else { return; }
    let start = p;
    while p <= n - 8 {
        let w = read_le_u64(src, p);
        let hit = swar_eq_mask(w, '\n') | swar_eq_mask(w, '\r');
        if hit != 0 {
            p = p + (ctz(hit) >> 3);
            cur.pos = p;
            cur.col = cur.col + ((p - start) as! u32);
            return;
        }
        p = p + 8;
    }
    while p >= 0 && p < n && src[p] != '\n' && src[p] != '\r' {
        p = p + 1;
    }
    cur.pos = p;
    cur.col = cur.col + ((p - start) as! u32);
}

// Consumes one newline (`\n` or `\r\n`) if present at `cur`.
checkfree fn consume_newline(src: const u8[:], cur: Cursor&) -> bool {
    let n = src.len;
    let p = cur.pos;
    guard p >= 0 && p < n else { return false; }
    if src[p] == '\n' {
        cur.pos = p + 1;
        cur.line = cur.line + 1;
        cur.col = 1;
        return true;
    }
    if src[p] == '\r' && p + 1 < n && src[p + 1] == '\n' {
        cur.pos = p + 2;
        cur.line = cur.line + 1;
        cur.col = 1;
        return true;
    }
    return false;
}

// Skips any mix of horizontal whitespace, newlines, and `#` comments (top-level / array ws).
checkfree fn skip_ws_comment(src: const u8[:], cur: Cursor&) {
    let n = src.len;
    loop {
        skip_ws(src, cur);
        let p = cur.pos;
        guard p >= 0 && p < n else { break; }
        let c = src[p];
        if c == '#' {
            skip_comment(src, cur);
            continue;
        }
        if c == '\n' || c == '\r' {
            if !consume_newline(src, cur) { break; }
            continue;
        }
        break;
    }
}

// Consumes optional horizontal ws + optional comment + required newline or EOF after a statement.
checkfree fn expect_eol_or_eof(src: const u8[:], cur: Cursor&) -> Error {
    let n = src.len;
    skip_ws(src, cur);
    let p = cur.pos;
    guard p >= 0 else { return Error.SyntaxError; }
    if p >= n { return Error.Ok; }
    if src[p] == '#' {
        skip_comment(src, cur);
    }
    if cur.pos >= n { return Error.Ok; }
    guard consume_newline(src, cur) else { return Error.SyntaxError; }
    return Error.Ok;
}

// Scans a bare key `[A-Za-z0-9_-]+` starting at `cur`.
checkfree fn scan_bare_key(
    src:     const u8[:],
    cur:     Cursor&,
    max_len: u16,
) -> const u8[:], Error {
    let n = src.len;
    let start = cur.pos;
    var p = start;
    guard p >= 0 && p < n && is_bare_key_byte(src[p]) else {
        return "", Error.SyntaxError;
    }
    while p < n && is_bare_key_byte(src[p]) {
        p = p + 1;
    }
    guard start >= 0 && start < p && p <= n else {
        return "", Error.SyntaxError;
    }
    let klen = p - start;
    guard klen > 0 && klen <= max_len else {
        return "", Error.KeyLimitExceeded;
    }
    cur.pos = p;
    cur.col = cur.col + (klen as! u32);
    return src[start..p], Error.Ok;
}

checkfree fn parse_hex_scalar(src: const u8[:], pos: i64, digits: i64) -> u32, Error {
    guard pos >= 0 && digits > 0 && pos <= src.len - digits else {
        return 0, Error.InvalidEscape;
    }
    var cp: u32 = 0;
    for k in digits {
        let idx = pos + k;
        guard idx >= 0 && idx < src.len else { return 0, Error.InvalidEscape; }
        let d, ok = hex_nibble(src[idx]);
        guard ok else { return 0, Error.InvalidEscape; }
        cp = (cp << 4) | d;
    }
    guard cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF) else {
        return 0, Error.InvalidUnicodeScalar;
    }
    return cp, Error.Ok;
}

checkfree fn decode_basic_escape<B>(
    src:     const u8[:],
    cur:     Cursor&,
    out:     B&,
    max_out: i64,
) -> Error {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return Error.UnterminatedString; }
    let esc = src[p];
    cur.pos = p + 1;
    cur.col = cur.col + 1;

    match esc {
        '"' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push('"'); },
        '\\' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push('\\'); },
        'b' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push(0x08); },
        'f' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push(0x0C); },
        'n' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push('\n'); },
        'r' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push('\r'); },
        't' => { guard out.len + 1 <= max_out else { return Error.StringLimitExceeded; }; out.push('\t'); },
        'u' => {
            let cp, err = parse_hex_scalar(src, cur.pos, 4);
            guard err == Error.Ok else { return err; }
            guard out.len + 4 <= max_out else { return Error.StringLimitExceeded; }
            cur.pos = cur.pos + 4;
            cur.col = cur.col + 4;
            push_utf8_cp(out, cp);
        },
        'U' => {
            let cp, err = parse_hex_scalar(src, cur.pos, 8);
            guard err == Error.Ok else { return err; }
            guard out.len + 4 <= max_out else { return Error.StringLimitExceeded; }
            cur.pos = cur.pos + 8;
            cur.col = cur.col + 8;
            push_utf8_cp(out, cp);
        },
        _ => { return Error.InvalidEscape; },
    }
    return Error.Ok;
}

// 64-bit SWAR scanner finding the next `"`, `\`, `\n`, or `\r` in `src` starting at `start`.
checkfree fn swar_find_basic_stop(src: const u8[:], start: i64) -> i64 {
    let n = src.len;
    var p = start;
    guard p >= 0 else { return n; }
    while p <= n - 8 {
        let w = read_le_u64(src, p);
        let hit = swar_eq_mask(w, '"')
            | swar_eq_mask(w, '\\')
            | swar_eq_mask(w, '\n')
            | swar_eq_mask(w, '\r');
        if hit != 0 {
            return p + (ctz(hit) >> 3);
        }
        p = p + 8;
    }
    while p < n {
        let c = src[p];
        if c == '"' || c == '\\' || c == '\n' || c == '\r' { return p; }
        p = p + 1;
    }
    return n;
}

// Appends `src[run_start..stop]` into `out` and advances `cur` if `stop > run_start`.
checkfree fn append_str_chunk<B>(
    src:       const u8[:],
    cur:       Cursor&,
    run_start: i64,
    stop:      i64,
    out:       B&,
    max_out:   i64,
) -> Error {
    if stop <= run_start { return Error.Ok; }
    guard run_start >= 0 && stop <= src.len else { return Error.UnterminatedString; }
    let rlen = stop - run_start;
    guard out.len + rlen <= max_out else { return Error.StringLimitExceeded; }
    out.append(src[run_start..stop]);
    cur.pos = stop;
    cur.col = cur.col + (rlen as! u32);
    return Error.Ok;
}

// Slow path for single-line basic strings containing escape sequences.
checkfree fn scan_basic_str_escaped<B>(
    src:     const u8[:],
    cur:     Cursor&,
    out:     B&,
    max_out: i64,
) -> Error {
    let n = src.len;
    loop {
        let run_start = cur.pos;
        guard run_start >= 0 && run_start < n else { break; }
        let p = swar_find_basic_stop(src, run_start);
        let cerr = append_str_chunk(src, cur, run_start, p, out, max_out);
        guard cerr == Error.Ok else { return cerr; }
        let cp = cur.pos;
        guard cp >= 0 && cp < n else { return Error.UnterminatedString; }
        let c = src[cp];
        if c == '"' {
            cur.pos = cp + 1;
            cur.col = cur.col + 1;
            return Error.Ok;
        }
        guard c == '\\' else { return Error.UnterminatedString; }
        cur.pos = cp + 1;
        cur.col = cur.col + 1;
        let err = decode_basic_escape(src, cur, out, max_out);
        guard err == Error.Ok else { return err; }
    }
    return Error.UnterminatedString;
}

// Scans a single-line basic string `"..."` directly into `out` (SWAR fast-path when unescaped).
checkfree fn scan_basic_str<B>(
    src:     const u8[:],
    cur:     Cursor&,
    out:     B&,
    max_out: i64,
) -> Error {
    let n = src.len;
    let q0 = cur.pos;
    guard q0 >= 0 && q0 < n && src[q0] == '"' else { return Error.SyntaxError; }
    let start = q0 + 1;
    let p = swar_find_basic_stop(src, start);
    if p >= start && p < n && src[p] == '"' {
        let slen = p - start;
        guard out.len + slen <= max_out else { return Error.StringLimitExceeded; }
        out.append(src[start..p]);
        cur.pos = p + 1;
        cur.col = cur.col + ((slen + 2) as! u32);
        return Error.Ok;
    }
    cur.pos = start;
    cur.col = cur.col + 1;
    return scan_basic_str_escaped(src, cur, out, max_out);
}

// 64-bit SWAR scanner finding the next `'`, `\n`, or `\r` in `src` starting at `start`.
checkfree fn swar_find_literal_stop(src: const u8[:], start: i64) -> i64 {
    let n = src.len;
    var p = start;
    guard p >= 0 else { return n; }
    while p <= n - 8 {
        let w = read_le_u64(src, p);
        let hit = swar_eq_mask(w, '\'') | swar_eq_mask(w, '\n') | swar_eq_mask(w, '\r');
        if hit != 0 {
            return p + (ctz(hit) >> 3);
        }
        p = p + 8;
    }
    while p < n {
        let c = src[p];
        if c == '\'' || c == '\n' || c == '\r' { return p; }
        p = p + 1;
    }
    return n;
}

// Scans a single-line literal string `'...'` with 64-bit SWAR fast-scan and zero escape processing.
checkfree fn scan_literal_str<B>(
    src:     const u8[:],
    cur:     Cursor&,
    out:     B&,
    max_out: i64,
) -> Error {
    let n = src.len;
    let q0 = cur.pos;
    guard q0 >= 0 && q0 < n && src[q0] == '\'' else { return Error.SyntaxError; }
    let start = q0 + 1;
    let p = swar_find_literal_stop(src, start);
    guard p >= start && p < n && src[p] == '\'' else { return Error.UnterminatedString; }
    let slen = p - start;
    guard out.len + slen <= max_out else { return Error.StringLimitExceeded; }
    out.append(src[start..p]);
    cur.pos = p + 1;
    cur.col = cur.col + ((slen + 2) as! u32);
    return Error.Ok;
}

// Skips trailing whitespace and newlines after a line-ending backslash newline.
checkfree fn skip_ml_trimmed_ws(src: const u8[:], cur: Cursor&) {
    let n = src.len;
    loop {
        skip_ws(src, cur);
        let q = cur.pos;
        guard q >= 0 && q < n else { break; }
        if src[q] != '\n' && src[q] != '\r' { break; }
        if !consume_newline(src, cur) { break; }
    }
}

// Handles line-ending backslash trimming inside multiline basic strings (`\` + ws* + nl + (ws|nl)*).
checkfree fn ml_skip_line_ending_backslash(src: const u8[:], cur: Cursor&) -> bool {
    let saved = cur;
    skip_ws(src, cur);
    guard consume_newline(src, cur) else {
        cur = saved;
        return false;
    }
    skip_ml_trimmed_ws(src, cur);
    return true;
}

// Counts consecutive occurrences of `quote` starting at `pos`, capped at 6.
checkfree fn count_quotes(src: const u8[:], pos: i64, quote: u8) -> i64 {
    let n = src.len;
    var cnt: i64 = 0;
    var p = pos;
    while p >= 0 && p < n && src[p] == quote && cnt < 6 {
        cnt = cnt + 1;
        p = p + 1;
    }
    return cnt;
}

// Handles closing/embedded quote runs inside multiline strings (`"""` or `'''`).
// Returns `(done, err)`.
checkfree fn ml_handle_quote_run(
    src:     const u8[:],
    cur:     Cursor&,
    quote:   u8,
    out:     u8[>..]&,
    max_out: i64,
) -> bool, Error {
    let p = cur.pos;
    let qn = count_quotes(src, p, quote);
    guard qn < 6 else { return false, Error.SyntaxError; }
    let emit = if qn >= 3 { qn - 3 } else { qn };
    guard out.len + emit <= max_out else { return false, Error.StringLimitExceeded; }
    for _ in emit { out.push(quote); }
    cur.pos = p + qn;
    cur.col = cur.col + (qn as! u32);
    return qn >= 3, Error.Ok;
}

// Handles one stop byte (`"`, `\`, or newline) inside `scan_ml_basic_str`. Returns `(done, err)`.
checkfree fn ml_basic_handle_stop(
    src:     const u8[:],
    cur:     Cursor&,
    cp:      i64,
    c:       u8,
    out:     u8[>..]&,
    max_out: i64,
) -> bool, Error {
    if c == '"' {
        return ml_handle_quote_run(src, cur, '"', out, max_out);
    }
    if c == '\\' {
        cur.pos = cp + 1;
        cur.col = cur.col + 1;
        if ml_skip_line_ending_backslash(src, cur) { return false, Error.Ok; }
        return false, decode_basic_escape(src, cur, out, max_out);
    }
    guard out.len + 1 <= max_out else { return false, Error.StringLimitExceeded; }
    out.push('\n');
    let _ = consume_newline(src, cur);
    return false, Error.Ok;
}

// Scans a multiline basic string `"""..."""` with SWAR bulk line copy (CRLF -> LF, line-ending `\`).
checkfree fn scan_ml_basic_str(
    src:     const u8[:],
    cur:     Cursor&,
    out:     u8[>..]&,
    max_out: i64,
) -> Error {
    let n = src.len;
    let p0 = cur.pos;
    guard p0 >= 0 && p0 <= n - 3 && src[p0..p0 + 3] == "\"\"\"" else {
        return Error.SyntaxError;
    }
    cur.pos = p0 + 3;
    cur.col = cur.col + 3;
    let _ = consume_newline(src, cur);

    loop {
        let run_start = cur.pos;
        guard run_start >= 0 && run_start < n else { break; }
        let p = swar_find_basic_stop(src, run_start);
        let cerr = append_str_chunk(src, cur, run_start, p, out, max_out);
        guard cerr == Error.Ok else { return cerr; }
        let cp = cur.pos;
        guard cp >= 0 && cp < n else { return Error.UnterminatedString; }
        let done, serr = ml_basic_handle_stop(src, cur, cp, src[cp], out, max_out);
        guard serr == Error.Ok else { return serr; }
        if done { return Error.Ok; }
    }
    return Error.UnterminatedString;
}

// Handles one stop byte (`'` or newline) inside `scan_ml_literal_str`. Returns `(done, err)`.
checkfree fn ml_literal_handle_stop(
    src:     const u8[:],
    cur:     Cursor&,
    c:       u8,
    out:     u8[>..]&,
    max_out: i64,
) -> bool, Error {
    if c == '\'' {
        return ml_handle_quote_run(src, cur, '\'', out, max_out);
    }
    guard out.len + 1 <= max_out else { return false, Error.StringLimitExceeded; }
    out.push('\n');
    let _ = consume_newline(src, cur);
    return false, Error.Ok;
}

// Scans a multiline literal string `'''...'''` with SWAR bulk line copy (CRLF -> LF, zero escapes).
checkfree fn scan_ml_literal_str(
    src:     const u8[:],
    cur:     Cursor&,
    out:     u8[>..]&,
    max_out: i64,
) -> Error {
    let n = src.len;
    let p0 = cur.pos;
    guard p0 >= 0 && p0 <= n - 3 && src[p0..p0 + 3] == "'''" else {
        return Error.SyntaxError;
    }
    cur.pos = p0 + 3;
    cur.col = cur.col + 3;
    let _ = consume_newline(src, cur);

    loop {
        let run_start = cur.pos;
        guard run_start >= 0 && run_start < n else { break; }
        let p = swar_find_literal_stop(src, run_start);
        let cerr = append_str_chunk(src, cur, run_start, p, out, max_out);
        guard cerr == Error.Ok else { return cerr; }
        let cp = cur.pos;
        guard cp >= 0 && cp < n else { return Error.UnterminatedString; }
        let done, serr = ml_literal_handle_stop(src, cur, src[cp], out, max_out);
        guard serr == Error.Ok else { return serr; }
        if done { return Error.Ok; }
    }
    return Error.UnterminatedString;
}

checkfree inline fn is_val_delim(b: u8) -> bool {
    return (BYTE_CLASS[b as i64] & CLS_DELIM) != 0;
}

// Scans the raw scalar token up to the next value delimiter.
checkfree fn scan_raw_token(src: const u8[:], cur: Cursor&) -> const u8[:] {
    let n = src.len;
    let start = cur.pos;
    var p = start;
    guard p >= 0 && p <= n else { return ""; }
    while p < n && !is_val_delim(src[p]) {
        p = p + 1;
    }
    guard start <= p && p <= n else { return ""; }
    cur.pos = p;
    cur.col = cur.col + ((p - start) as! u32);
    return src[start..p];
}

// Detects native TOML date/time literals (`YYYY-MM-DD...` or `HH:MM:SS...`).
checkfree fn looks_like_datetime(tok: const u8[:]) -> bool {
    if tok.len >= 10 && tok[4] == '-' && tok[7] == '-'
        && is_digit(tok[0]) && is_digit(tok[1])
        && is_digit(tok[2]) && is_digit(tok[3])
        && is_digit(tok[5]) && is_digit(tok[6])
        && is_digit(tok[8]) && is_digit(tok[9])
    {
        return true;
    }
    if tok.len >= 8 && tok[2] == ':' && tok[5] == ':'
        && is_digit(tok[0]) && is_digit(tok[1])
        && is_digit(tok[3]) && is_digit(tok[4])
        && is_digit(tok[6]) && is_digit(tok[7])
    {
        return true;
    }
    return false;
}

// Parses an unsigned radix integer (`0x...`, `0o...`, `0b...`) fitting in signed `i64` (0..i64::MAX).
checkfree fn parse_radix_int(digits: const u8[:], base: i64) -> i64, Error {
    guard digits.len > 0 && base > 1 else { return 0, Error.InvalidNumber; }
    var acc:        i64  = 0;
    var prev_under: bool = true;
    let max_pos: i64 = 9223372036854775807;

    for c in digits {
        if c == '_' {
            guard !prev_under else { return 0, Error.InvalidNumber; }
            prev_under = true;
            continue;
        }
        let d, ok = hex_nibble(c);
        let di: i64 = d;
        guard ok && di < base else { return 0, Error.InvalidNumber; }
        guard acc <= (max_pos - di) / base else { return 0, Error.NumberOverflow; }
        acc = acc * base + di;
        prev_under = false;
    }
    guard !prev_under else { return 0, Error.InvalidNumber; }
    return acc, Error.Ok;
}

// Accumulates validated decimal digits (with `_` separators) into signed `i64`.
checkfree fn parse_dec_digits(digits: const u8[:], neg: bool) -> i64, Error {
    var neg_acc:    i64  = 0;
    var prev_under: bool = false;
    let min_div10:  i64 = -922337203685477580;
    let max_last_d: i64 = if neg { 8 } else { 7 };

    for c in digits {
        if c == '_' {
            guard !prev_under else { return 0, Error.InvalidNumber; }
            prev_under = true;
            continue;
        }
        guard is_digit(c) else { return 0, Error.InvalidNumber; }
        let d: i64 = c - '0';
        guard neg_acc > min_div10 || (neg_acc == min_div10 && d <= max_last_d) else {
            return 0, Error.NumberOverflow;
        }
        neg_acc = neg_acc * 10 - d;
        prev_under = false;
    }
    guard !prev_under else { return 0, Error.InvalidNumber; }
    if neg { return neg_acc, Error.Ok; }
    return -neg_acc, Error.Ok;
}

// Parses a signed decimal integer with optional `_` separators and strict leading-zero rejection.
checkfree fn parse_dec_int(tok: const u8[:]) -> i64, Error {
    guard tok.len > 0 else { return 0, Error.InvalidNumber; }
    var idx: i64  = 0;
    var neg: bool = false;
    if tok[0] == '+' {
        idx = 1;
    } else if tok[0] == '-' {
        neg = true;
        idx = 1;
    }
    guard idx < tok.len && is_digit(tok[idx]) else { return 0, Error.InvalidNumber; }
    if tok[idx] == '0' {
        guard idx + 1 == tok.len else { return 0, Error.InvalidNumber; }
        return 0, Error.Ok;
    }
    return parse_dec_digits(tok[idx..], neg);
}

// Consumes one digit run (`DIGIT ( '_' DIGIT | DIGIT )*`) from `tok[i..]` into `clean`.
checkfree fn strip_digit_run(tok: const u8[:], i: i64&, clean: u8[..128]&) -> Error {
    let n = tok.len;
    var p = i;
    guard p >= 0 && p < n && is_digit(tok[p]) else { return Error.InvalidNumber; }
    var prev_u = false;
    while p < n {
        let c = tok[p];
        if c == '_' {
            guard !prev_u else { return Error.InvalidNumber; }
            prev_u = true;
            p = p + 1;
        } else if is_digit(c) {
            clean.push(c);
            prev_u = false;
            p = p + 1;
        } else {
            break;
        }
    }
    guard !prev_u else { return Error.InvalidNumber; }
    i = p;
    return Error.Ok;
}

// Strips the signed integer prefix of a TOML float into `clean`, advancing `i`.
checkfree fn strip_float_int_part(tok: const u8[:], i: i64&, clean: u8[..128]&) -> Error {
    let n = tok.len;
    var p = i;
    guard p >= 0 && p < n else { return Error.InvalidNumber; }
    if tok[p] == '+' || tok[p] == '-' {
        clean.push(tok[p]);
        p = p + 1;
    }
    guard p < n && is_digit(tok[p]) else { return Error.InvalidNumber; }
    if tok[p] == '0' {
        clean.push('0');
        p = p + 1;
        guard p < n && (tok[p] == '.' || tok[p] == 'e' || tok[p] == 'E') else {
            return Error.InvalidNumber;
        }
        i = p;
        return Error.Ok;
    }
    i = p;
    return strip_digit_run(tok, i, clean);
}

// Strips optional exponent part `([eE][+-]?DIGIT...)` of a TOML float into `clean`.
checkfree fn strip_float_exp_part(tok: const u8[:], i: i64&, clean: u8[..128]&) -> bool, Error {
    let n = tok.len;
    var p = i;
    guard p >= 0 && p < n && (tok[p] == 'e' || tok[p] == 'E') else {
        return false, Error.Ok;
    }
    clean.push('e');
    p = p + 1;
    if p < n && (tok[p] == '+' || tok[p] == '-') {
        clean.push(tok[p]);
        p = p + 1;
    }
    i = p;
    let err = strip_digit_run(tok, i, clean);
    return true, err;
}

// Validates TOML 1.0 float syntax (stripping legal `_` into `clean`) and rejects `inf`/`nan`.
checkfree fn validate_and_strip_float(tok: const u8[:], clean: u8[..128]&) -> Error {
    let n = tok.len;
    guard n > 0 && n <= 128 else { return Error.InvalidNumber; }
    var i: i64 = 0;
    let ierr = strip_float_int_part(tok, i, clean);
    guard ierr == Error.Ok else { return ierr; }

    var has_frac_or_exp = false;
    if i >= 0 && i < n && tok[i] == '.' {
        has_frac_or_exp = true;
        clean.push('.');
        i = i + 1;
        let ferr = strip_digit_run(tok, i, clean);
        guard ferr == Error.Ok else { return ferr; }
    }
    let has_exp, eerr = strip_float_exp_part(tok, i, clean);
    guard eerr == Error.Ok else { return eerr; }
    guard (has_frac_or_exp || has_exp) && i == n else { return Error.InvalidNumber; }
    return Error.Ok;
}

checkfree fn is_special_float_tok(tok: const u8[:]) -> bool {
    return tok == "inf" || tok == "+inf" || tok == "-inf"
        || tok == "nan" || tok == "+nan" || tok == "-nan";
}

checkfree fn has_float_marker(tok: const u8[:]) -> bool {
    for c in tok {
        if c == '.' || c == 'e' || c == 'E' { return true; }
    }
    return false;
}

fn parse_float_token(tok: const u8[:]) -> f64, Error {
    var clean: u8[..128] = [];
    let verr = validate_and_strip_float(tok, clean);
    guard verr == Error.Ok else { return 0.0, verr; }
    let fv, ok = parse_flt(clean[..]);
    guard ok else { return 0.0, Error.InvalidNumber; }
    guard fv == fv && (fv - fv) == 0.0 else { return 0.0, Error.NumberOverflow; }
    return fv, Error.Ok;
}

// Single-pass fast path for plain unsigned decimal integers (`0` or `[1-9][0-9]{0,17}`).
checkfree fn try_parse_fast_uint(tok: const u8[:]) -> i64, bool {
    let n = tok.len;
    guard n > 0 && n <= 18 else { return 0, false; }
    let c0 = tok[0];
    if c0 == '0' { return 0, n == 1; }
    guard c0 >= '1' && c0 <= '9' else { return 0, false; }
    var acc: i64 = c0 - '0';
    for i in 1..n {
        let c = tok[i];
        guard c >= '0' && c <= '9' else { return 0, false; }
        acc = acc * 10 + (c - '0');
    }
    return acc, true;
}

// Parses a TOML numeric token (decimal/hex/oct/bin int or finite f64), rejecting datetimes and inf/nan.
fn parse_number_token(tok: const u8[:]) -> bool, i64, f64, Error {
    guard tok.len > 0 else { return false, 0, 0.0, Error.InvalidNumber; }
    let fast_v, fast_ok = try_parse_fast_uint(tok);
    if fast_ok { return false, fast_v, 0.0, Error.Ok; }

    if is_special_float_tok(tok) { return false, 0, 0.0, Error.UnsupportedFloatSpecial; }
    if looks_like_datetime(tok) { return false, 0, 0.0, Error.UnsupportedDatetime; }

    if tok.len >= 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'o' || tok[1] == 'b') {
        let base: i64 = if tok[1] == 'x' { 16 } else if tok[1] == 'o' { 8 } else { 2 };
        let v, err = parse_radix_int(tok[2..], base);
        return false, v, 0.0, err;
    }
    if !has_float_marker(tok) {
        let v, err = parse_dec_int(tok);
        return false, v, 0.0, err;
    }
    let fv, ferr = parse_float_token(tok);
    return true, 0, fv, ferr;
}
