// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Checkfree UTF-8 validator, LUT scanners, string unescapers, and TOML 1.0 number/datetime lexer.
namespace toml;

import std;

import .types;

// Tracks cursor byte offset and 1-based line/column coordinates across TOML source.
struct TomlCursor {
    pos:  i64 = 0,
    line: u32 = 1,
    col:  u32 = 1,
}

checkfree inline fn toml_is_ws(b: u8) -> bool {
    return (TOML_BYTE_CLASS[b as i64] & TOML_CLS_WS) != 0;
}

checkfree inline fn toml_is_bare_key_byte(b: u8) -> bool {
    return (TOML_BYTE_CLASS[b as i64] & TOML_CLS_BARE) != 0;
}

checkfree inline fn toml_is_digit(b: u8) -> bool {
    return (TOML_BYTE_CLASS[b as i64] & TOML_CLS_DIGIT) != 0;
}

checkfree inline fn toml_is_ctrl_byte(b: u8) -> bool {
    return (TOML_BYTE_CLASS[b as i64] & TOML_CLS_CTRL) != 0;
}

// Validates that `src` is well-formed UTF-8 without a UTF-8 BOM and contains no bare
// control bytes (`0x00..0x08`, `0x0B..0x1F`, `0x7F`) or bare `\r` not followed by `\n`.
checkfree fn toml_validate_utf8_and_controls(
    src:      const u8[:],
    err_line: u32&,
    err_col:  u32&,
) -> TomlError {
    err_line = 1;
    err_col = 1;
    if src.len >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF {
        return TomlError.InvalidUtf8;
    }

    var i:    i64 = 0;
    var line: u32 = 1;
    var col:  u32 = 1;
    while i < src.len {
        let b0 = src[i];
        if b0 < 0x80 {
            if b0 == '\n' {
                line = line + 1;
                col = 1;
                i = i + 1;
                continue;
            }
            if b0 == '\r' {
                guard i + 1 < src.len && src[i + 1] == '\n' else {
                    err_line = line;
                    err_col = col;
                    return TomlError.ControlChar;
                }
                line = line + 1;
                col = 1;
                i = i + 2;
                continue;
            }
            if toml_is_ctrl_byte(b0) {
                err_line = line;
                err_col = col;
                return TomlError.ControlChar;
            }
            col = col + 1;
            i = i + 1;
            continue;
        }
        if b0 >= 0xC2 && b0 <= 0xDF {
            guard i + 1 < src.len && (src[i + 1] & 0xC0) == 0x80 else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            i = i + 2;
            col = col + 1;
            continue;
        }
        if b0 >= 0xE0 && b0 <= 0xEF {
            guard i + 2 < src.len else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            let b1 = src[i + 1];
            let b2 = src[i + 2];
            guard (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            // Reject overlong 3-byte sequences and UTF-16 surrogates U+D800..U+DFFF.
            guard !(b0 == 0xE0 && b1 < 0xA0) && !(b0 == 0xED && b1 >= 0xA0) else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            i = i + 3;
            col = col + 1;
            continue;
        }
        if b0 >= 0xF0 && b0 <= 0xF4 {
            guard i + 3 < src.len else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            let b1 = src[i + 1];
            let b2 = src[i + 2];
            let b3 = src[i + 3];
            guard (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80 else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            // Reject overlong 4-byte sequences and code points > U+10FFFF.
            guard !(b0 == 0xF0 && b1 < 0x90) && !(b0 == 0xF4 && b1 > 0x8F) else {
                err_line = line;
                err_col = col;
                return TomlError.InvalidUtf8;
            }
            i = i + 4;
            col = col + 1;
            continue;
        }
        err_line = line;
        err_col = col;
        return TomlError.InvalidUtf8;
    }
    return TomlError.Ok;
}

// Skips horizontal whitespace (' ' and '\t') only.
checkfree fn toml_skip_ws(src: const u8[:], cur: TomlCursor&) {
    var p = cur.pos;
    var col = cur.col;
    guard p >= 0 else { return; }
    while p < src.len && toml_is_ws(src[p]) {
        p = p + 1;
        col = col + 1;
    }
    cur.pos = p;
    cur.col = col;
}

// Skips '#' comment through the end of the current line (leaves newline unconsumed).
checkfree fn toml_skip_comment(src: const u8[:], cur: TomlCursor&) {
    var p = cur.pos;
    var col = cur.col;
    guard p >= 0 && p < src.len && src[p] == '#' else { return; }
    while p < src.len && src[p] != '\n' && src[p] != '\r' {
        p = p + 1;
        col = col + 1;
    }
    cur.pos = p;
    cur.col = col;
}

// Consumes one newline (`\n` or `\r\n`) if present at `cur`.
checkfree fn toml_consume_newline(src: const u8[:], cur: TomlCursor&) -> bool {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return false; }
    if src[p] == '\n' {
        cur.pos = p + 1;
        cur.line = cur.line + 1;
        cur.col = 1;
        return true;
    }
    if src[p] == '\r' && p + 1 < src.len && src[p + 1] == '\n' {
        cur.pos = p + 2;
        cur.line = cur.line + 1;
        cur.col = 1;
        return true;
    }
    return false;
}

// Skips any mix of horizontal whitespace, newlines, and `#` comments (top-level / array ws).
checkfree fn toml_skip_ws_comment(src: const u8[:], cur: TomlCursor&) {
    loop {
        toml_skip_ws(src, cur);
        let p = cur.pos;
        guard p >= 0 && p < src.len else { break; }
        let c = src[p];
        if c == '#' {
            toml_skip_comment(src, cur);
            continue;
        }
        if c == '\n' || c == '\r' {
            if !toml_consume_newline(src, cur) { break; }
            continue;
        }
        break;
    }
}

// Consumes optional horizontal ws + optional comment + required newline or EOF after a statement.
checkfree fn toml_expect_eol_or_eof(src: const u8[:], cur: TomlCursor&) -> TomlError {
    toml_skip_ws(src, cur);
    let p = cur.pos;
    guard p >= 0 else { return TomlError.SyntaxError; }
    if p >= src.len { return TomlError.Ok; }
    if src[p] == '#' {
        toml_skip_comment(src, cur);
    }
    if cur.pos >= src.len { return TomlError.Ok; }
    guard toml_consume_newline(src, cur) else { return TomlError.SyntaxError; }
    return TomlError.Ok;
}

// Scans a bare key `[A-Za-z0-9_-]+` starting at `cur`.
checkfree fn toml_scan_bare_key(
    src:     const u8[:],
    cur:     TomlCursor&,
    max_len: u16,
) -> const u8[:], TomlError {
    let start = cur.pos;
    var p = start;
    guard p >= 0 && p < src.len && toml_is_bare_key_byte(src[p]) else {
        return "", TomlError.SyntaxError;
    }
    while p < src.len && toml_is_bare_key_byte(src[p]) {
        p = p + 1;
    }
    guard start >= 0 && start < p && p <= src.len else {
        return "", TomlError.SyntaxError;
    }
    let klen = p - start;
    guard klen > 0 && (klen as u64) <= max_len else {
        return "", TomlError.KeyLimitExceeded;
    }
    cur.pos = p;
    cur.col = cur.col + (klen as! u32);
    return src[start..p], TomlError.Ok;
}

checkfree fn toml_parse_hex_scalar(src: const u8[:], pos: i64, digits: i64) -> u32, TomlError {
    guard pos >= 0 && digits > 0 && pos <= src.len - digits else {
        return 0, TomlError.InvalidEscape;
    }
    var cp: u32 = 0;
    for k in digits {
        let idx = pos + k;
        guard idx >= 0 && idx < src.len else { return 0, TomlError.InvalidEscape; }
        let d, ok = hex_nibble(src[idx]);
        guard ok else { return 0, TomlError.InvalidEscape; }
        cp = (cp << 4) | d;
    }
    guard cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF) else {
        return 0, TomlError.InvalidUnicodeScalar;
    }
    return cp, TomlError.Ok;
}

checkfree fn toml_decode_basic_escape(
    src:     const u8[:],
    cur:     TomlCursor&,
    out:     u8[>..]&,
    max_out: u64,
) -> TomlError {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return TomlError.UnterminatedString; }
    let esc = src[p];
    cur.pos = p + 1;
    cur.col = cur.col + 1;

    match esc {
        '"' => { out.push('"'); },
        '\\' => { out.push('\\'); },
        'b' => { out.push(0x08); },
        'f' => { out.push(0x0C); },
        'n' => { out.push('\n'); },
        'r' => { out.push('\r'); },
        't' => { out.push('\t'); },
        'u' => {
            let cp, err = toml_parse_hex_scalar(src, cur.pos, 4);
            guard err == TomlError.Ok else { return err; }
            cur.pos = cur.pos + 4;
            cur.col = cur.col + 4;
            push_utf8_cp(out, cp);
        },
        'U' => {
            let cp, err = toml_parse_hex_scalar(src, cur.pos, 8);
            guard err == TomlError.Ok else { return err; }
            cur.pos = cur.pos + 8;
            cur.col = cur.col + 8;
            push_utf8_cp(out, cp);
        },
        _ => { return TomlError.InvalidEscape; },
    }
    guard (out.len as u64) <= max_out else { return TomlError.StringLimitExceeded; }
    return TomlError.Ok;
}

// Scans a single-line basic string `"..."` with escape decoding into `out`.
checkfree fn toml_scan_basic_str(
    src:     const u8[:],
    cur:     TomlCursor&,
    out:     u8[>..]&,
    max_out: u64,
) -> TomlError {
    let q0 = cur.pos;
    guard q0 >= 0 && q0 < src.len && src[q0] == '"' else { return TomlError.SyntaxError; }
    cur.pos = q0 + 1;
    cur.col = cur.col + 1;

    loop {
        let run_start = cur.pos;
        guard run_start >= 0 && run_start < src.len else { break; }
        var p = run_start;
        while p < src.len {
            let c = src[p];
            if c == '"' || c == '\\' || c == '\n' || c == '\r' { break; }
            p = p + 1;
        }
        if p > run_start {
            guard p <= src.len else { return TomlError.UnterminatedString; }
            let rlen = p - run_start;
            guard (out.len as u64) + (rlen as u64) <= max_out else {
                return TomlError.StringLimitExceeded;
            }
            out.append(src[run_start..p]);
            cur.pos = p;
            cur.col = cur.col + (rlen as! u32);
        }
        let cp = cur.pos;
        guard cp >= 0 && cp < src.len else { return TomlError.UnterminatedString; }
        let c = src[cp];
        if c == '"' {
            cur.pos = cp + 1;
            cur.col = cur.col + 1;
            return TomlError.Ok;
        }
        if c == '\n' || c == '\r' {
            return TomlError.UnterminatedString;
        }
        cur.pos = cp + 1;
        cur.col = cur.col + 1;
        let err = toml_decode_basic_escape(src, cur, out, max_out);
        guard err == TomlError.Ok else { return err; }
    }
    return TomlError.UnterminatedString;
}

// Scans a single-line literal string `'...'` with zero escape processing into `out`.
checkfree fn toml_scan_literal_str(
    src:     const u8[:],
    cur:     TomlCursor&,
    out:     u8[>..]&,
    max_out: u64,
) -> TomlError {
    let q0 = cur.pos;
    guard q0 >= 0 && q0 < src.len && src[q0] == '\'' else { return TomlError.SyntaxError; }
    let start = q0 + 1;
    var p = start;
    while p < src.len {
        let c = src[p];
        if c == '\'' {
            let slen = p - start;
            guard (out.len as u64) + (slen as u64) <= max_out else {
                return TomlError.StringLimitExceeded;
            }
            out.append(src[start..p]);
            cur.pos = p + 1;
            cur.col = cur.col + ((slen + 2) as! u32);
            return TomlError.Ok;
        }
        if c == '\n' || c == '\r' {
            return TomlError.UnterminatedString;
        }
        p = p + 1;
    }
    return TomlError.UnterminatedString;
}

// Handles line-ending backslash trimming inside multiline basic strings (`\` + ws* + nl + (ws|nl)*).
checkfree fn toml_ml_skip_line_ending_backslash(src: const u8[:], cur: TomlCursor&) -> bool {
    var p = cur.pos;
    var col = cur.col;
    guard p >= 0 else { return false; }
    while p < src.len && toml_is_ws(src[p]) {
        p = p + 1;
        col = col + 1;
    }
    guard p >= 0 && p < src.len else { return false; }
    let b0 = src[p];
    var is_nl = b0 == '\n';
    if !is_nl && b0 == '\r' && p + 1 < src.len {
        is_nl = src[p + 1] == '\n';
    }
    guard is_nl else { return false; }
    cur.pos = p;
    cur.col = col;
    let _ = toml_consume_newline(src, cur);
    loop {
        let q = cur.pos;
        guard q >= 0 && q < src.len else { break; }
        let c = src[q];
        if toml_is_ws(c) {
            cur.pos = q + 1;
            cur.col = cur.col + 1;
        } else if c == '\n' || c == '\r' {
            if !toml_consume_newline(src, cur) { break; }
        } else {
            break;
        }
    }
    return true;
}

// Counts consecutive occurrences of `quote` starting at `pos`, capped at 6.
checkfree fn toml_count_quotes(src: const u8[:], pos: i64, quote: u8) -> i64 {
    var n: i64 = 0;
    var p = pos;
    while p >= 0 && p < src.len && src[p] == quote && n < 6 {
        n = n + 1;
        p = p + 1;
    }
    return n;
}

// Scans a multiline basic string `"""..."""` per TOML 1.0 (trim first nl, CRLF -> LF, line-ending `\`, up to 5 closing quotes).
checkfree fn toml_scan_ml_basic_str(
    src:     const u8[:],
    cur:     TomlCursor&,
    out:     u8[>..]&,
    max_out: u64,
) -> TomlError {
    let p0 = cur.pos;
    guard p0 >= 0 && p0 <= src.len - 3 && src[p0..p0 + 3] == "\"\"\"" else {
        return TomlError.SyntaxError;
    }
    cur.pos = p0 + 3;
    cur.col = cur.col + 3;
    let _ = toml_consume_newline(src, cur);

    loop {
        let p = cur.pos;
        guard p >= 0 && p < src.len else { break; }
        let c = src[p];
        if c == '"' {
            let qn = toml_count_quotes(src, p, '"');
            if qn >= 6 {
                return TomlError.SyntaxError;
            }
            if qn >= 3 {
                let extra = qn - 3;
                guard (out.len as u64) + (extra as u64) <= max_out else {
                    return TomlError.StringLimitExceeded;
                }
                for _ in extra { out.push('"'); }
                cur.pos = p + qn;
                cur.col = cur.col + (qn as! u32);
                return TomlError.Ok;
            }
            guard (out.len as u64) + (qn as u64) <= max_out else {
                return TomlError.StringLimitExceeded;
            }
            for _ in qn { out.push('"'); }
            cur.pos = p + qn;
            cur.col = cur.col + (qn as! u32);
            continue;
        }
        if c == '\\' {
            cur.pos = p + 1;
            cur.col = cur.col + 1;
            if toml_ml_skip_line_ending_backslash(src, cur) {
                continue;
            }
            let err = toml_decode_basic_escape(src, cur, out, max_out);
            guard err == TomlError.Ok else { return err; }
            continue;
        }
        if c == '\r' && p + 1 < src.len && src[p + 1] == '\n' {
            guard (out.len as u64) + 1 <= max_out else { return TomlError.StringLimitExceeded; }
            out.push('\n');
            cur.pos = p + 2;
            cur.line = cur.line + 1;
            cur.col = 1;
            continue;
        }
        if c == '\n' {
            guard (out.len as u64) + 1 <= max_out else { return TomlError.StringLimitExceeded; }
            out.push('\n');
            cur.pos = p + 1;
            cur.line = cur.line + 1;
            cur.col = 1;
            continue;
        }
        guard (out.len as u64) + 1 <= max_out else { return TomlError.StringLimitExceeded; }
        out.push(c);
        cur.pos = p + 1;
        cur.col = cur.col + 1;
    }
    return TomlError.UnterminatedString;
}

// Scans a multiline literal string `'''...'''` per TOML 1.0 (trim first nl, CRLF -> LF, zero escapes, up to 5 closing quotes).
checkfree fn toml_scan_ml_literal_str(
    src:     const u8[:],
    cur:     TomlCursor&,
    out:     u8[>..]&,
    max_out: u64,
) -> TomlError {
    let p0 = cur.pos;
    guard p0 >= 0 && p0 <= src.len - 3 && src[p0..p0 + 3] == "'''" else {
        return TomlError.SyntaxError;
    }
    cur.pos = p0 + 3;
    cur.col = cur.col + 3;
    let _ = toml_consume_newline(src, cur);

    loop {
        let p = cur.pos;
        guard p >= 0 && p < src.len else { break; }
        let c = src[p];
        if c == '\'' {
            let qn = toml_count_quotes(src, p, '\'');
            if qn >= 6 {
                return TomlError.SyntaxError;
            }
            if qn >= 3 {
                let extra = qn - 3;
                guard (out.len as u64) + (extra as u64) <= max_out else {
                    return TomlError.StringLimitExceeded;
                }
                for _ in extra { out.push('\''); }
                cur.pos = p + qn;
                cur.col = cur.col + (qn as! u32);
                return TomlError.Ok;
            }
            guard (out.len as u64) + (qn as u64) <= max_out else {
                return TomlError.StringLimitExceeded;
            }
            for _ in qn { out.push('\''); }
            cur.pos = p + qn;
            cur.col = cur.col + (qn as! u32);
            continue;
        }
        if c == '\r' && p + 1 < src.len && src[p + 1] == '\n' {
            guard (out.len as u64) + 1 <= max_out else { return TomlError.StringLimitExceeded; }
            out.push('\n');
            cur.pos = p + 2;
            cur.line = cur.line + 1;
            cur.col = 1;
            continue;
        }
        if c == '\n' {
            guard (out.len as u64) + 1 <= max_out else { return TomlError.StringLimitExceeded; }
            out.push('\n');
            cur.pos = p + 1;
            cur.line = cur.line + 1;
            cur.col = 1;
            continue;
        }
        guard (out.len as u64) + 1 <= max_out else { return TomlError.StringLimitExceeded; }
        out.push(c);
        cur.pos = p + 1;
        cur.col = cur.col + 1;
    }
    return TomlError.UnterminatedString;
}

checkfree inline fn toml_is_val_delim(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == ',' || b == ']' || b == '}'
        || b == '#';
}

// Scans the raw scalar token up to the next value delimiter.
checkfree fn toml_scan_raw_token(src: const u8[:], cur: TomlCursor&) -> const u8[:] {
    let start = cur.pos;
    var p = start;
    guard p >= 0 && p <= src.len else { return ""; }
    while p < src.len && !toml_is_val_delim(src[p]) {
        p = p + 1;
    }
    guard start <= p && p <= src.len else { return ""; }
    cur.pos = p;
    cur.col = cur.col + ((p - start) as! u32);
    return src[start..p];
}

// Detects native TOML date/time literals (`YYYY-MM-DD...` or `HH:MM:SS...`).
checkfree fn toml_looks_like_datetime(tok: const u8[:]) -> bool {
    if tok.len >= 10 && tok[4] == '-' && tok[7] == '-'
        && toml_is_digit(tok[0]) && toml_is_digit(tok[1])
        && toml_is_digit(tok[2]) && toml_is_digit(tok[3])
        && toml_is_digit(tok[5]) && toml_is_digit(tok[6])
        && toml_is_digit(tok[8]) && toml_is_digit(tok[9])
    {
        return true;
    }
    if tok.len >= 8 && tok[2] == ':' && tok[5] == ':'
        && toml_is_digit(tok[0]) && toml_is_digit(tok[1])
        && toml_is_digit(tok[3]) && toml_is_digit(tok[4])
        && toml_is_digit(tok[6]) && toml_is_digit(tok[7])
    {
        return true;
    }
    return false;
}

// Parses an unsigned radix integer (`0x...`, `0o...`, `0b...`) fitting in signed `i64` (0..i64::MAX).
checkfree fn toml_parse_radix_int(digits: const u8[:], base: u64) -> i64, TomlError {
    guard digits.len > 0 else { return 0, TomlError.InvalidNumber; }
    var acc:        u64  = 0;
    var prev_under: bool = true;
    let max_pos: u64 = 9223372036854775807;

    for c in digits {
        if c == '_' {
            guard !prev_under else { return 0, TomlError.InvalidNumber; }
            prev_under = true;
            continue;
        }
        let d, ok = hex_nibble(c);
        guard ok && d < base else { return 0, TomlError.InvalidNumber; }
        let du = d as u64;
        guard acc <= (max_pos - du) / base else { return 0, TomlError.NumberOverflow; }
        acc = acc * base + du;
        prev_under = false;
    }
    guard !prev_under else { return 0, TomlError.InvalidNumber; }
    return acc as! i64, TomlError.Ok;
}

// Parses a signed decimal integer with optional `_` separators and strict leading-zero rejection.
checkfree fn toml_parse_dec_int(tok: const u8[:]) -> i64, TomlError {
    guard tok.len > 0 else { return 0, TomlError.InvalidNumber; }
    var idx: i64  = 0;
    var neg: bool = false;
    if tok[0] == '+' {
        idx = 1;
    } else if tok[0] == '-' {
        neg = true;
        idx = 1;
    }
    guard idx < tok.len && toml_is_digit(tok[idx]) else { return 0, TomlError.InvalidNumber; }
    if tok[idx] == '0' {
        guard idx + 1 == tok.len else { return 0, TomlError.InvalidNumber; }
        return 0, TomlError.Ok;
    }

    var acc:        u64  = 0;
    var prev_under: bool = false;
    let limit:     u64 = if neg { 9223372036854775808 } else { 9223372036854775807 };
    let limit_d10: u64 = limit / 10;
    let limit_rem: u64 = limit % 10;

    for i in idx..tok.len {
        let c = tok[i];
        if c == '_' {
            guard !prev_under else { return 0, TomlError.InvalidNumber; }
            prev_under = true;
            continue;
        }
        guard toml_is_digit(c) else { return 0, TomlError.InvalidNumber; }
        let d = (c - '0') as u64;
        guard acc < limit_d10 || (acc == limit_d10 && d <= limit_rem) else {
            return 0, TomlError.NumberOverflow;
        }
        acc = acc * 10 + d;
        prev_under = false;
    }
    guard !prev_under else { return 0, TomlError.InvalidNumber; }
    if neg {
        if acc == 9223372036854775808 {
            return -9223372036854775807 - 1, TomlError.Ok;
        }
        return -(acc as! i64), TomlError.Ok;
    }
    return acc as! i64, TomlError.Ok;
}

// Validates TOML 1.0 float syntax (stripping legal `_` into `clean`) and rejects `inf`/`nan`.
checkfree fn toml_validate_and_strip_float(tok: const u8[:], clean: u8[..128]&) -> TomlError {
    guard tok.len > 0 && tok.len <= 128 else { return TomlError.InvalidNumber; }
    var i: i64 = 0;
    if tok[i] == '+' || tok[i] == '-' {
        clean.push(tok[i]);
        i = i + 1;
    }
    guard i < tok.len && toml_is_digit(tok[i]) else { return TomlError.InvalidNumber; }

    if tok[i] == '0' {
        clean.push('0');
        i = i + 1;
        guard i < tok.len && (tok[i] == '.' || tok[i] == 'e' || tok[i] == 'E') else {
            return TomlError.InvalidNumber;
        }
    } else {
        var prev_u = false;
        while i < tok.len {
            let c = tok[i];
            if c == '_' {
                guard !prev_u else { return TomlError.InvalidNumber; }
                prev_u = true;
                i = i + 1;
            } else if toml_is_digit(c) {
                clean.push(c);
                prev_u = false;
                i = i + 1;
            } else {
                break;
            }
        }
        guard !prev_u else { return TomlError.InvalidNumber; }
    }

    var has_frac_or_exp = false;
    if i < tok.len && tok[i] == '.' {
        has_frac_or_exp = true;
        clean.push('.');
        i = i + 1;
        guard i < tok.len && toml_is_digit(tok[i]) else { return TomlError.InvalidNumber; }
        var prev_u = false;
        while i < tok.len {
            let c = tok[i];
            if c == '_' {
                guard !prev_u else { return TomlError.InvalidNumber; }
                prev_u = true;
                i = i + 1;
            } else if toml_is_digit(c) {
                clean.push(c);
                prev_u = false;
                i = i + 1;
            } else {
                break;
            }
        }
        guard !prev_u else { return TomlError.InvalidNumber; }
    }

    if i < tok.len && (tok[i] == 'e' || tok[i] == 'E') {
        has_frac_or_exp = true;
        clean.push('e');
        i = i + 1;
        if i < tok.len && (tok[i] == '+' || tok[i] == '-') {
            clean.push(tok[i]);
            i = i + 1;
        }
        guard i < tok.len && toml_is_digit(tok[i]) else { return TomlError.InvalidNumber; }
        var prev_u = false;
        while i < tok.len {
            let c = tok[i];
            if c == '_' {
                guard !prev_u else { return TomlError.InvalidNumber; }
                prev_u = true;
                i = i + 1;
            } else if toml_is_digit(c) {
                clean.push(c);
                prev_u = false;
                i = i + 1;
            } else {
                break;
            }
        }
        guard !prev_u else { return TomlError.InvalidNumber; }
    }

    guard has_frac_or_exp && i == tok.len else { return TomlError.InvalidNumber; }
    return TomlError.Ok;
}

// Parses a TOML numeric token (decimal/hex/oct/bin int or finite f64), rejecting datetimes and inf/nan.
fn toml_parse_number_token(tok: const u8[:]) -> bool, i64, f64, TomlError {
    guard tok.len > 0 else { return false, 0, 0.0, TomlError.InvalidNumber; }

    if tok == "inf" || tok == "+inf" || tok == "-inf"
        || tok == "nan" || tok == "+nan" || tok == "-nan"
    {
        return false, 0, 0.0, TomlError.UnsupportedFloatSpecial;
    }

    if toml_looks_like_datetime(tok) {
        return false, 0, 0.0, TomlError.UnsupportedDatetime;
    }

    if tok.len >= 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'o' || tok[1] == 'b') {
        let base: u64 = if tok[1] == 'x' { 16 } else if tok[1] == 'o' { 8 } else { 2 };
        let v, err = toml_parse_radix_int(tok[2..], base);
        return false, v, 0.0, err;
    }

    var is_flt = false;
    for c in tok {
        if c == '.' || c == 'e' || c == 'E' {
            is_flt = true;
            break;
        }
    }
    if !is_flt {
        let v, err = toml_parse_dec_int(tok);
        return false, v, 0.0, err;
    }

    var clean: u8[..128] = [];
    let verr = toml_validate_and_strip_float(tok, clean);
    guard verr == TomlError.Ok else { return false, 0, 0.0, verr; }
    let fv, ok = parse_flt(clean[..]);
    guard ok else { return false, 0, 0.0, TomlError.InvalidNumber; }
    guard fv == fv && (fv - fv) == 0.0 else {
        return false, 0, 0.0, TomlError.NumberOverflow;
    }
    return true, 0, fv, TomlError.Ok;
}
