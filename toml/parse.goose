// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Iterative TOML 1.0 subset parser with full table immutability enforcement and rollback.
namespace toml;

import std;

import .types;
import .lex;

// Holds decoded dotted key path segments in fixed call-stack storage (max 8 segments).
struct TomlKeyPath {
    buf:   u8[..1024]   = [],
    spans: StrSpan[..8] = [],
}

// Parses one simple key segment (bare, basic `"..."`, or literal `'...'`) into `kp`.
checkfree fn toml_parse_simple_key(
    src:     const u8[:],
    cur:     TomlCursor&,
    kp:      TomlKeyPath&,
    max_len: u16,
) -> TomlError {
    guard kp.spans.len < TOML_MAX_SEGS else { return TomlError.DepthLimitExceeded; }
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return TomlError.SyntaxError; }
    let c = src[p];
    let start_off = kp.buf.len;

    if c == '"' {
        guard !(p <= src.len - 3 && src[p..p + 3] == "\"\"\"") else {
            return TomlError.SyntaxError;
        }
        var tmp: u8[>..] = [];
        let err = toml_scan_basic_str(src, cur, tmp, max_len);
        guard err == TomlError.Ok else { return err; }
        guard kp.buf.len + tmp.len <= 1024 else { return TomlError.KeyLimitExceeded; }
        kp.buf.append(tmp[..]);
        kp.spans.push(StrSpan { off: start_off as! u32, len: tmp.len as! u32 });
        return TomlError.Ok;
    }
    if c == '\'' {
        guard !(p <= src.len - 3 && src[p..p + 3] == "'''") else {
            return TomlError.SyntaxError;
        }
        var tmp: u8[>..] = [];
        let err = toml_scan_literal_str(src, cur, tmp, max_len);
        guard err == TomlError.Ok else { return err; }
        guard kp.buf.len + tmp.len <= 1024 else { return TomlError.KeyLimitExceeded; }
        kp.buf.append(tmp[..]);
        kp.spans.push(StrSpan { off: start_off as! u32, len: tmp.len as! u32 });
        return TomlError.Ok;
    }

    let bare, berr = toml_scan_bare_key(src, cur, max_len);
    guard berr == TomlError.Ok else { return berr; }
    guard kp.buf.len + bare.len <= 1024 else { return TomlError.KeyLimitExceeded; }
    kp.buf.append(bare);
    kp.spans.push(StrSpan { off: start_off as! u32, len: bare.len as! u32 });
    return TomlError.Ok;
}

// Parses a dotted key path (`k1 . k2 . ...`, up to 8 segments).
checkfree fn toml_parse_key_path(
    src:    const u8[:],
    cur:    TomlCursor&,
    kp:     TomlKeyPath&,
    limits: TomlLimits,
) -> TomlError {
    kp.buf.clear();
    kp.spans.clear();

    let first_err = toml_parse_simple_key(src, cur, kp, limits.max_key_len);
    guard first_err == TomlError.Ok else { return first_err; }

    loop {
        toml_skip_ws(src, cur);
        let p = cur.pos;
        if p >= 0 && p < src.len && src[p] == '.' {
            cur.pos = p + 1;
            cur.col = cur.col + 1;
            toml_skip_ws(src, cur);
            let nerr = toml_parse_simple_key(src, cur, kp, limits.max_key_len);
            guard nerr == TomlError.Ok else { return nerr; }
            continue;
        }
        break;
    }
    return TomlError.Ok;
}

// Resolves intermediate path segments `kp[0..count-1]` starting from `start_nid`.
checkfree fn toml_resolve_intermediate(
    doc:       TomlDoc&,
    start_nid: u32,
    kp:        const TomlKeyPath&,
    seg_count: i64,
    is_header: bool,
    cur_line:  u32,
    cur_col:   u32,
    limits:    TomlLimits,
) -> u32, TomlError {
    var cur_nid = start_nid;
    for i in seg_count {
        guard i >= 0 && i < kp.spans.len else { return TOML_NODE_NONE, TomlError.SyntaxError; }
        let seg = span_slice(kp.buf[..], kp.spans[i]);
        let found = toml_ht_find(doc, cur_nid, seg);
        if found == TOML_NODE_NONE {
            let orig = if is_header {
                TomlTableOrigin.Implicit
            } else {
                TomlTableOrigin.DottedSealed
            };
            let created, cerr = toml_add_keyed_child(
                doc,
                cur_nid,
                seg,
                TomlNode {
                    kind:   TomlValKind.Table,
                    origin: orig,
                    line:   cur_line,
                    col:    cur_col as! u16,
                    ..
                },
                limits,
            );
            guard cerr == TomlError.Ok else { return TOML_NODE_NONE, cerr; }
            cur_nid = created;
            continue;
        }

        let fi = found as i64;
        guard fi >= 0 && fi < doc.nodes.len else { return TOML_NODE_NONE, TomlError.SyntaxError; }
        let nd = doc.nodes[fi];

        if nd.kind == TomlValKind.Table {
            if nd.origin == TomlTableOrigin.InlineSealed {
                return TOML_NODE_NONE, TomlError.TableImmutable;
            }
            if !is_header {
                if nd.origin == TomlTableOrigin.ExplicitHeader {
                    return TOML_NODE_NONE, TomlError.TableImmutable;
                }
            }
            cur_nid = found;
            continue;
        }

        if nd.kind == TomlValKind.Array && nd.origin == TomlTableOrigin.ArrayOfTables {
            guard is_header && nd.last_child != TOML_NODE_NONE else {
                return TOML_NODE_NONE, TomlError.TableImmutable;
            }
            cur_nid = nd.last_child;
            continue;
        }

        return TOML_NODE_NONE, TomlError.DuplicateKey;
    }
    return cur_nid, TomlError.Ok;
}

// Opens or creates the target table for `[a.b.c]`, enforcing TOML 1.0 table redefinition rules.
checkfree fn toml_open_std_table(
    doc:      TomlDoc&,
    kp:       const TomlKeyPath&,
    cur_line: u32,
    cur_col:  u32,
    limits:   TomlLimits,
) -> u32, TomlError {
    guard kp.spans.len > 0 else { return TOML_NODE_NONE, TomlError.SyntaxError; }
    let parent_nid, perr = toml_resolve_intermediate(
        doc, 0, kp, kp.spans.len - 1, true, cur_line, cur_col, limits,
    );
    guard perr == TomlError.Ok else { return TOML_NODE_NONE, perr; }

    let last_idx = kp.spans.len - 1;
    guard last_idx >= 0 && last_idx < kp.spans.len else {
        return TOML_NODE_NONE, TomlError.SyntaxError;
    }
    let leaf = span_slice(kp.buf[..], kp.spans[last_idx]);
    let existing = toml_ht_find(doc, parent_nid, leaf);
    if existing == TOML_NODE_NONE {
        return toml_add_keyed_child(
            doc,
            parent_nid,
            leaf,
            TomlNode {
                kind:   TomlValKind.Table,
                origin: TomlTableOrigin.ExplicitHeader,
                line:   cur_line,
                col:    cur_col as! u16,
                ..
            },
            limits,
        );
    }

    let ei = existing as i64;
    guard ei >= 0 && ei < doc.nodes.len else { return TOML_NODE_NONE, TomlError.SyntaxError; }
    let nd = doc.nodes[ei];
    guard nd.kind == TomlValKind.Table else { return TOML_NODE_NONE, TomlError.TableRedefined; }
    guard nd.origin == TomlTableOrigin.Implicit else {
        if nd.origin == TomlTableOrigin.InlineSealed {
            return TOML_NODE_NONE, TomlError.TableImmutable;
        }
        return TOML_NODE_NONE, TomlError.TableRedefined;
    }
    doc.nodes[ei].origin = TomlTableOrigin.ExplicitHeader;
    return existing, TomlError.Ok;
}

// Appends a new table element to `[[a.b.c]]`, creating the `ArrayOfTables` parent if absent.
checkfree fn toml_open_array_table(
    doc:      TomlDoc&,
    kp:       const TomlKeyPath&,
    cur_line: u32,
    cur_col:  u32,
    limits:   TomlLimits,
) -> u32, TomlError {
    guard kp.spans.len > 0 else { return TOML_NODE_NONE, TomlError.SyntaxError; }
    let parent_nid, perr = toml_resolve_intermediate(
        doc, 0, kp, kp.spans.len - 1, true, cur_line, cur_col, limits,
    );
    guard perr == TomlError.Ok else { return TOML_NODE_NONE, perr; }

    let last_idx = kp.spans.len - 1;
    guard last_idx >= 0 && last_idx < kp.spans.len else {
        return TOML_NODE_NONE, TomlError.SyntaxError;
    }
    let leaf = span_slice(kp.buf[..], kp.spans[last_idx]);
    var arr_nid = toml_ht_find(doc, parent_nid, leaf);

    if arr_nid == TOML_NODE_NONE {
        let created, cerr = toml_add_keyed_child(
            doc,
            parent_nid,
            leaf,
            TomlNode {
                kind:   TomlValKind.Array,
                origin: TomlTableOrigin.ArrayOfTables,
                line:   cur_line,
                col:    cur_col as! u16,
                ..
            },
            limits,
        );
        guard cerr == TomlError.Ok else { return TOML_NODE_NONE, cerr; }
        arr_nid = created;
    } else {
        let ai = arr_nid as i64;
        guard ai >= 0 && ai < doc.nodes.len else { return TOML_NODE_NONE, TomlError.SyntaxError; }
        let nd = doc.nodes[ai];
        guard nd.kind == TomlValKind.Array && nd.origin == TomlTableOrigin.ArrayOfTables else {
            return TOML_NODE_NONE, TomlError.TableRedefined;
        }
    }

    return toml_alloc_child(
        doc,
        arr_nid,
        TomlNode {
            kind:   TomlValKind.Table,
            origin: TomlTableOrigin.ExplicitHeader,
            line:   cur_line,
            col:    cur_col as! u16,
            ..
        },
        limits,
    );
}

// Seals all `DottedSealed` descendants inside an inline table upon closing `}`.
checkfree fn toml_seal_inline_subtree(doc: TomlDoc&, root_nid: u32) {
    var stack: u32[..64] = [];
    stack.push(root_nid);
    while stack.len > 0 {
        let top = stack.len - 1;
        guard top >= 0 && top < stack.len else { break; }
        let nid = stack[top];
        stack.pop();
        let ni = nid as i64;
        guard ni >= 0 && ni < doc.nodes.len else { continue; }
        if doc.nodes[ni].kind == TomlValKind.Table {
            doc.nodes[ni].origin = TomlTableOrigin.InlineSealed;
        }
        var ch = doc.nodes[ni].first_child;
        var guard_steps: i64 = 0;
        while ch != TOML_NODE_NONE && guard_steps < doc.nodes.len {
            let ci = ch as i64;
            guard ci >= 0 && ci < doc.nodes.len else { break; }
            if doc.nodes[ci].kind == TomlValKind.Table && stack.len < 64 {
                stack.push(ch);
            }
            ch = doc.nodes[ci].next_sibling;
            guard_steps = guard_steps + 1;
        }
    }
}

// Parses a scalar value or opens an array / inline-table container and attaches it to `parent_nid`.
fn toml_parse_one_value(
    doc:         TomlDoc&,
    src:         const u8[:],
    cur:         TomlCursor&,
    parent_nid:  u32,
    has_key:     bool,
    key_slice:   const u8[:],
    cur_depth:   i64,
    limits:      TomlLimits,
    str_scratch: u8[>..]&,
) -> u32, bool, TomlError {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return TOML_NODE_NONE, false, TomlError.SyntaxError; }
    let vline = cur.line;
    let vcol = cur.col;
    let c = src[p];

    if c == '[' {
        guard cur_depth < limits.max_depth else {
            return TOML_NODE_NONE, false, TomlError.DepthLimitExceeded;
        }
        cur.pos = p + 1;
        cur.col = cur.col + 1;
        let nd = TomlNode {
            kind:   TomlValKind.Array,
            origin: TomlTableOrigin.None,
            line:   vline,
            col:    vcol as! u16,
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

    if c == '{' {
        guard cur_depth < limits.max_depth else {
            return TOML_NODE_NONE, false, TomlError.DepthLimitExceeded;
        }
        cur.pos = p + 1;
        cur.col = cur.col + 1;
        let nd = TomlNode {
            kind:   TomlValKind.Table,
            origin: TomlTableOrigin.InlineSealed,
            line:   vline,
            col:    vcol as! u16,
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

    if c == '"' || c == '\'' {
        str_scratch.clear();
        let rem_str: u64 = if (doc.str_buf.len as u64) <= limits.max_str_bytes {
            limits.max_str_bytes - (doc.str_buf.len as u64)
        } else {
            0
        };
        var serr = TomlError.Ok;
        if c == '"' {
            if p <= src.len - 3 && src[p..p + 3] == "\"\"\"" {
                serr = toml_scan_ml_basic_str(src, cur, str_scratch, rem_str);
            } else {
                serr = toml_scan_basic_str(src, cur, str_scratch, rem_str);
            }
        } else {
            if p <= src.len - 3 && src[p..p + 3] == "'''" {
                serr = toml_scan_ml_literal_str(src, cur, str_scratch, rem_str);
            } else {
                serr = toml_scan_literal_str(src, cur, str_scratch, rem_str);
            }
        }
        guard serr == TomlError.Ok else { return TOML_NODE_NONE, false, serr; }
        let sp, ierr = toml_intern_bytes(doc, str_scratch[..], limits);
        guard ierr == TomlError.Ok else { return TOML_NODE_NONE, false, ierr; }
        let nd = TomlNode {
            kind:    TomlValKind.String,
            str_off: sp.off,
            str_len: sp.len,
            line:    vline,
            col:     vcol as! u16,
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

    let tok = toml_scan_raw_token(src, cur);
    guard tok.len > 0 else { return TOML_NODE_NONE, false, TomlError.SyntaxError; }

    var nd = TomlNode { line: vline, col: vcol as! u16, .. };
    if tok == "true" || tok == "false" {
        nd.kind = TomlValKind.Bool;
        nd.bool_val = tok == "true";
    } else {
        let is_flt, iv, fv, nerr = toml_parse_number_token(tok);
        guard nerr == TomlError.Ok else { return TOML_NODE_NONE, false, nerr; }
        if is_flt {
            nd.kind = TomlValKind.Float;
            nd.flt_val = fv;
        } else {
            nd.kind = TomlValKind.Int;
            nd.int_val = iv;
        }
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

// Parses a key-value pair inside `table_nid` and iteratively finishes any nested
// arrays and inline tables using a fixed `TomlParseFrame[..8]` stack (zero recursion).
fn toml_parse_keyval(
    doc:         TomlDoc&,
    src:         const u8[:],
    cur:         TomlCursor&,
    table_nid:   u32,
    limits:      TomlLimits,
    str_scratch: u8[>..]&,
) -> TomlError {
    var kp = TomlKeyPath { .. };
    let kerr = toml_parse_key_path(src, cur, kp, limits);
    guard kerr == TomlError.Ok else { return kerr; }

    toml_skip_ws(src, cur);
    let eq_p = cur.pos;
    guard eq_p >= 0 && eq_p < src.len && src[eq_p] == '=' else { return TomlError.SyntaxError; }
    cur.pos = eq_p + 1;
    cur.col = cur.col + 1;
    toml_skip_ws(src, cur);

    let owner_nid, oerr = toml_resolve_intermediate(
        doc, table_nid, kp, kp.spans.len - 1, false, cur.line, cur.col, limits,
    );
    guard oerr == TomlError.Ok else { return oerr; }

    let leaf_idx = kp.spans.len - 1;
    guard leaf_idx >= 0 && leaf_idx < kp.spans.len else { return TomlError.SyntaxError; }
    let leaf_key = span_slice(kp.buf[..], kp.spans[leaf_idx]);

    var frames: TomlParseFrame[..8] = [];
    let open_nid, is_inl, verr = toml_parse_one_value(
        doc, src, cur, owner_nid, true, leaf_key, 0, limits, str_scratch,
    );
    guard verr == TomlError.Ok else { return verr; }
    if open_nid == TOML_NODE_NONE {
        return TomlError.Ok;
    }

    frames.push(TomlParseFrame {
        container_nid: open_nid,
        is_inline_tbl: is_inl,
        expect_sep:    false,
    });

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else { return TomlError.SyntaxError; }
        let frame = frames[top];

        if frame.is_inline_tbl {
            toml_skip_ws(src, cur);
            let cp = cur.pos;
            guard cp >= 0 && cp < src.len else { return TomlError.SyntaxError; }
            let ch = src[cp];
            if ch == '}' {
                cur.pos = cp + 1;
                cur.col = cur.col + 1;
                toml_seal_inline_subtree(doc, frame.container_nid);
                frames.pop();
                if frames.len > 0 {
                    let pt = frames.len - 1;
                    if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
                }
                continue;
            }
            if frame.expect_sep {
                guard ch == ',' else { return TomlError.SyntaxError; }
                cur.pos = cp + 1;
                cur.col = cur.col + 1;
                toml_skip_ws(src, cur);
                let np = cur.pos;
                guard np >= 0 && np < src.len && src[np] != '}' else {
                    return TomlError.SyntaxError;
                }
                frames[top].expect_sep = false;
            }

            var ikp = TomlKeyPath { .. };
            let ikerr = toml_parse_key_path(src, cur, ikp, limits);
            guard ikerr == TomlError.Ok else { return ikerr; }
            toml_skip_ws(src, cur);
            let ieq = cur.pos;
            guard ieq >= 0 && ieq < src.len && src[ieq] == '=' else {
                return TomlError.SyntaxError;
            }
            cur.pos = ieq + 1;
            cur.col = cur.col + 1;
            toml_skip_ws(src, cur);

            let iowner, ioerr = toml_resolve_intermediate(
                doc, frame.container_nid, ikp, ikp.spans.len - 1, false, cur.line, cur.col, limits,
            );
            guard ioerr == TomlError.Ok else { return ioerr; }
            let il_idx = ikp.spans.len - 1;
            guard il_idx >= 0 && il_idx < ikp.spans.len else { return TomlError.SyntaxError; }
            let ileaf = span_slice(ikp.buf[..], ikp.spans[il_idx]);

            let nested_nid, nested_inl, nerr = toml_parse_one_value(
                doc, src, cur, iowner, true, ileaf, frames.len, limits, str_scratch,
            );
            guard nerr == TomlError.Ok else { return nerr; }
            if nested_nid != TOML_NODE_NONE {
                guard frames.len < TOML_MAX_DEPTH else {
                    return TomlError.DepthLimitExceeded;
                }
                frames.push(TomlParseFrame {
                    container_nid: nested_nid,
                    is_inline_tbl: nested_inl,
                    expect_sep:    false,
                });
            } else {
                frames[top].expect_sep = true;
            }
            continue;
        }

        toml_skip_ws_comment(src, cur);
        let ap = cur.pos;
        guard ap >= 0 && ap < src.len else { return TomlError.SyntaxError; }
        let ch = src[ap];
        if ch == ']' {
            cur.pos = ap + 1;
            cur.col = cur.col + 1;
            frames.pop();
            if frames.len > 0 {
                let pt = frames.len - 1;
                if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
            }
            continue;
        }
        if frame.expect_sep {
            guard ch == ',' else { return TomlError.SyntaxError; }
            cur.pos = ap + 1;
            cur.col = cur.col + 1;
            frames[top].expect_sep = false;
            toml_skip_ws_comment(src, cur);
            let nap = cur.pos;
            guard nap >= 0 && nap < src.len else { return TomlError.SyntaxError; }
            if src[nap] == ']' {
                cur.pos = nap + 1;
                cur.col = cur.col + 1;
                frames.pop();
                if frames.len > 0 {
                    let pt = frames.len - 1;
                    if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
                }
                continue;
            }
        }

        let elem_nid, elem_inl, eerr = toml_parse_one_value(
            doc, src, cur, frame.container_nid, false, "", frames.len, limits, str_scratch,
        );
        guard eerr == TomlError.Ok else { return eerr; }
        if elem_nid != TOML_NODE_NONE {
            guard frames.len < TOML_MAX_DEPTH else {
                return TomlError.DepthLimitExceeded;
            }
            frames.push(TomlParseFrame {
                container_nid: elem_nid,
                is_inline_tbl: elem_inl,
                expect_sep:    false,
            });
        } else {
            frames[top].expect_sep = true;
        }
    }

    return TomlError.Ok;
}

// Parses a strict TOML 1.0 subset document into flat SoA `doc`.
// Rolls back `doc` cleanly via `defer if !committed` on any error, preserving `(err, err_line, err_col)`.
fn toml_parse(doc: TomlDoc&, src: const u8[:], limits: TomlLimits) -> TomlError {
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

    var cur = TomlCursor { .. };
    var cur_table:   u32     = 0;
    var str_scratch: u8[>..] = [];

    loop {
        toml_skip_ws_comment(src, cur);
        let sp = cur.pos;
        if sp < 0 || sp >= src.len { break; }

        let stmt_line = cur.line;
        let stmt_col = cur.col;
        let c = src[sp];

        if c == '[' {
            let is_arr = sp + 1 < src.len && src[sp + 1] == '[';
            if is_arr {
                cur.pos = sp + 2;
                cur.col = cur.col + 2;
            } else {
                cur.pos = sp + 1;
                cur.col = cur.col + 1;
            }
            toml_skip_ws(src, cur);
            var kp = TomlKeyPath { .. };
            let kerr = toml_parse_key_path(src, cur, kp, limits);
            guard kerr == TomlError.Ok else {
                return toml_set_err(doc, kerr, cur.line, cur.col);
            }
            toml_skip_ws(src, cur);
            let ep = cur.pos;
            if is_arr {
                guard ep >= 0 && ep <= src.len - 2 else {
                    return toml_set_err(doc, TomlError.SyntaxError, cur.line, cur.col);
                }
                let close2 = src[ep..ep + 2];
                guard close2.len == 2 && close2[0] == ']' && close2[1] == ']' else {
                    return toml_set_err(doc, TomlError.SyntaxError, cur.line, cur.col);
                }
                cur.pos = ep + 2;
                cur.col = cur.col + 2;
            } else {
                guard ep >= 0 && ep < src.len && src[ep] == ']' else {
                    return toml_set_err(doc, TomlError.SyntaxError, cur.line, cur.col);
                }
                cur.pos = ep + 1;
                cur.col = cur.col + 1;
            }
            let eol_err = toml_expect_eol_or_eof(src, cur);
            guard eol_err == TomlError.Ok else {
                return toml_set_err(doc, eol_err, cur.line, cur.col);
            }

            var opened: u32 = TOML_NODE_NONE;
            var oerr = TomlError.Ok;
            if is_arr {
                opened, oerr = toml_open_array_table(doc, kp, stmt_line, stmt_col, limits);
            } else {
                opened, oerr = toml_open_std_table(doc, kp, stmt_line, stmt_col, limits);
            }
            guard oerr == TomlError.Ok else {
                return toml_set_err(doc, oerr, stmt_line, stmt_col);
            }
            cur_table = opened;
            continue;
        }

        let kverr = toml_parse_keyval(doc, src, cur, cur_table, limits, str_scratch);
        guard kverr == TomlError.Ok else {
            return toml_set_err(doc, kverr, cur.line, cur.col);
        }
        let eol_err = toml_expect_eol_or_eof(src, cur);
        guard eol_err == TomlError.Ok else {
            return toml_set_err(doc, eol_err, cur.line, cur.col);
        }
    }

    doc.valid = true;
    committed = true;
    return TomlError.Ok;
}
