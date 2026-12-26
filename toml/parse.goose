// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Iterative TOML 1.0 subset parser with full table immutability enforcement and rollback.
namespace toml;

import std;

import .types;
import .lex;

// Holds decoded dotted key path segments in fixed call-stack storage (max 8 segments).
struct KeyPath {
    buf:   u8[..1024]   = [],
    spans: StrSpan[..8] = [],
}

// Parses one simple key segment (bare, basic `"..."`, or literal `'...'`) into `kp`.
checkfree fn parse_simple_key(
    src:     const u8[:],
    cur:     Cursor&,
    kp:      KeyPath&,
    max_len: u16,
) -> Error {
    guard kp.spans.len < MAX_SEGS else { return Error.DepthLimitExceeded; }
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return Error.SyntaxError; }
    let c = src[p];
    let start_off = kp.buf.len;

    if c == '"' {
        guard !(p <= src.len - 3 && src[p..p + 3] == "\"\"\"") else {
            return Error.SyntaxError;
        }
        var tmp: u8[>..] = [];
        let err = scan_basic_str(src, cur, tmp, max_len);
        guard err == Error.Ok else { return err; }
        guard kp.buf.len + tmp.len <= 1024 else { return Error.KeyLimitExceeded; }
        kp.buf.append(tmp[..]);
        kp.spans.push(StrSpan { off: start_off as! u32, len: tmp.len as! u32 });
        return Error.Ok;
    }
    if c == '\'' {
        guard !(p <= src.len - 3 && src[p..p + 3] == "'''") else {
            return Error.SyntaxError;
        }
        var tmp: u8[>..] = [];
        let err = scan_literal_str(src, cur, tmp, max_len);
        guard err == Error.Ok else { return err; }
        guard kp.buf.len + tmp.len <= 1024 else { return Error.KeyLimitExceeded; }
        kp.buf.append(tmp[..]);
        kp.spans.push(StrSpan { off: start_off as! u32, len: tmp.len as! u32 });
        return Error.Ok;
    }

    let bare, berr = scan_bare_key(src, cur, max_len);
    guard berr == Error.Ok else { return berr; }
    guard kp.buf.len + bare.len <= 1024 else { return Error.KeyLimitExceeded; }
    kp.buf.append(bare);
    kp.spans.push(StrSpan { off: start_off as! u32, len: bare.len as! u32 });
    return Error.Ok;
}

// Parses a dotted key path (`k1 . k2 . ...`, up to 8 segments).
checkfree fn parse_key_path(
    src:    const u8[:],
    cur:    Cursor&,
    kp:     KeyPath&,
    limits: Limits,
) -> Error {
    kp.buf.clear();
    kp.spans.clear();

    let first_err = parse_simple_key(src, cur, kp, limits.max_key_len);
    guard first_err == Error.Ok else { return first_err; }

    loop {
        skip_ws(src, cur);
        let p = cur.pos;
        if p >= 0 && p < src.len && src[p] == '.' {
            cur.pos = p + 1;
            cur.col = cur.col + 1;
            skip_ws(src, cur);
            let nerr = parse_simple_key(src, cur, kp, limits.max_key_len);
            guard nerr == Error.Ok else { return nerr; }
            continue;
        }
        break;
    }
    return Error.Ok;
}

// Resolves intermediate path segments `kp[0..count-1]` starting from `start_nid`.
checkfree fn resolve_intermediate(
    doc:       Doc&,
    start_nid: u32,
    kp:        const KeyPath&,
    seg_count: i64,
    is_header: bool,
    cur_line:  u32,
    cur_col:   u32,
    limits:    Limits,
) -> u32, Error {
    var cur_nid = start_nid;
    for i in seg_count {
        guard i >= 0 && i < kp.spans.len else { return NODE_NONE, Error.SyntaxError; }
        let seg = span_slice(kp.buf[..], kp.spans[i]);
        let found = ht_find(doc, cur_nid, seg);
        if found == NODE_NONE {
            let orig = if is_header {
                TableOrigin.Implicit
            } else {
                TableOrigin.DottedSealed
            };
            let created, cerr = add_keyed_child(
                doc,
                cur_nid,
                seg,
                Node {
                    kind:   ValKind.Table,
                    origin: orig,
                    line:   cur_line,
                    col:    cur_col as! u16,
                    ..
                },
                limits,
            );
            guard cerr == Error.Ok else { return NODE_NONE, cerr; }
            cur_nid = created;
            continue;
        }

        let fi = found as i64;
        guard fi >= 0 && fi < doc.nodes.len else { return NODE_NONE, Error.SyntaxError; }
        let nd = doc.nodes[fi];

        if nd.kind == ValKind.Table {
            if nd.origin == TableOrigin.InlineSealed {
                return NODE_NONE, Error.TableImmutable;
            }
            if !is_header {
                if nd.origin == TableOrigin.ExplicitHeader {
                    return NODE_NONE, Error.TableImmutable;
                }
            }
            cur_nid = found;
            continue;
        }

        if nd.kind == ValKind.Array && nd.origin == TableOrigin.ArrayOfTables {
            guard is_header && nd.last_child != NODE_NONE else {
                return NODE_NONE, Error.TableImmutable;
            }
            cur_nid = nd.last_child;
            continue;
        }

        return NODE_NONE, Error.DuplicateKey;
    }
    return cur_nid, Error.Ok;
}

// Opens or creates the target table for `[a.b.c]`, enforcing TOML 1.0 table redefinition rules.
checkfree fn open_std_table(
    doc:      Doc&,
    kp:       const KeyPath&,
    cur_line: u32,
    cur_col:  u32,
    limits:   Limits,
) -> u32, Error {
    guard kp.spans.len > 0 else { return NODE_NONE, Error.SyntaxError; }
    let parent_nid, perr = resolve_intermediate(
        doc, 0, kp, kp.spans.len - 1, true, cur_line, cur_col, limits,
    );
    guard perr == Error.Ok else { return NODE_NONE, perr; }

    let last_idx = kp.spans.len - 1;
    guard last_idx >= 0 && last_idx < kp.spans.len else {
        return NODE_NONE, Error.SyntaxError;
    }
    let leaf = span_slice(kp.buf[..], kp.spans[last_idx]);
    let existing = ht_find(doc, parent_nid, leaf);
    if existing == NODE_NONE {
        return add_keyed_child(
            doc,
            parent_nid,
            leaf,
            Node {
                kind:   ValKind.Table,
                origin: TableOrigin.ExplicitHeader,
                line:   cur_line,
                col:    cur_col as! u16,
                ..
            },
            limits,
        );
    }

    let ei = existing as i64;
    guard ei >= 0 && ei < doc.nodes.len else { return NODE_NONE, Error.SyntaxError; }
    let nd = doc.nodes[ei];
    guard nd.kind == ValKind.Table else { return NODE_NONE, Error.TableRedefined; }
    guard nd.origin == TableOrigin.Implicit else {
        if nd.origin == TableOrigin.InlineSealed {
            return NODE_NONE, Error.TableImmutable;
        }
        return NODE_NONE, Error.TableRedefined;
    }
    doc.nodes[ei].origin = TableOrigin.ExplicitHeader;
    return existing, Error.Ok;
}

// Appends a new table element to `[[a.b.c]]`, creating the `ArrayOfTables` parent if absent.
checkfree fn open_array_table(
    doc:      Doc&,
    kp:       const KeyPath&,
    cur_line: u32,
    cur_col:  u32,
    limits:   Limits,
) -> u32, Error {
    guard kp.spans.len > 0 else { return NODE_NONE, Error.SyntaxError; }
    let parent_nid, perr = resolve_intermediate(
        doc, 0, kp, kp.spans.len - 1, true, cur_line, cur_col, limits,
    );
    guard perr == Error.Ok else { return NODE_NONE, perr; }

    let last_idx = kp.spans.len - 1;
    guard last_idx >= 0 && last_idx < kp.spans.len else {
        return NODE_NONE, Error.SyntaxError;
    }
    let leaf = span_slice(kp.buf[..], kp.spans[last_idx]);
    var arr_nid = ht_find(doc, parent_nid, leaf);

    if arr_nid == NODE_NONE {
        let created, cerr = add_keyed_child(
            doc,
            parent_nid,
            leaf,
            Node {
                kind:   ValKind.Array,
                origin: TableOrigin.ArrayOfTables,
                line:   cur_line,
                col:    cur_col as! u16,
                ..
            },
            limits,
        );
        guard cerr == Error.Ok else { return NODE_NONE, cerr; }
        arr_nid = created;
    } else {
        let ai = arr_nid as i64;
        guard ai >= 0 && ai < doc.nodes.len else { return NODE_NONE, Error.SyntaxError; }
        let nd = doc.nodes[ai];
        guard nd.kind == ValKind.Array && nd.origin == TableOrigin.ArrayOfTables else {
            return NODE_NONE, Error.TableRedefined;
        }
    }

    return alloc_child(
        doc,
        arr_nid,
        Node {
            kind:   ValKind.Table,
            origin: TableOrigin.ExplicitHeader,
            line:   cur_line,
            col:    cur_col as! u16,
            ..
        },
        limits,
    );
}

// Seals all `DottedSealed` descendants inside an inline table upon closing `}`.
checkfree fn seal_inline_subtree(doc: Doc&, root_nid: u32) {
    var stack: u32[..64] = [];
    stack.push(root_nid);
    while stack.len > 0 {
        let top = stack.len - 1;
        guard top >= 0 && top < stack.len else { break; }
        let nid = stack[top];
        stack.pop();
        let ni = nid as i64;
        guard ni >= 0 && ni < doc.nodes.len else { continue; }
        if doc.nodes[ni].kind == ValKind.Table {
            doc.nodes[ni].origin = TableOrigin.InlineSealed;
        }
        var ch = doc.nodes[ni].first_child;
        var guard_steps: i64 = 0;
        while ch != NODE_NONE && guard_steps < doc.nodes.len {
            let ci = ch as i64;
            guard ci >= 0 && ci < doc.nodes.len else { break; }
            if doc.nodes[ci].kind == ValKind.Table && stack.len < 64 {
                stack.push(ch);
            }
            ch = doc.nodes[ci].next_sibling;
            guard_steps = guard_steps + 1;
        }
    }
}

// Parses a scalar value or opens an array / inline-table container and attaches it to `parent_nid`.
fn parse_one_value(
    doc:         Doc&,
    src:         const u8[:],
    cur:         Cursor&,
    parent_nid:  u32,
    has_key:     bool,
    key_slice:   const u8[:],
    cur_depth:   i64,
    limits:      Limits,
    str_scratch: u8[>..]&,
) -> u32, bool, Error {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return NODE_NONE, false, Error.SyntaxError; }
    let vline = cur.line;
    let vcol = cur.col;
    let c = src[p];

    if c == '[' {
        guard cur_depth < limits.max_depth else {
            return NODE_NONE, false, Error.DepthLimitExceeded;
        }
        cur.pos = p + 1;
        cur.col = cur.col + 1;
        let nd = Node {
            kind:   ValKind.Array,
            origin: TableOrigin.None,
            line:   vline,
            col:    vcol as! u16,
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

    if c == '{' {
        guard cur_depth < limits.max_depth else {
            return NODE_NONE, false, Error.DepthLimitExceeded;
        }
        cur.pos = p + 1;
        cur.col = cur.col + 1;
        let nd = Node {
            kind:   ValKind.Table,
            origin: TableOrigin.InlineSealed,
            line:   vline,
            col:    vcol as! u16,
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

    if c == '"' || c == '\'' {
        str_scratch.clear();
        let rem_str: u64 = if (doc.str_buf.len as u64) <= limits.max_str_bytes {
            limits.max_str_bytes - (doc.str_buf.len as u64)
        } else {
            0
        };
        var serr = Error.Ok;
        if c == '"' {
            if p <= src.len - 3 && src[p..p + 3] == "\"\"\"" {
                serr = scan_ml_basic_str(src, cur, str_scratch, rem_str);
            } else {
                serr = scan_basic_str(src, cur, str_scratch, rem_str);
            }
        } else {
            if p <= src.len - 3 && src[p..p + 3] == "'''" {
                serr = scan_ml_literal_str(src, cur, str_scratch, rem_str);
            } else {
                serr = scan_literal_str(src, cur, str_scratch, rem_str);
            }
        }
        guard serr == Error.Ok else { return NODE_NONE, false, serr; }
        let sp, ierr = intern_bytes(doc, str_scratch[..], limits);
        guard ierr == Error.Ok else { return NODE_NONE, false, ierr; }
        let nd = Node {
            kind:    ValKind.String,
            str_off: sp.off,
            str_len: sp.len,
            line:    vline,
            col:     vcol as! u16,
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

    let tok = scan_raw_token(src, cur);
    guard tok.len > 0 else { return NODE_NONE, false, Error.SyntaxError; }

    var nd = Node { line: vline, col: vcol as! u16, .. };
    if tok == "true" || tok == "false" {
        nd.kind = ValKind.Bool;
        nd.bool_val = tok == "true";
    } else {
        let is_flt, iv, fv, nerr = parse_number_token(tok);
        guard nerr == Error.Ok else { return NODE_NONE, false, nerr; }
        if is_flt {
            nd.kind = ValKind.Float;
            nd.flt_val = fv;
        } else {
            nd.kind = ValKind.Int;
            nd.int_val = iv;
        }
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

// Parses a key-value pair inside `table_nid` and iteratively finishes any nested
// arrays and inline tables using a fixed `ParseFrame[..8]` stack (zero recursion).
fn parse_keyval(
    doc:         Doc&,
    src:         const u8[:],
    cur:         Cursor&,
    table_nid:   u32,
    limits:      Limits,
    str_scratch: u8[>..]&,
) -> Error {
    var kp = KeyPath { .. };
    let kerr = parse_key_path(src, cur, kp, limits);
    guard kerr == Error.Ok else { return kerr; }

    skip_ws(src, cur);
    let eq_p = cur.pos;
    guard eq_p >= 0 && eq_p < src.len && src[eq_p] == '=' else { return Error.SyntaxError; }
    cur.pos = eq_p + 1;
    cur.col = cur.col + 1;
    skip_ws(src, cur);

    let owner_nid, oerr = resolve_intermediate(
        doc, table_nid, kp, kp.spans.len - 1, false, cur.line, cur.col, limits,
    );
    guard oerr == Error.Ok else { return oerr; }

    let leaf_idx = kp.spans.len - 1;
    guard leaf_idx >= 0 && leaf_idx < kp.spans.len else { return Error.SyntaxError; }
    let leaf_key = span_slice(kp.buf[..], kp.spans[leaf_idx]);

    var frames: ParseFrame[..8] = [];
    let open_nid, is_inl, verr = parse_one_value(
        doc, src, cur, owner_nid, true, leaf_key, 0, limits, str_scratch,
    );
    guard verr == Error.Ok else { return verr; }
    if open_nid == NODE_NONE {
        return Error.Ok;
    }

    frames.push(ParseFrame {
        container_nid: open_nid,
        is_inline_tbl: is_inl,
        expect_sep:    false,
    });

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
        let frame = frames[top];

        if frame.is_inline_tbl {
            skip_ws(src, cur);
            let cp = cur.pos;
            guard cp >= 0 && cp < src.len else { return Error.SyntaxError; }
            let ch = src[cp];
            if ch == '}' {
                cur.pos = cp + 1;
                cur.col = cur.col + 1;
                seal_inline_subtree(doc, frame.container_nid);
                frames.pop();
                if frames.len > 0 {
                    let pt = frames.len - 1;
                    if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
                }
                continue;
            }
            if frame.expect_sep {
                guard ch == ',' else { return Error.SyntaxError; }
                cur.pos = cp + 1;
                cur.col = cur.col + 1;
                skip_ws(src, cur);
                let np = cur.pos;
                guard np >= 0 && np < src.len && src[np] != '}' else {
                    return Error.SyntaxError;
                }
                frames[top].expect_sep = false;
            }

            var ikp = KeyPath { .. };
            let ikerr = parse_key_path(src, cur, ikp, limits);
            guard ikerr == Error.Ok else { return ikerr; }
            skip_ws(src, cur);
            let ieq = cur.pos;
            guard ieq >= 0 && ieq < src.len && src[ieq] == '=' else {
                return Error.SyntaxError;
            }
            cur.pos = ieq + 1;
            cur.col = cur.col + 1;
            skip_ws(src, cur);

            let iowner, ioerr = resolve_intermediate(
                doc, frame.container_nid, ikp, ikp.spans.len - 1, false, cur.line, cur.col, limits,
            );
            guard ioerr == Error.Ok else { return ioerr; }
            let il_idx = ikp.spans.len - 1;
            guard il_idx >= 0 && il_idx < ikp.spans.len else { return Error.SyntaxError; }
            let ileaf = span_slice(ikp.buf[..], ikp.spans[il_idx]);

            let nested_nid, nested_inl, nerr = parse_one_value(
                doc, src, cur, iowner, true, ileaf, frames.len, limits, str_scratch,
            );
            guard nerr == Error.Ok else { return nerr; }
            if nested_nid != NODE_NONE {
                guard frames.len < MAX_DEPTH else {
                    return Error.DepthLimitExceeded;
                }
                frames.push(ParseFrame {
                    container_nid: nested_nid,
                    is_inline_tbl: nested_inl,
                    expect_sep:    false,
                });
            } else {
                frames[top].expect_sep = true;
            }
            continue;
        }

        skip_ws_comment(src, cur);
        let ap = cur.pos;
        guard ap >= 0 && ap < src.len else { return Error.SyntaxError; }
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
            guard ch == ',' else { return Error.SyntaxError; }
            cur.pos = ap + 1;
            cur.col = cur.col + 1;
            frames[top].expect_sep = false;
            skip_ws_comment(src, cur);
            let nap = cur.pos;
            guard nap >= 0 && nap < src.len else { return Error.SyntaxError; }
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

        let elem_nid, elem_inl, eerr = parse_one_value(
            doc, src, cur, frame.container_nid, false, "", frames.len, limits, str_scratch,
        );
        guard eerr == Error.Ok else { return eerr; }
        if elem_nid != NODE_NONE {
            guard frames.len < MAX_DEPTH else {
                return Error.DepthLimitExceeded;
            }
            frames.push(ParseFrame {
                container_nid: elem_nid,
                is_inline_tbl: elem_inl,
                expect_sep:    false,
            });
        } else {
            frames[top].expect_sep = true;
        }
    }

    return Error.Ok;
}

// Parses a strict TOML 1.0 subset document into flat SoA `doc`.
// Rolls back `doc` cleanly via `defer if !committed` on any error, preserving `(err, err_line, err_col)`.
fn parse(doc: Doc&, src: const u8[:], limits: Limits) -> Error {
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

    var cur = Cursor { .. };
    var cur_table:   u32     = 0;
    var str_scratch: u8[>..] = [];

    loop {
        skip_ws_comment(src, cur);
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
            skip_ws(src, cur);
            var kp = KeyPath { .. };
            let kerr = parse_key_path(src, cur, kp, limits);
            guard kerr == Error.Ok else {
                return set_err(doc, kerr, cur.line, cur.col);
            }
            skip_ws(src, cur);
            let ep = cur.pos;
            if is_arr {
                guard ep >= 0 && ep <= src.len - 2 else {
                    return set_err(doc, Error.SyntaxError, cur.line, cur.col);
                }
                let close2 = src[ep..ep + 2];
                guard close2.len == 2 && close2[0] == ']' && close2[1] == ']' else {
                    return set_err(doc, Error.SyntaxError, cur.line, cur.col);
                }
                cur.pos = ep + 2;
                cur.col = cur.col + 2;
            } else {
                guard ep >= 0 && ep < src.len && src[ep] == ']' else {
                    return set_err(doc, Error.SyntaxError, cur.line, cur.col);
                }
                cur.pos = ep + 1;
                cur.col = cur.col + 1;
            }
            let eol_err = expect_eol_or_eof(src, cur);
            guard eol_err == Error.Ok else {
                return set_err(doc, eol_err, cur.line, cur.col);
            }

            var opened: u32 = NODE_NONE;
            var oerr = Error.Ok;
            if is_arr {
                opened, oerr = open_array_table(doc, kp, stmt_line, stmt_col, limits);
            } else {
                opened, oerr = open_std_table(doc, kp, stmt_line, stmt_col, limits);
            }
            guard oerr == Error.Ok else {
                return set_err(doc, oerr, stmt_line, stmt_col);
            }
            cur_table = opened;
            continue;
        }

        let kverr = parse_keyval(doc, src, cur, cur_table, limits, str_scratch);
        guard kverr == Error.Ok else {
            return set_err(doc, kverr, cur.line, cur.col);
        }
        let eol_err = expect_eol_or_eof(src, cur);
        guard eol_err == Error.Ok else {
            return set_err(doc, eol_err, cur.line, cur.col);
        }
    }

    doc.valid = true;
    committed = true;
    return Error.Ok;
}
