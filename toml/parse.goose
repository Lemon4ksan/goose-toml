// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Iterative zero-recursion, zero-local-stack TOML 1.0 subset parser with full table immutability.
namespace toml;

import std;

import .types;
import .lex;

// Holds decoded dotted key path segments in fixed call-stack storage (max 8 segments).
struct KeyPath {
    buf:   u8[..1024]   = [],
    spans: StrSpan[..8] = [],
}

// Parses a quoted key segment (`"..."` or `'...'`) directly into `kp.buf`.
checkfree fn parse_quoted_key(
    src:       const u8[:],
    cur:       Cursor&,
    kp:        KeyPath&,
    start_off: i64,
    max_end:   i64,
    quote:     u8,
) -> Error {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return Error.SyntaxError; }
    let is_triple = p <= src.len - 3 && src[p] == quote && src[p + 1] == quote && src[p + 2] == quote;
    guard !is_triple else { return Error.SyntaxError; }
    let err = if quote == '"' {
        scan_basic_str(src, cur, kp.buf, max_end)
    } else {
        scan_literal_str(src, cur, kp.buf, max_end)
    };
    guard err == Error.Ok else {
        return if err == Error.StringLimitExceeded { Error.KeyLimitExceeded } else { err };
    }
    let klen = kp.buf.len - start_off;
    kp.spans.push(StrSpan { off: start_off as! u32, len: klen as! u32 });
    return Error.Ok;
}

// Parses one simple key segment (bare, basic `"..."`, or literal `'...'`) directly into `kp.buf`.
// Uses zero local data stacks.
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

    if c == '"' || c == '\'' {
        let rem = 1024 - start_off;
        let cap_lim: i64 = if max_len < rem { max_len } else { rem };
        return parse_quoted_key(src, cur, kp, start_off, start_off + cap_lim, c);
    }

    let bare, berr = scan_bare_key(src, cur, max_len);
    guard berr == Error.Ok else { return berr; }
    guard kp.buf.len + bare.len <= 1024 else { return Error.KeyLimitExceeded; }
    kp.buf.append(bare);
    kp.spans.push(StrSpan { off: start_off as! u32, len: bare.len as! u32 });
    return Error.Ok;
}

// Parses trailing `. seg` components after the first segment is already in `kp`.
checkfree fn parse_key_path_tail(
    src:    const u8[:],
    cur:    Cursor&,
    kp:     KeyPath&,
    limits: Limits,
) -> Error {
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
    return parse_key_path_tail(src, cur, kp, limits);
}

// Resolves one intermediate segment under `cur_nid`.
checkfree fn resolve_one_segment(
    doc:       Doc&,
    cur_nid:   u32,
    seg:       const u8[:],
    is_header: bool,
    cur_line:  u32,
    cur_col:   u32,
    limits:    Limits,
) -> u32, Error {
    let found = ht_find(doc, cur_nid, seg);
    if found == NODE_NONE {
        let orig = if is_header { TableOrigin.Implicit } else { TableOrigin.DottedSealed };
        return add_keyed_child(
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
    }

    let fi = found as i64;
    guard fi >= 0 && fi < doc.nodes.len else { return NODE_NONE, Error.SyntaxError; }
    let nd = doc.nodes[fi];

    if nd.kind == ValKind.Table {
        guard nd.origin != TableOrigin.InlineSealed else { return NODE_NONE, Error.TableImmutable; }
        guard is_header || nd.origin != TableOrigin.ExplicitHeader else {
            return NODE_NONE, Error.TableImmutable;
        }
        return found, Error.Ok;
    }

    if nd.kind == ValKind.Array && nd.origin == TableOrigin.ArrayOfTables {
        guard is_header && nd.last_child != NODE_NONE else {
            return NODE_NONE, Error.TableImmutable;
        }
        return nd.last_child, Error.Ok;
    }

    return NODE_NONE, Error.DuplicateKey;
}

// Resolves intermediate path segments `kp[0..seg_count]` starting from `start_nid`.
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
        let next_nid, err = resolve_one_segment(
            doc, cur_nid, seg, is_header, cur_line, cur_col, limits,
        );
        guard err == Error.Ok else { return NODE_NONE, err; }
        cur_nid = next_nid;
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
    guard last_idx >= 0 && last_idx < kp.spans.len else { return NODE_NONE, Error.SyntaxError; }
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
        return NODE_NONE, if nd.origin == TableOrigin.InlineSealed {
            Error.TableImmutable
        } else {
            Error.TableRedefined
        };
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
    guard last_idx >= 0 && last_idx < kp.spans.len else { return NODE_NONE, Error.SyntaxError; }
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

// Pushes direct child table IDs of `first_ch` onto `stack` for iterative sealing.
checkfree fn seal_push_child_tables(doc: const Doc&, first_ch: u32, stack: u32[..64]&) {
    let max_nodes = doc.nodes.len;
    var ch = first_ch;
    for _ in max_nodes {
        if ch == NODE_NONE { break; }
        let ci = ch as i64;
        guard ci >= 0 && ci < doc.nodes.len else { break; }
        if doc.nodes[ci].kind == ValKind.Table && stack.len < 64 {
            stack.push(ch);
        }
        ch = doc.nodes[ci].next_sibling;
    }
}

// Seals all `DottedSealed` descendants inside an inline table upon closing `}`.
checkfree fn seal_inline_subtree(doc: Doc&, root_nid: u32) {
    var stack: u32[..64] = [];
    stack.push(root_nid);
    let max_nodes = doc.nodes.len;
    while stack.len > 0 {
        let top = stack.len - 1;
        guard top >= 0 && top < stack.len else { break; }
        let nid = stack[top];
        stack.pop();
        let ni = nid as i64;
        guard ni >= 0 && ni < max_nodes else { continue; }
        if doc.nodes[ni].kind == ValKind.Table {
            doc.nodes[ni].origin = TableOrigin.InlineSealed;
        }
        seal_push_child_tables(doc, doc.nodes[ni].first_child, stack);
    }
}

// Helper: attaches a node as either keyed child or anonymous array element.
checkfree fn attach_node(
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

// Parses a string value directly into `doc.str_buf` (zero local scratch stack, zero double copy).
checkfree fn parse_string_value(
    doc:        Doc&,
    src:        const u8[:],
    cur:        Cursor&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    vline:      u32,
    vcol:       u32,
    limits:     Limits,
) -> Error {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return Error.SyntaxError; }
    let c = src[p];
    let str_start = doc.str_buf.len;
    let max_end = limits.max_str_bytes as i64;
    var serr = Error.Ok;

    if c == '"' {
        if p <= src.len - 3 && src[p..p + 3] == "\"\"\"" {
            serr = scan_ml_basic_str(src, cur, doc.str_buf, max_end);
        } else {
            serr = scan_basic_str(src, cur, doc.str_buf, max_end);
        }
    } else {
        if p <= src.len - 3 && src[p..p + 3] == "'''" {
            serr = scan_ml_literal_str(src, cur, doc.str_buf, max_end);
        } else {
            serr = scan_literal_str(src, cur, doc.str_buf, max_end);
        }
    }
    guard serr == Error.Ok else { return serr; }
    let slen = doc.str_buf.len - str_start;
    let nd = Node {
        kind:    ValKind.String,
        str_off: str_start as! u32,
        str_len: slen as! u32,
        line:    vline,
        col:     vcol as! u16,
        ..
    };
    let _, aerr = attach_node(doc, parent_nid, has_key, key_slice, nd, limits);
    return aerr;
}

// Parses an unquoted scalar token (`true`/`false`/integer/float) and attaches it.
fn parse_scalar_token_value(
    doc:        Doc&,
    src:        const u8[:],
    cur:        Cursor&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    vline:      u32,
    vcol:       u32,
    limits:     Limits,
) -> Error {
    let tok = scan_raw_token(src, cur);
    guard tok.len > 0 else { return Error.SyntaxError; }

    var nd = Node { line: vline, col: vcol as! u16, .. };
    if tok == "true" || tok == "false" {
        nd.kind = ValKind.Bool;
        nd.bool_val = tok == "true";
    } else {
        let is_flt, iv, fv, nerr = parse_number_token(tok);
        guard nerr == Error.Ok else { return nerr; }
        if is_flt {
            nd.kind = ValKind.Float;
            nd.flt_val = fv;
        } else {
            nd.kind = ValKind.Int;
            nd.int_val = iv;
        }
    }
    let _, aerr = attach_node(doc, parent_nid, has_key, key_slice, nd, limits);
    return aerr;
}

// Parses a scalar value or opens an array / inline-table container and attaches it to `parent_nid`.
fn parse_one_value(
    doc:        Doc&,
    src:        const u8[:],
    cur:        Cursor&,
    parent_nid: u32,
    has_key:    bool,
    key_slice:  const u8[:],
    cur_depth:  i64,
    limits:     Limits,
) -> u32, bool, Error {
    let p = cur.pos;
    guard p >= 0 && p < src.len else { return NODE_NONE, false, Error.SyntaxError; }
    let vline = cur.line;
    let vcol = cur.col;
    let c = src[p];

    if c == '[' || c == '{' {
        guard cur_depth < limits.max_depth else {
            return NODE_NONE, false, Error.DepthLimitExceeded;
        }
        cur.pos = p + 1;
        cur.col = cur.col + 1;
        let is_inl = c == '{';
        let nd = Node {
            kind:   if is_inl { ValKind.Table } else { ValKind.Array },
            origin: if is_inl { TableOrigin.InlineSealed } else { TableOrigin.None },
            line:   vline,
            col:    vcol as! u16,
            ..
        };
        let nid, err = attach_node(doc, parent_nid, has_key, key_slice, nd, limits);
        return nid, is_inl, err;
    }

    if c == '"' || c == '\'' {
        let err = parse_string_value(
            doc, src, cur, parent_nid, has_key, key_slice, vline, vcol, limits,
        );
        return NODE_NONE, false, err;
    }

    let err = parse_scalar_token_value(
        doc, src, cur, parent_nid, has_key, key_slice, vline, vcol, limits,
    );
    return NODE_NONE, false, err;
}

checkfree fn pop_frame_and_mark_parent(frames: ParseFrame[..8]&) {
    frames.pop();
    if frames.len > 0 {
        let pt = frames.len - 1;
        if pt >= 0 && pt < frames.len { frames[pt].expect_sep = true; }
    }
}

// Pushes a newly opened child frame or marks `frames[top].expect_sep = true` (checkfree, 0 kept BCE).
checkfree fn push_or_mark_frame(
    frames:   ParseFrame[..8]&,
    top:      i64,
    open_nid: u32,
    is_inl:   bool,
) -> Error {
    if open_nid != NODE_NONE {
        guard frames.len < MAX_DEPTH else { return Error.DepthLimitExceeded; }
        frames.push(ParseFrame {
            container_nid: open_nid,
            is_inline_tbl: is_inl,
            expect_sep:    false,
        });
        return Error.Ok;
    }
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    frames[top].expect_sep = true;
    return Error.Ok;
}

// Consumes required `,` between inline table entries and rejects trailing commas.
checkfree fn consume_inline_sep(
    src:    const u8[:],
    cur:    Cursor&,
    frames: ParseFrame[..8]&,
    top:    i64,
    cp:     i64,
    ch:     u8,
) -> Error {
    guard ch == ',' else { return Error.SyntaxError; }
    cur.pos = cp + 1;
    cur.col = cur.col + 1;
    skip_ws(src, cur);
    let np = cur.pos;
    guard np >= 0 && np < src.len && src[np] != '}' else { return Error.SyntaxError; }
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    frames[top].expect_sep = false;
    return Error.Ok;
}

// Parses a key path + `=` inside an inline table and resolves its parent table node ID.
checkfree fn parse_inline_key_eq(
    doc:      Doc&,
    src:      const u8[:],
    cur:      Cursor&,
    base_nid: u32,
    kp:       KeyPath&,
    limits:   Limits,
) -> u32, StrSpan, Error {
    let ikerr = parse_key_path(src, cur, kp, limits);
    guard ikerr == Error.Ok else { return NODE_NONE, StrSpan { .. }, ikerr; }
    skip_ws(src, cur);
    let ieq = cur.pos;
    guard ieq >= 0 && ieq < src.len && src[ieq] == '=' else {
        return NODE_NONE, StrSpan { .. }, Error.SyntaxError;
    }
    cur.pos = ieq + 1;
    cur.col = cur.col + 1;
    skip_ws(src, cur);

    let iowner, ioerr = resolve_intermediate(
        doc, base_nid, kp, kp.spans.len - 1, false, cur.line, cur.col, limits,
    );
    guard ioerr == Error.Ok else { return NODE_NONE, StrSpan { .. }, ioerr; }
    let il_idx = kp.spans.len - 1;
    guard il_idx >= 0 && il_idx < kp.spans.len else {
        return NODE_NONE, StrSpan { .. }, Error.SyntaxError;
    }
    return iowner, kp.spans[il_idx], Error.Ok;
}

// Advances one step inside an inline table container on `frames`.
fn step_inline_table_frame(
    doc:    Doc&,
    src:    const u8[:],
    cur:    Cursor&,
    kp:     KeyPath&,
    frames: ParseFrame[..8]&,
    top:    i64,
    limits: Limits,
) -> Error {
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    let frame = frames[top];

    skip_ws(src, cur);
    let cp = cur.pos;
    guard cp >= 0 && cp < src.len else { return Error.SyntaxError; }
    let ch = src[cp];
    if ch == '}' {
        cur.pos = cp + 1;
        cur.col = cur.col + 1;
        seal_inline_subtree(doc, frame.container_nid);
        pop_frame_and_mark_parent(frames);
        return Error.Ok;
    }
    if frame.expect_sep {
        let serr = consume_inline_sep(src, cur, frames, top, cp, ch);
        guard serr == Error.Ok else { return serr; }
    }

    let iowner, lspan, kerr = parse_inline_key_eq(doc, src, cur, frame.container_nid, kp, limits);
    guard kerr == Error.Ok else { return kerr; }
    let ileaf = span_slice(kp.buf[..], lspan);

    let nested_nid, nested_inl, nerr = parse_one_value(
        doc, src, cur, iowner, true, ileaf, frames.len, limits,
    );
    guard nerr == Error.Ok else { return nerr; }
    return push_or_mark_frame(frames, top, nested_nid, nested_inl);
}

// Advances one step inside a TOML array container on `frames`.
fn step_array_frame(
    doc:    Doc&,
    src:    const u8[:],
    cur:    Cursor&,
    frames: ParseFrame[..8]&,
    top:    i64,
    limits: Limits,
) -> Error {
    guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
    let frame = frames[top];

    skip_ws_comment(src, cur);
    let ap = cur.pos;
    guard ap >= 0 && ap < src.len else { return Error.SyntaxError; }
    let ch = src[ap];
    if ch == ']' {
        cur.pos = ap + 1;
        cur.col = cur.col + 1;
        pop_frame_and_mark_parent(frames);
        return Error.Ok;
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
            pop_frame_and_mark_parent(frames);
            return Error.Ok;
        }
    }

    let elem_nid, elem_inl, eerr = parse_one_value(
        doc, src, cur, frame.container_nid, false, "", frames.len, limits,
    );
    guard eerr == Error.Ok else { return eerr; }
    return push_or_mark_frame(frames, top, elem_nid, elem_inl);
}

// Parses the RHS value into `(owner_nid, leaf_key)` and drains any nested containers iteratively.
fn parse_value_into_table(
    doc:       Doc&,
    src:       const u8[:],
    cur:       Cursor&,
    owner_nid: u32,
    leaf_key:  const u8[:],
    kp:        KeyPath&,
    frames:    ParseFrame[..8]&,
    limits:    Limits,
) -> Error {
    let open_nid, is_inl, verr = parse_one_value(
        doc, src, cur, owner_nid, true, leaf_key, 0, limits,
    );
    guard verr == Error.Ok else { return verr; }
    if open_nid == NODE_NONE { return Error.Ok; }

    frames.clear();
    frames.push(ParseFrame {
        container_nid: open_nid,
        is_inline_tbl: is_inl,
        expect_sep:    false,
    });

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else { return Error.SyntaxError; }
        let step_err = if frames[top].is_inline_tbl {
            step_inline_table_frame(doc, src, cur, kp, frames, top, limits)
        } else {
            step_array_frame(doc, src, cur, frames, top, limits)
        };
        guard step_err == Error.Ok else { return step_err; }
    }
    return Error.Ok;
}

// Completes a dotted or quoted key-value statement once its `kp` path has been populated.
fn finish_keyval_from_kp(
    doc:       Doc&,
    src:       const u8[:],
    cur:       Cursor&,
    table_nid: u32,
    kp:        KeyPath&,
    frames:    ParseFrame[..8]&,
    limits:    Limits,
) -> Error {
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
    return parse_value_into_table(doc, src, cur, owner_nid, leaf_key, kp, frames, limits);
}

// Parses a key-value pair inside `table_nid`, taking a zero-copy fast path for simple bare keys.
fn parse_keyval(
    doc:       Doc&,
    src:       const u8[:],
    cur:       Cursor&,
    table_nid: u32,
    kp:        KeyPath&,
    frames:    ParseFrame[..8]&,
    limits:    Limits,
) -> Error {
    let sp = cur.pos;
    guard sp >= 0 && sp < src.len else { return Error.SyntaxError; }

    if is_bare_key_byte(src[sp]) {
        let bare, berr = scan_bare_key(src, cur, limits.max_key_len);
        guard berr == Error.Ok else { return berr; }
        skip_ws(src, cur);
        let ep = cur.pos;
        if ep >= 0 && ep < src.len && src[ep] == '=' {
            cur.pos = ep + 1;
            cur.col = cur.col + 1;
            skip_ws(src, cur);
            return parse_value_into_table(doc, src, cur, table_nid, bare, kp, frames, limits);
        }
        kp.buf.clear();
        kp.spans.clear();
        guard bare.len <= 1024 else { return Error.KeyLimitExceeded; }
        kp.buf.append(bare);
        kp.spans.push(StrSpan { off: 0, len: bare.len as! u32 });
        let terr = parse_key_path_tail(src, cur, kp, limits);
        guard terr == Error.Ok else { return terr; }
        return finish_keyval_from_kp(doc, src, cur, table_nid, kp, frames, limits);
    }

    let kerr = parse_key_path(src, cur, kp, limits);
    guard kerr == Error.Ok else { return kerr; }
    return finish_keyval_from_kp(doc, src, cur, table_nid, kp, frames, limits);
}

// Consumes closing `]` or `]]` of a table header.
checkfree fn consume_header_close(src: const u8[:], cur: Cursor&, is_arr: bool) -> Error {
    let ep = cur.pos;
    if is_arr {
        guard ep >= 0 && ep <= src.len - 2 else { return Error.SyntaxError; }
        let close2 = src[ep..ep + 2];
        guard close2.len == 2 && close2[0] == ']' && close2[1] == ']' else {
            return Error.SyntaxError;
        }
        cur.pos = ep + 2;
        cur.col = cur.col + 2;
        return Error.Ok;
    }
    guard ep >= 0 && ep < src.len && src[ep] == ']' else { return Error.SyntaxError; }
    cur.pos = ep + 1;
    cur.col = cur.col + 1;
    return Error.Ok;
}

// Parses a `[table]` or `[[array]]` header statement and returns the opened table node ID.
checkfree fn parse_table_header(
    doc:       Doc&,
    src:       const u8[:],
    cur:       Cursor&,
    kp:        KeyPath&,
    stmt_line: u32,
    stmt_col:  u32,
    limits:    Limits,
) -> u32, Error {
    let sp = cur.pos;
    guard sp >= 0 && sp < src.len && src[sp] == '[' else { return NODE_NONE, Error.SyntaxError; }
    let is_arr = sp + 1 < src.len && src[sp + 1] == '[';
    let adv: i64 = if is_arr { 2 } else { 1 };
    cur.pos = sp + adv;
    cur.col = cur.col + (adv as! u32);
    skip_ws(src, cur);

    let kerr = parse_key_path(src, cur, kp, limits);
    guard kerr == Error.Ok else { return NODE_NONE, kerr; }
    skip_ws(src, cur);

    let cerr = consume_header_close(src, cur, is_arr);
    guard cerr == Error.Ok else { return NODE_NONE, cerr; }

    let eol_err = expect_eol_or_eof(src, cur);
    guard eol_err == Error.Ok else { return NODE_NONE, eol_err; }

    if is_arr {
        return open_array_table(doc, kp, stmt_line, stmt_col, limits);
    }
    return open_std_table(doc, kp, stmt_line, stmt_col, limits);
}

// Parses a strict TOML 1.0 subset document into flat SoA `doc` with zero local data stacks.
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
    var cur_table: u32 = 0;
    var kp = KeyPath { .. };
    var frames: ParseFrame[..8] = [];

    loop {
        skip_ws_comment(src, cur);
        let sp = cur.pos;
        if sp < 0 || sp >= src.len { break; }

        let stmt_line = cur.line;
        let stmt_col = cur.col;
        if src[sp] == '[' {
            let opened, oerr = parse_table_header(doc, src, cur, kp, stmt_line, stmt_col, limits);
            guard oerr == Error.Ok else {
                return set_err(doc, oerr, cur.line, cur.col);
            }
            cur_table = opened;
            continue;
        }

        let kverr = parse_keyval(doc, src, cur, cur_table, kp, frames, limits);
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
