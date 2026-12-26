// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Typed query helpers for `Doc`, child iteration, and sorted-key canonical JSON serializer.
namespace toml;

import std;

import .types;

// Returns the node's key slice inside `doc.str_buf` (empty for root and array elements).
checkfree inline fn node_key(doc: const Doc&, nid: u32) -> const u8[:] {
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return ""; }
    return span_slice(
        doc.str_buf[..],
        StrSpan { off: doc.nodes[ni].key_off, len: doc.nodes[ni].key_len },
    );
}

// Returns the string payload of a `ValKind.String` node.
checkfree fn node_str(doc: const Doc&, nid: u32) -> const u8[:], bool {
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return "", false; }
    guard doc.nodes[ni].kind == ValKind.String else { return "", false; }
    return span_slice(
        doc.str_buf[..],
        StrSpan { off: doc.nodes[ni].str_off, len: doc.nodes[ni].str_len },
    ), true;
}

// Looks up direct child `key` under table `table_nid` returning `(nid, found)`.
checkfree fn get_child(doc: const Doc&, table_nid: u32, key: const u8[:]) -> u32, bool {
    guard doc.valid else { return NODE_NONE, false; }
    let nid = ht_find(doc, table_nid, key);
    guard nid != NODE_NONE else { return NODE_NONE, false; }
    return nid, true;
}

checkfree fn get_table(doc: const Doc&, table_nid: u32, key: const u8[:]) -> u32, bool {
    let nid, ok = get_child(doc, table_nid, key);
    guard ok else { return NODE_NONE, false; }
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len && doc.nodes[ni].kind == ValKind.Table else {
        return NODE_NONE, false;
    }
    return nid, true;
}

checkfree fn get_array(doc: const Doc&, table_nid: u32, key: const u8[:]) -> u32, bool {
    let nid, ok = get_child(doc, table_nid, key);
    guard ok else { return NODE_NONE, false; }
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len && doc.nodes[ni].kind == ValKind.Array else {
        return NODE_NONE, false;
    }
    return nid, true;
}

checkfree fn get_str(doc: const Doc&, table_nid: u32, key: const u8[:]) -> const u8[:], bool {
    let nid, ok = get_child(doc, table_nid, key);
    guard ok else { return "", false; }
    return node_str(doc, nid);
}

checkfree fn get_i64(doc: const Doc&, table_nid: u32, key: const u8[:]) -> i64, bool {
    let nid, ok = get_child(doc, table_nid, key);
    guard ok else { return 0, false; }
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len && doc.nodes[ni].kind == ValKind.Int else {
        return 0, false;
    }
    return doc.nodes[ni].int_val, true;
}

checkfree fn get_f64(doc: const Doc&, table_nid: u32, key: const u8[:]) -> f64, bool {
    let nid, ok = get_child(doc, table_nid, key);
    guard ok else { return 0.0, false; }
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return 0.0, false; }
    if doc.nodes[ni].kind == ValKind.Float {
        return doc.nodes[ni].flt_val, true;
    }
    if doc.nodes[ni].kind == ValKind.Int {
        return doc.nodes[ni].int_val, true;
    }
    return 0.0, false;
}

checkfree fn get_bool(doc: const Doc&, table_nid: u32, key: const u8[:]) -> bool, bool {
    let nid, ok = get_child(doc, table_nid, key);
    guard ok else { return false, false; }
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len && doc.nodes[ni].kind == ValKind.Bool else {
        return false, false;
    }
    return doc.nodes[ni].bool_val, true;
}

// Collects all direct child node IDs of table or array `container_nid` in insertion order.
checkfree fn iter_children(doc: const Doc&, container_nid: u32, out: u32[>..]&) {
    out.clear();
    guard doc.valid else { return; }
    let max_nodes = doc.nodes.len;
    let ci = container_nid as i64;
    guard ci >= 0 && ci < max_nodes else { return; }
    var ch = doc.nodes[ci].first_child;
    for _ in max_nodes {
        if ch == NODE_NONE { break; }
        out.push(ch);
        let ni = ch as i64;
        guard ni >= 0 && ni < max_nodes else { break; }
        ch = doc.nodes[ni].next_sibling;
    }
}

// Lexicographic byte-slice comparison for deterministic canonical JSON key ordering.
checkfree inline fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    if n > 0 && a[0] != b[0] { return a[0] < b[0]; }
    for i in 1..n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

// Picks the larger of `left` and `left + 1` (if `< limit`) by key byte order.
checkfree fn pick_larger_child(doc: const Doc&, nids: const u32[:], left: i64, limit: i64) -> i64 {
    let n = nids.len;
    guard left >= 0 && left < limit && limit <= n else { return left; }
    let right = left + 1;
    if right > left && right < limit
        && bytes_lt(node_key(doc, nids[left]), node_key(doc, nids[right]))
    {
        return right;
    }
    return left;
}

checkfree fn sift_down(doc: const Doc&, nids: u32[:], start: i64, limit: i64) {
    let n = nids.len;
    guard start >= 0 && limit >= 0 && limit <= n else { return; }
    var root = start;
    while root >= 0 && root < limit {
        let left = root * 2 + 1;
        guard left > root && left < limit else { break; }
        let best = pick_larger_child(doc, nids, left, limit);
        guard best >= 0 && best < n else { break; }
        if !bytes_lt(node_key(doc, nids[root]), node_key(doc, nids[best])) { break; }
        let tmp = nids[root];
        nids[root] = nids[best];
        nids[best] = tmp;
        root = best;
    }
}

// Fast insertion sort for small sibling slices (`n <= 32`).
checkfree fn insertion_sort_nids(doc: const Doc&, nids: u32[:]) {
    let n = nids.len;
    for i in 1..n {
        let cur = nids[i];
        let cur_key = node_key(doc, cur);
        var j = i;
        while j > 0 && bytes_lt(cur_key, node_key(doc, nids[j - 1])) {
            nids[j] = nids[j - 1];
            j = j - 1;
        }
        nids[j] = cur;
    }
}

// Sorts sibling table child node IDs by key byte order (insertion sort <= 32, heapsort otherwise).
checkfree fn sort_child_nids(doc: const Doc&, nids: u32[:]) {
    let n = nids.len;
    guard n > 1 else { return; }
    if n <= 32 {
        insertion_sort_nids(doc, nids);
        return;
    }

    var start = n / 2;
    while start > 0 {
        start = start - 1;
        sift_down(doc, nids, start, n);
    }

    var end = n - 1;
    while end > 0 {
        guard end < n else { break; }
        let tmp = nids[end];
        nids[end] = nids[0];
        nids[0] = tmp;
        sift_down(doc, nids, 0, end);
        end = end - 1;
    }
}

fn append_f64_json(out: u8[>..]&, v: f64) {
    if v != v || (v - v) != 0.0 || v == 0.0 {
        out.append("0.0");
        return;
    }
    let start = out.len;
    format(out, v);
    var has_dot_or_exp = false;
    for c in out[start..] {
        if c == '.' || c == 'e' || c == 'E' {
            has_dot_or_exp = true;
            break;
        }
    }
    if !has_dot_or_exp {
        out.append(".0");
    }
}

const EMIT_MODE_LINKED: u8 = 0; // Arrays and <= 1-child tables (zero pool usage)
const EMIT_MODE_POOL:   u8 = 1; // Small/medium tables sorted inside `pool[..256]`
const EMIT_MODE_STREAM: u8 = 2; // Large tables (> pool cap) streamed in key order with O(1) space

struct EmitFrame {
    mode:       u8   = 0,
    is_table:   bool = false,
    pool_start: u16  = 0,
    pool_count: u16  = 0,
    next_idx:   u16  = 0,
    next_nid:   u32  = NODE_NONE,
    first_ch:   u32  = NODE_NONE,
}

struct EmitBuf {
    frames: EmitFrame[..10] = [],
    pool:   u32[..256]      = [],
}

// Finds the lexicographically smallest child key strictly greater than `after_nid` (or smallest overall if `NODE_NONE`).
checkfree fn find_next_sorted_child(doc: const Doc&, first_ch: u32, after_nid: u32) -> u32 {
    let max_nodes = doc.nodes.len;
    let has_after = after_nid != NODE_NONE;
    let after_key = if has_after { node_key(doc, after_nid) } else { "" };
    var best = NODE_NONE;
    var ch = first_ch;
    for _ in max_nodes {
        if ch == NODE_NONE { break; }
        let k = node_key(doc, ch);
        let gt_after = !has_after || bytes_lt(after_key, k);
        if gt_after && (best == NODE_NONE || bytes_lt(k, node_key(doc, best))) {
            best = ch;
        }
        let ci = ch as i64;
        guard ci >= 0 && ci < max_nodes else { break; }
        ch = doc.nodes[ci].next_sibling;
    }
    return best;
}

// Collects children of a small/medium table into `eb.pool`, sorts them, and pushes a pool frame.
checkfree fn push_emit_pool_table(doc: const Doc&, first_ch: u32, eb: EmitBuf&) {
    let max_nodes = doc.nodes.len;
    let st = eb.pool.len;
    var ch = first_ch;
    for _ in max_nodes {
        if ch == NODE_NONE || eb.pool.len >= 256 { break; }
        eb.pool.push(ch);
        let ci = ch as i64;
        guard ci >= 0 && ci < max_nodes else { break; }
        ch = doc.nodes[ci].next_sibling;
    }
    let cnt = eb.pool.len - st;
    if cnt > 1 {
        sort_child_nids(doc, eb.pool[st..eb.pool.len]);
    }
    eb.frames.push(EmitFrame {
        mode:       EMIT_MODE_POOL,
        is_table:   true,
        pool_start: st as! u16,
        pool_count: cnt as! u16,
        next_idx:   0,
        ..
    });
}

// Pushes a container frame (`table` or `array`) for node `nid` onto `eb.frames` without heap/data-stack allocation.
checkfree fn push_emit_container(
    doc:      const Doc&,
    nid:      u32,
    is_table: bool,
    eb:       EmitBuf&,
    out:      u8[>..]&,
) -> Error {
    guard eb.frames.len < 10 else { return Error.DepthLimitExceeded; }
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return Error.SyntaxError; }
    let first_ch = doc.nodes[ni].first_child;
    let ch_count = doc.nodes[ni].child_count;
    out.push(if is_table { '{' } else { '[' });

    if !is_table || ch_count <= 1 {
        eb.frames.push(EmitFrame {
            mode:     EMIT_MODE_LINKED,
            is_table: is_table,
            next_nid: first_ch,
            ..
        });
        return Error.Ok;
    }

    let need = ch_count as i64;
    if need > 256 - eb.pool.len {
        eb.frames.push(EmitFrame {
            mode:     EMIT_MODE_STREAM,
            is_table: true,
            next_nid: NODE_NONE,
            first_ch: first_ch,
            ..
        });
        return Error.Ok;
    }

    push_emit_pool_table(doc, first_ch, eb);
    return Error.Ok;
}

// Advances the top `EmitFrame` and returns `(child_nid, is_first_item, has_child)`.
checkfree fn next_emit_child(doc: const Doc&, eb: EmitBuf&, top: i64) -> u32, bool, bool {
    guard top >= 0 && top < eb.frames.len else { return NODE_NONE, false, false; }
    let fr = eb.frames[top];

    if fr.mode == EMIT_MODE_LINKED {
        if fr.next_nid == NODE_NONE { return NODE_NONE, false, false; }
        let nid = fr.next_nid;
        let ni = nid as i64;
        let nxt = if ni >= 0 && ni < doc.nodes.len { doc.nodes[ni].next_sibling } else { NODE_NONE };
        let first = fr.next_idx == 0;
        eb.frames[top].next_nid = nxt;
        eb.frames[top].next_idx = 1;
        return nid, first, true;
    }

    if fr.mode == EMIT_MODE_POOL {
        if fr.next_idx >= fr.pool_count { return NODE_NONE, false, false; }
        let pidx = (fr.pool_start as i64) + fr.next_idx;
        let first = fr.next_idx == 0;
        eb.frames[top].next_idx = fr.next_idx + 1;
        guard pidx >= 0 && pidx < eb.pool.len else { return NODE_NONE, false, false; }
        return eb.pool[pidx], first, true;
    }

    let nxt = find_next_sorted_child(doc, fr.first_ch, fr.next_nid);
    if nxt == NODE_NONE { return NODE_NONE, false, false; }
    let first = fr.next_nid == NODE_NONE;
    eb.frames[top].next_nid = nxt;
    return nxt, first, true;
}

// Emits a single node's JSON value by node ID (pushing a container frame for tables/arrays).
fn emit_node_value(doc: const Doc&, nid: u32, eb: EmitBuf&, out: u8[>..]&) -> Error {
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return Error.SyntaxError; }
    match doc.nodes[ni].kind {
        Table => { return push_emit_container(doc, nid, true, eb, out); },
        Array => { return push_emit_container(doc, nid, false, eb, out); },
        String => {
            let s = span_slice(
                doc.str_buf[..],
                StrSpan { off: doc.nodes[ni].str_off, len: doc.nodes[ni].str_len },
            );
            json_append_escaped(out, s);
        },
        Int => { format(out, doc.nodes[ni].int_val); },
        Float => { append_f64_json(out, doc.nodes[ni].flt_val); },
        Bool => { out.append(if doc.nodes[ni].bool_val { "true" } else { "false" }); },
    }
    return Error.Ok;
}

// Advances one step of the iterative canonical JSON emitter.
fn emit_step(doc: const Doc&, eb: EmitBuf&, top: i64, out: u8[>..]&) -> Error {
    guard top >= 0 && top < eb.frames.len else { return Error.SyntaxError; }
    let fr_is_tbl = eb.frames[top].is_table;
    let fr_mode = eb.frames[top].mode;
    let fr_pstart = eb.frames[top].pool_start as i64;

    let nid, is_first, has_ch = next_emit_child(doc, eb, top);
    if !has_ch {
        out.push(if fr_is_tbl { '}' } else { ']' });
        if fr_mode == EMIT_MODE_POOL {
            while eb.pool.len > fr_pstart { eb.pool.pop(); }
        }
        eb.frames.pop();
        return Error.Ok;
    }

    if !is_first { out.push(','); }
    if fr_is_tbl {
        json_append_escaped(out, node_key(doc, nid));
        out.push(':');
    }
    return emit_node_value(doc, nid, eb, out);
}

// Serializes `doc` into canonical, sorted-key RFC 8259 JSON without recursion or local data stacks.
fn to_canonical_json(doc: const Doc&, out: u8[>..]&) -> Error {
    out.clear();
    guard doc.valid && doc.nodes.len > 0 else { return Error.SyntaxError; }

    var eb = EmitBuf { .. };
    let rerr = push_emit_container(doc, 0, true, eb, out);
    guard rerr == Error.Ok else { return rerr; }

    while eb.frames.len > 0 {
        let err = emit_step(doc, eb, eb.frames.len - 1, out);
        guard err == Error.Ok else { return err; }
    }
    return Error.Ok;
}
