// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Typed query helpers for `Doc`, child iteration, and sorted-key canonical JSON serializer.
namespace toml;

import std;

import .types;

// Returns the node's key slice inside `doc.str_buf` (empty for root and array elements).
checkfree fn node_key(doc: const Doc&, nid: u32) -> const u8[:] {
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return ""; }
    let nd = doc.nodes[ni];
    return span_slice(doc.str_buf[..], StrSpan { off: nd.key_off, len: nd.key_len });
}

// Returns the string payload of a `ValKind.String` node.
checkfree fn node_str(doc: const Doc&, nid: u32) -> const u8[:], bool {
    let ni = nid as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return "", false; }
    let nd = doc.nodes[ni];
    guard nd.kind == ValKind.String else { return "", false; }
    return span_slice(doc.str_buf[..], StrSpan { off: nd.str_off, len: nd.str_len }), true;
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

checkfree fn get_str(
    doc:       const Doc&,
    table_nid: u32,
    key:       const u8[:],
) -> const u8[:], bool {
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
    let ci = container_nid as i64;
    guard ci >= 0 && ci < doc.nodes.len else { return; }
    var ch = doc.nodes[ci].first_child;
    var steps: i64 = 0;
    while ch != NODE_NONE && steps < doc.nodes.len {
        out.push(ch);
        let ni = ch as i64;
        guard ni >= 0 && ni < doc.nodes.len else { break; }
        ch = doc.nodes[ni].next_sibling;
        steps = steps + 1;
    }
}

// Lexicographic byte-slice comparison for deterministic canonical JSON key ordering.
checkfree fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

checkfree fn sift_down(doc: const Doc&, nids: u32[:], start: i64, limit: i64) {
    guard start >= 0 && limit >= 0 && limit <= nids.len else { return; }
    var root = start;
    while root >= 0 && root < limit {
        let left = root * 2 + 1;
        guard left > root && left < limit else { break; }
        var swap_idx = root;
        if bytes_lt(node_key(doc, nids[swap_idx]), node_key(doc, nids[left])) {
            swap_idx = left;
        }
        let right = left + 1;
        if right > left && right < limit {
            guard swap_idx >= 0 && swap_idx < nids.len else { break; }
            if bytes_lt(node_key(doc, nids[swap_idx]), node_key(doc, nids[right])) {
                swap_idx = right;
            }
        }
        if swap_idx == root { break; }
        guard swap_idx >= 0 && swap_idx < nids.len else { break; }
        let tmp = nids[root];
        nids[root] = nids[swap_idx];
        nids[swap_idx] = tmp;
        root = swap_idx;
    }
}

// Sorts a slice of sibling table child node IDs by key byte order (in-place heapsort, O(N log N)).
checkfree fn sort_child_nids(doc: const Doc&, nids: u32[:]) {
    let n = nids.len;
    guard n > 1 else { return; }

    var start = n / 2;
    while start > 0 {
        start = start - 1;
        sift_down(doc, nids, start, n);
    }

    var end = n - 1;
    while end > 0 {
        guard end < nids.len else { break; }
        let tmp = nids[end];
        nids[end] = nids[0];
        nids[0] = tmp;
        sift_down(doc, nids, 0, end);
        end = end - 1;
    }
}

fn append_f64_json(out: u8[>..]&, v: f64) {
    if v != v || (v - v) != 0.0 {
        out.append("0.0");
        return;
    }
    if v == 0.0 {
        out.append("0.0");
        return;
    }
    let start = out.len;
    format(out, v);
    var has_dot_or_exp = false;
    for i in start..out.len {
        let c = out[i];
        if c == '.' || c == 'e' || c == 'E' {
            has_dot_or_exp = true;
            break;
        }
    }
    if !has_dot_or_exp {
        out.append(".0");
    }
}

struct EmitFrame {
    is_table:  bool = false,
    start_off: i64  = 0,
    count:     i64  = 0,
    next_idx:  i64  = 0,
}

// Serializes `doc` into canonical, sorted-key RFC 8259 JSON without recursion.
fn to_canonical_json(doc: const Doc&, out: u8[>..]&) -> Error {
    out.clear();
    guard doc.valid && doc.nodes.len > 0 else { return Error.SyntaxError; }

    var frames: EmitFrame[..16] = [];
    var pool:   u32[>..]        = [];

    let root_start = pool.len;
    var ch = doc.nodes[0].first_child;
    var steps: i64 = 0;
    while ch != NODE_NONE && steps < doc.nodes.len {
        pool.push(ch);
        let ci = ch as i64;
        guard ci >= 0 && ci < doc.nodes.len else { break; }
        ch = doc.nodes[ci].next_sibling;
        steps = steps + 1;
    }
    let root_count = pool.len - root_start;
    if root_count > 1 {
        sort_child_nids(doc, pool[root_start..pool.len]);
    }
    out.push('{');
    frames.push(EmitFrame {
        is_table:  true,
        start_off: root_start,
        count:     root_count,
        next_idx:  0,
    });

    while frames.len > 0 {
        let top = frames.len - 1;
        guard top >= 0 && top < frames.len else { break; }
        let fr = frames[top];
        if fr.next_idx >= fr.count {
            out.push(if fr.is_table { '}' } else { ']' });
            while pool.len > fr.start_off { pool.pop(); }
            frames.pop();
            continue;
        }

        if fr.next_idx > 0 {
            out.push(',');
        }
        let pidx = fr.start_off + fr.next_idx;
        frames[top].next_idx = fr.next_idx + 1;
        guard pidx >= 0 && pidx < pool.len else { return Error.SyntaxError; }
        let nid = pool[pidx];
        let ni = nid as i64;
        guard ni >= 0 && ni < doc.nodes.len else { return Error.SyntaxError; }
        let nd = doc.nodes[ni];

        if fr.is_table {
            json_append_escaped(out, node_key(doc, nid));
            out.push(':');
        }

        match nd.kind {
            Table => {
                guard frames.len < 16 else { return Error.DepthLimitExceeded; }
                let st = pool.len;
                var sub = nd.first_child;
                var ssteps: i64 = 0;
                while sub != NODE_NONE && ssteps < doc.nodes.len {
                    pool.push(sub);
                    let si = sub as i64;
                    guard si >= 0 && si < doc.nodes.len else { break; }
                    sub = doc.nodes[si].next_sibling;
                    ssteps = ssteps + 1;
                }
                let cnt = pool.len - st;
                if cnt > 1 {
                    sort_child_nids(doc, pool[st..pool.len]);
                }
                out.push('{');
                frames.push(EmitFrame {
                    is_table:  true,
                    start_off: st,
                    count:     cnt,
                    next_idx:  0,
                });
            },
            Array => {
                guard frames.len < 16 else { return Error.DepthLimitExceeded; }
                let st = pool.len;
                var sub = nd.first_child;
                var ssteps: i64 = 0;
                while sub != NODE_NONE && ssteps < doc.nodes.len {
                    pool.push(sub);
                    let si = sub as i64;
                    guard si >= 0 && si < doc.nodes.len else { break; }
                    sub = doc.nodes[si].next_sibling;
                    ssteps = ssteps + 1;
                }
                let cnt = pool.len - st;
                out.push('[');
                frames.push(EmitFrame {
                    is_table:  false,
                    start_off: st,
                    count:     cnt,
                    next_idx:  0,
                });
            },
            String => {
                let s = span_slice(doc.str_buf[..], StrSpan { off: nd.str_off, len: nd.str_len });
                json_append_escaped(out, s);
            },
            Int => {
                format(out, nd.int_val);
            },
            Float => {
                append_f64_json(out, nd.flt_val);
            },
            Bool => {
                out.append(if nd.bool_val { "true" } else { "false" });
            },
        }
    }

    return Error.Ok;
}
