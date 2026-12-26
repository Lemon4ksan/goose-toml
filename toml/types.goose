// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Flat SoA arena types, limits, byte classification LUT, SWAR byte helpers,
// and generation-tagged 16,384-slot open-addressing key hash table for TOML 1.0.
namespace toml;

import std;

const NODE_NONE: u32 = 0xFFFFFFFF;
const HT_EMPTY:  u32 = 0xFFFFFFFF;
const MAX_DEPTH: u8  = 8;
const MAX_SEGS:  i64 = 8;

const SWAR_LO_BITS: u64 = 0x0101010101010101;
const SWAR_HI_BITS: u64 = 0x8080808080808080;

// Zero-copy byte span referencing a flat byte buffer or string pool.
struct StrSpan {
    off: u32 = 0,
    len: u32 = 0,
}

// Slices `buf[sp.off .. sp.off + sp.len]` with 64-bit checked bounds; returns empty on overflow.
checkfree inline fn span_slice(buf: const u8[:], sp: StrSpan) -> const u8[:] {
    let off = sp.off as i64;
    let len = sp.len as i64;
    let end = off + len;
    guard off >= 0 && off <= end && end <= buf.len else { return ""; }
    return buf[off..end];
}

// Loads 8 little-endian bytes from `b[off..off+8]` without retained bounds checks.
checkfree inline fn read_le_u64(b: const u8[:], off: i64) -> u64 {
    guard off >= 0 && off <= b.len - 8 else { return 0; }
    let s = b[off..off + 8];
    guard s.len == 8 else { return 0; }
    let lo: u64 = s[0]
        | ((s[1] as u64) << 8)
        | ((s[2] as u64) << 16)
        | ((s[3] as u64) << 24);
    let hi: u64 = s[4]
        | ((s[5] as u64) << 8)
        | ((s[6] as u64) << 16)
        | ((s[7] as u64) << 24);
    return lo | (hi << 32);
}

// Returns a mask with 0x80 set in every lane of `word` equal to `byte` (zero borrow/underflow).
checkfree inline fn swar_eq_mask(word: u64, byte: u8) -> u64 {
    let x = word ^ (byte * SWAR_LO_BITS);
    let lo7 = ~SWAR_HI_BITS;
    return (~(((x & lo7) + lo7) | x)) & SWAR_HI_BITS;
}

// Returns a mask with 0x80 set in every lane of `word` with value `< 0x20` or `>= 0x7F` (zero borrow/carry).
checkfree inline fn swar_ctrl_or_non_ascii_mask(word: u64) -> u64 {
    let lo7 = word & (~SWAR_HI_BITS);
    let hi_or_del = (lo7 + SWAR_LO_BITS) | word;
    let low_ctrl = ~((word | SWAR_HI_BITS) - (0x20 * SWAR_LO_BITS));
    return (hi_or_del | low_ctrl) & SWAR_HI_BITS;
}

// Returns a mask with 0x80 set in every lane of `word` with value `< 0x20` (ASCII control only, zero borrow).
checkfree inline fn swar_ascii_ctrl_mask(word: u64) -> u64 {
    return (~((word | SWAR_HI_BITS) - (0x20 * SWAR_LO_BITS))) & (~word) & SWAR_HI_BITS;
}

// Parses one ASCII hexadecimal digit into 0..15.
checkfree fn hex_nibble(c: u8) -> u8, bool {
    if c >= '0' && c <= '9' { return c - '0', true; }
    if c >= 'a' && c <= 'f' { return (c - 'a') + 10, true; }
    if c >= 'A' && c <= 'F' { return (c - 'A') + 10, true; }
    return 0, false;
}

// Returns lowercase ASCII hex digit ('0'..'9', 'a'..'f') for the low 4 bits of `n`.
checkfree inline fn nibble_hex_lower(n: u8) -> u8 {
    let v = n & 0x0F;
    return if v < 10 { '0' + v } else { 'a' + (v - 10) };
}

// Appends a valid Unicode scalar value (`0..=0x10FFFF`, non-surrogate) encoded as UTF-8.
checkfree fn push_utf8_cp<B>(dst: B&, cp: u32) {
    if cp <= 0x7F {
        dst.push(cp as! u8);
    } else if cp <= 0x7FF {
        dst.push((0xC0 | (cp >> 6)) as! u8);
        dst.push((0x80 | (cp & 0x3F)) as! u8);
    } else if cp <= 0xFFFF {
        dst.push((0xE0 | (cp >> 12)) as! u8);
        dst.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
        dst.push((0x80 | (cp & 0x3F)) as! u8);
    } else {
        dst.push((0xF0 | (cp >> 18)) as! u8);
        dst.push((0x80 | ((cp >> 12) & 0x3F)) as! u8);
        dst.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
        dst.push((0x80 | (cp & 0x3F)) as! u8);
    }
}

// Escapes a single JSON special/control byte into `dst`.
checkfree fn json_append_special_byte(dst: u8[>..]&, c: u8) {
    match c {
        '"' => { dst.append("\\\""); },
        '\\' => { dst.append("\\\\"); },
        0x08 => { dst.append("\\b"); },
        0x0C => { dst.append("\\f"); },
        '\n' => { dst.append("\\n"); },
        '\r' => { dst.append("\\r"); },
        '\t' => { dst.append("\\t"); },
        _ => {
            dst.append("\\u00");
            dst.push(nibble_hex_lower(c >> 4));
            dst.push(nibble_hex_lower(c));
        },
    }
}

// Finds the next byte index `>= start` in `s` that requires JSON escaping (`< 0x20`, `"`, `\`).
checkfree fn swar_find_json_escape(s: const u8[:], start: i64) -> i64 {
    let n = s.len;
    var i = start;
    guard i >= 0 else { return n; }
    while i <= n - 8 {
        let w = read_le_u64(s, i);
        let hit = swar_ascii_ctrl_mask(w) | swar_eq_mask(w, '"') | swar_eq_mask(w, '\\');
        if hit != 0 {
            return i + (ctz(hit) >> 3);
        }
        i = i + 8;
    }
    while i < n {
        if (BYTE_CLASS[s[i] as i64] & CLS_JSON_ESC) != 0 { return i; }
        i = i + 1;
    }
    return n;
}

// Appends `s` as an RFC 8259 double-quoted escaped JSON string using 64-bit SWAR fast-skip.
checkfree fn json_append_escaped(dst: u8[>..]&, s: const u8[:]) {
    dst.push('"');
    let n = s.len;
    var seg_start: i64 = 0;

    while seg_start >= 0 && seg_start < n {
        let esc_pos = swar_find_json_escape(s, seg_start);
        guard esc_pos >= seg_start && esc_pos <= n else { break; }
        if esc_pos > seg_start {
            dst.append(s[seg_start..esc_pos]);
        }
        if esc_pos >= n { break; }
        json_append_special_byte(dst, s[esc_pos]);
        seg_start = esc_pos + 1;
    }
    dst.push('"');
}

// Bitflags for `BYTE_CLASS[256]`.
const CLS_BARE:     u8 = 1 << 0; // A-Za-z0-9_-
const CLS_WS:       u8 = 1 << 1; // ' ', '\t'
const CLS_DIGIT:    u8 = 1 << 2; // 0-9
const CLS_HEX:      u8 = 1 << 3; // 0-9A-Fa-f
const CLS_CTRL:     u8 = 1 << 4; // 0x00..0x08, 0x0B..0x0C, 0x0E..0x1F, 0x7F
const CLS_DELIM:    u8 = 1 << 5; // ' ', '\t', '\n', '\r', ',', ']', '}', '#'
const CLS_JSON_WS:  u8 = 1 << 6; // ' ', '\t', '\n', '\r'
const CLS_JSON_ESC: u8 = 1 << 7; // 0x00..0x1F, '"', '\\'

// Compile-time 256-entry byte classification LUT for checkfree TOML and JSON scanning.
const BYTE_CLASS: u8[256] = [
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0xE2, 0xE0, 0x90, 0x90, 0xE0, 0x90, 0x90,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x62, 0x00, 0x80, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x00, 0x00,
    0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D,
    0x0D, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x00, 0x80, 0x20, 0x00, 0x01,
    0x00, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x00, 0x00, 0x20, 0x00, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

enum Error {
    Ok,
    InputTooLarge,
    InvalidUtf8,
    ControlChar,
    SyntaxError,
    UnterminatedString,
    InvalidEscape,
    InvalidUnicodeScalar,
    InvalidNumber,
    NumberOverflow,
    UnsupportedDatetime,
    UnsupportedFloatSpecial,
    NullNotAllowed,
    DuplicateKey,
    TableRedefined,
    TableImmutable,
    DepthLimitExceeded,
    NodeLimitExceeded,
    KeyLimitExceeded,
    StringLimitExceeded,
    ArrayLimitExceeded,
}

fn error_name(err: Error) -> const u8[:] {
    match err {
        Ok => { return "Ok"; },
        InputTooLarge => { return "InputTooLarge"; },
        InvalidUtf8 => { return "InvalidUtf8"; },
        ControlChar => { return "ControlChar"; },
        SyntaxError => { return "SyntaxError"; },
        UnterminatedString => { return "UnterminatedString"; },
        InvalidEscape => { return "InvalidEscape"; },
        InvalidUnicodeScalar => { return "InvalidUnicodeScalar"; },
        InvalidNumber => { return "InvalidNumber"; },
        NumberOverflow => { return "NumberOverflow"; },
        UnsupportedDatetime => { return "UnsupportedDatetime"; },
        UnsupportedFloatSpecial => { return "UnsupportedFloatSpecial"; },
        NullNotAllowed => { return "NullNotAllowed"; },
        DuplicateKey => { return "DuplicateKey"; },
        TableRedefined => { return "TableRedefined"; },
        TableImmutable => { return "TableImmutable"; },
        DepthLimitExceeded => { return "DepthLimitExceeded"; },
        NodeLimitExceeded => { return "NodeLimitExceeded"; },
        KeyLimitExceeded => { return "KeyLimitExceeded"; },
        StringLimitExceeded => { return "StringLimitExceeded"; },
        ArrayLimitExceeded => { return "ArrayLimitExceeded"; },
    }
}

struct Limits {
    max_input_bytes: u32 = 262144,
    max_nodes:       u32 = 8192,
    max_keys:        u32 = 4096,
    max_str_bytes:   u32 = 262144,
    max_depth:       u8  = 8,
    max_key_len:     u16 = 128,
    max_array_elems: u16 = 2048,
}

enum ValKind {
    Table,
    Array,
    String,
    Int,
    Float,
    Bool,
}

// Tracks TOML 1.0 table immutability and re-opening rules without extra allocations.
enum TableOrigin {
    None,
    Root,
    Implicit,
    ExplicitHeader,
    DottedSealed,
    InlineSealed,
    ArrayOfTables,
}

struct Node {
    kind:         ValKind     = ValKind.Table,
    origin:       TableOrigin = TableOrigin.None,
    parent:       u32         = NODE_NONE,
    first_child:  u32         = NODE_NONE,
    last_child:   u32         = NODE_NONE,
    next_sibling: u32         = NODE_NONE,
    child_count:  u32         = 0,
    key_off:      u32         = 0,
    key_len:      u32         = 0,
    str_off:      u32         = 0,
    str_len:      u32         = 0,
    int_val:      i64         = 0,
    flt_val:      f64         = 0.0,
    bool_val:     bool        = false,
    line:         u32         = 0,
    col:          u16         = 0,
}

// Generation-tagged open-addressing hash slot for O(1) lookup and O(1) doc_reset.
struct KeySlot {
    gen:    u32 = 0,
    parent: u32 = NODE_NONE,
    hash:   u32 = 0,
    node:   u32 = HT_EMPTY,
}

// Iterative value-parsing stack frame (fixed array, zero recursion).
struct ParseFrame {
    container_nid: u32  = NODE_NONE,
    is_inline_tbl: bool = false,
    expect_sep:    bool = false,
}

// Single top-level non-nested root struct arena for parsed TOML / JSON documents.
// Includes `scratch` so hot parse/emit paths reserve 0 local data stacks.
root struct Doc {
    nodes:     Node[>..]    = [],
    str_buf:   u8[>..]      = [],
    key_ht:    KeySlot[>..] = [],
    ht_gen:    u32          = 0,
    key_count: u32          = 0,
    err:       Error        = Error.Ok,
    err_line:  u32          = 0,
    err_col:   u32          = 0,
    valid:     bool         = false,
}

// Wrapping 32-bit FNV-1a via overflow-free i64 multiply (max 4.29e9 * 1.67e7 = 7.2e16 << i64::MAX).
checkfree inline fn fnv1a_32(parent: u32, key: const u8[:]) -> u32 {
    var h: u32 = 2166136261 ^ parent;
    h = ((h as i64) * 16777619) as! u32;
    for b in key {
        h = (((h ^ b) as i64) * 16777619) as! u32;
    }
    return h;
}

checkfree fn ht_target_cap(max_keys: u32) -> i64 {
    var want = (max_keys as i64) * 4;
    if want < 64 { want = 64; }
    if want > 65536 { want = 65536; }
    var cap: i64 = 64;
    while cap < want && cap < 65536 {
        cap = cap * 2;
    }
    return cap;
}

// Resets `doc` to a fresh state in O(1) amortized time using generation tagging on `key_ht`.
checkfree fn doc_reset(doc: Doc&, limits: Limits) {
    doc.nodes.clear();
    doc.str_buf.clear();
    doc.key_count = 0;
    doc.err = Error.Ok;
    doc.err_line = 0;
    doc.err_col = 0;
    doc.valid = false;

    let want = ht_target_cap(limits.max_keys);
    if doc.key_ht.len != want {
        doc.key_ht.clear();
        for _ in want {
            doc.key_ht.push(KeySlot { .. });
        }
        doc.ht_gen = 1;
    } else if doc.ht_gen == 0xFFFFFFFF {
        for &s in doc.key_ht {
            s.gen = 0;
        }
        doc.ht_gen = 1;
    } else {
        doc.ht_gen = doc.ht_gen + 1;
    }

    doc.nodes.push(Node {
        kind:   ValKind.Table,
        origin: TableOrigin.Root,
        parent: NODE_NONE,
        line:   1,
        col:    1,
        ..
    });
}

// Rollback helper invoked from `defer if !committed`: clears arena state in O(1).
checkfree fn clear_preserving_err(doc: Doc&) {
    doc.nodes.clear();
    doc.str_buf.clear();
    doc.key_count = 0;
    doc.valid = false;
    if doc.ht_gen == 0xFFFFFFFF {
        for &s in doc.key_ht {
            s.gen = 0;
        }
        doc.ht_gen = 1;
    } else {
        doc.ht_gen = doc.ht_gen + 1;
    }
}

checkfree inline fn set_err(doc: Doc&, err: Error, line: u32, col: u32) -> Error {
    doc.err = err;
    doc.err_line = line;
    doc.err_col = col;
    return err;
}

checkfree inline fn ht_key_matches(doc: const Doc&, node_id: u32, key: const u8[:]) -> bool {
    let ni = node_id as i64;
    guard ni >= 0 && ni < doc.nodes.len else { return false; }
    let ksp = StrSpan { off: doc.nodes[ni].key_off, len: doc.nodes[ni].key_len };
    return span_slice(doc.str_buf[..], ksp) == key;
}

// Probes `doc.key_ht` once, returning `(slot_idx, hash, existing_node_or_NODE_NONE)`.
checkfree fn ht_probe_slot(doc: const Doc&, parent_nid: u32, key: const u8[:]) -> i64, u32, u32 {
    let cap = doc.key_ht.len;
    guard cap > 0 else { return -1, 0, NODE_NONE; }
    let mask = (cap - 1) as u32;
    let h = fnv1a_32(parent_nid, key);
    let gen = doc.ht_gen;
    var slot = (h & mask) as i64;
    for _ in cap {
        guard slot >= 0 && slot < doc.key_ht.len else { return -1, h, NODE_NONE; }
        let s = doc.key_ht[slot];
        if s.gen != gen {
            return slot, h, NODE_NONE;
        }
        if s.parent == parent_nid && s.hash == h && ht_key_matches(doc, s.node, key) {
            return slot, h, s.node;
        }
        slot = ((slot as u32) + 1) & mask;
    }
    return -1, h, NODE_NONE;
}

// Looks up direct child `key` of table `parent_nid` in O(1) via `doc.key_ht`.
checkfree fn ht_find(doc: const Doc&, parent_nid: u32, key: const u8[:]) -> u32 {
    let _, _, found = ht_probe_slot(doc, parent_nid, key);
    return found;
}

// Appends raw bytes into `doc.str_buf` respecting `limits.max_str_bytes`.
checkfree fn intern_bytes(doc: Doc&, data: const u8[:], limits: Limits) -> StrSpan, Error {
    let off = doc.str_buf.len;
    let need = (off as u64) + (data.len as u64);
    guard need <= limits.max_str_bytes && need <= 0xFFFFFFFF else {
        return StrSpan { .. }, Error.StringLimitExceeded;
    }
    doc.str_buf.append(data);
    return StrSpan { off: off as! u32, len: data.len as! u32 }, Error.Ok;
}

// Allocates a new node and links it to `parent_nid`'s child linked list.
checkfree fn alloc_child(doc: Doc&, parent_nid: u32, node: Node, limits: Limits) -> u32, Error {
    guard (doc.nodes.len as u64) < limits.max_nodes else {
        return NODE_NONE, Error.NodeLimitExceeded;
    }
    let pi = parent_nid as i64;
    guard pi >= 0 && pi < doc.nodes.len else {
        return NODE_NONE, Error.SyntaxError;
    }
    if doc.nodes[pi].kind == ValKind.Array {
        guard doc.nodes[pi].child_count < limits.max_array_elems else {
            return NODE_NONE, Error.ArrayLimitExceeded;
        }
    }

    let nid = doc.nodes.len as! u32;
    var n = node;
    n.parent = parent_nid;
    n.next_sibling = NODE_NONE;
    doc.nodes.push(n);

    let last = doc.nodes[pi].last_child;
    if last == NODE_NONE {
        doc.nodes[pi].first_child = nid;
        doc.nodes[pi].last_child = nid;
    } else {
        let li = last as i64;
        if li >= 0 && li < doc.nodes.len {
            doc.nodes[li].next_sibling = nid;
        }
        doc.nodes[pi].last_child = nid;
    }
    doc.nodes[pi].child_count = doc.nodes[pi].child_count + 1;
    return nid, Error.Ok;
}

// Inserts a keyed child node under table `parent_nid` with a single hash table probe.
checkfree fn add_keyed_child(
    doc:        Doc&,
    parent_nid: u32,
    key:        const u8[:],
    node:       Node,
    limits:     Limits,
) -> u32, Error {
    guard (key.len as u64) <= limits.max_key_len else {
        return NODE_NONE, Error.KeyLimitExceeded;
    }
    let slot, h, found = ht_probe_slot(doc, parent_nid, key);
    guard found == NODE_NONE else {
        return NODE_NONE, Error.DuplicateKey;
    }
    guard doc.key_count < limits.max_keys && slot >= 0 && slot < doc.key_ht.len else {
        return NODE_NONE, Error.KeyLimitExceeded;
    }
    let ksp, kerr = intern_bytes(doc, key, limits);
    guard kerr == Error.Ok else { return NODE_NONE, kerr; }

    var n = node;
    n.key_off = ksp.off;
    n.key_len = ksp.len;
    let nid, nerr = alloc_child(doc, parent_nid, n, limits);
    guard nerr == Error.Ok else { return NODE_NONE, nerr; }

    guard slot >= 0 && slot < doc.key_ht.len else { return NODE_NONE, Error.KeyLimitExceeded; }
    doc.key_ht[slot] = KeySlot { gen: doc.ht_gen, parent: parent_nid, hash: h, node: nid };
    doc.key_count = doc.key_count + 1;
    return nid, Error.Ok;
}
