// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Flat SoA arena types, limits, byte classification LUT, self-contained span/hex helpers,
// and 16,384-slot open-addressing key hash table for TOML 1.0.
namespace toml;

import std;

const TOML_NODE_NONE: u32 = 0xFFFFFFFF;
const TOML_HT_EMPTY:  u32 = 0xFFFFFFFF;
const TOML_MAX_DEPTH: u8  = 8;
const TOML_MAX_SEGS:  i64 = 8;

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

// Parses one ASCII hexadecimal digit into 0..15.
checkfree inline fn hex_nibble(c: u8) -> u8, bool {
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
checkfree fn push_utf8_cp(dst: u8[>..]&, cp: u32) {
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

// Appends `s` as an RFC 8259 double-quoted escaped JSON string into `dst`.
checkfree fn json_append_escaped(dst: u8[>..]&, s: const u8[:]) {
    dst.push('"');
    for c in s {
        match c {
            '"' => { dst.append("\\\""); },
            '\\' => { dst.append("\\\\"); },
            0x08 => { dst.append("\\b"); },
            0x0C => { dst.append("\\f"); },
            '\n' => { dst.append("\\n"); },
            '\r' => { dst.append("\\r"); },
            '\t' => { dst.append("\\t"); },
            _ => {
                if c < 0x20 {
                    dst.append("\\u00");
                    dst.push(nibble_hex_lower(c >> 4));
                    dst.push(nibble_hex_lower(c));
                } else {
                    dst.push(c);
                }
            },
        }
    }
    dst.push('"');
}

// Bitflags for `TOML_BYTE_CLASS[256]`.
const TOML_CLS_BARE:  u8 = 1 << 0; // A-Za-z0-9_-
const TOML_CLS_WS:    u8 = 1 << 1; // ' ', '\t'
const TOML_CLS_DIGIT: u8 = 1 << 2; // 0-9
const TOML_CLS_HEX:   u8 = 1 << 3; // 0-9A-Fa-f
const TOML_CLS_CTRL:  u8 = 1 << 4; // 0x00..0x08, 0x0B..0x1F, 0x7F

// Compile-time 256-entry byte classification LUT for checkfree TOML scanning.
const TOML_BYTE_CLASS: u8[256] = [
    // 0x00..0x0F (0x09='\t' WS, 0x0A='\n' ok, 0x0D='\r' handled explicitly)
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x10, 0x02, 0x00, 0x10, 0x10, 0x00, 0x10, 0x10,
    // 0x10..0x1F
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    // 0x20..0x2F (' ' WS, '-' BARE)
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    // 0x30..0x3F ('0'..'9' BARE|DIGIT|HEX = 0x0D)
    0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D,
    0x0D, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // 0x40..0x4F ('A'..'F' BARE|HEX=0x09, 'G'..'O' BARE=0x01)
    0x00, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    // 0x50..0x5F ('P'..'Z' BARE, '_' BARE)
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01,
    // 0x60..0x6F ('a'..'f' BARE|HEX=0x09, 'g'..'o' BARE=0x01)
    0x00, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    // 0x70..0x7F ('p'..'z' BARE, 0x7F CTRL)
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x10,
    // 0x80..0xFF (non-ASCII UTF-8 bytes)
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

enum TomlError {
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

fn toml_error_name(err: TomlError) -> const u8[:] {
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

struct TomlLimits {
    max_input_bytes: u32 = 262144,
    max_nodes:       u32 = 8192,
    max_keys:        u32 = 4096,
    max_str_bytes:   u32 = 262144,
    max_depth:       u8  = 8,
    max_key_len:     u16 = 128,
    max_array_elems: u16 = 2048,
}

enum TomlValKind {
    Table,
    Array,
    String,
    Int,
    Float,
    Bool,
}

// Tracks TOML 1.0 table immutability and re-opening rules without extra allocations.
enum TomlTableOrigin {
    None,
    Root,
    Implicit,       // intermediate segment of [a.b]; can be opened once by [a] or dotted inside [a]
    ExplicitHeader, // defined by [a.b]; cannot be redefined by [a.b] or reopened via dotted key
    DottedSealed,   // created via dotted key inside a table; cannot be reopened by [a.b]
    InlineSealed,   // created via { ... }; strictly immutable after closing '}'
    ArrayOfTables,  // parent array created by [[a.b]]; cannot become scalar/table
}

struct TomlNode {
    kind:         TomlValKind     = TomlValKind.Table,
    origin:       TomlTableOrigin = TomlTableOrigin.None,
    parent:       u32             = TOML_NODE_NONE,
    first_child:  u32             = TOML_NODE_NONE,
    last_child:   u32             = TOML_NODE_NONE,
    next_sibling: u32             = TOML_NODE_NONE,
    child_count:  u32             = 0,
    key_off:      u32             = 0,
    key_len:      u32             = 0,
    str_off:      u32             = 0,
    str_len:      u32             = 0,
    int_val:      i64             = 0,
    flt_val:      f64             = 0.0,
    bool_val:     bool            = false,
    line:         u32             = 0,
    col:          u16             = 0,
}

// Open-addressing hash slot mapping (parent_node, fnv1a_key) -> child_node for O(1) lookup.
struct TomlKeySlot {
    parent: u32 = TOML_NODE_NONE,
    hash:   u32 = 0,
    node:   u32 = TOML_HT_EMPTY,
}

// Iterative value-parsing stack frame (fixed array, zero recursion).
struct TomlParseFrame {
    container_nid: u32  = TOML_NODE_NONE,
    is_inline_tbl: bool = false,
    expect_sep:    bool = false,
}

// Single top-level non-nested root struct arena for parsed TOML / JSON documents.
root struct TomlDoc {
    nodes:     TomlNode[>..]    = [],
    str_buf:   u8[>..]          = [],
    key_ht:    TomlKeySlot[>..] = [],
    key_count: u32              = 0,
    err:       TomlError        = TomlError.Ok,
    err_line:  u32              = 0,
    err_col:   u32              = 0,
    valid:     bool             = false,
}

checkfree inline fn toml_fnv1a_32(parent: u32, key: const u8[:]) -> u32 {
    var h: u32 = 2166136261 ^ parent;
    h = h * 16777619;
    for b in key {
        h = (h ^ b) * 16777619;
    }
    return h;
}

checkfree fn toml_ht_target_cap(max_keys: u32) -> i64 {
    var want = (max_keys as u64) * 4;
    if want < 64 { want = 64; }
    if want > 65536 { want = 65536; }
    var cap: u64 = 64;
    while cap < want && cap < 65536 {
        cap = cap * 2;
    }
    return cap as i64;
}

// Resets `doc` to a fresh state with an empty root table at node index 0.
checkfree fn toml_doc_reset(doc: TomlDoc&, limits: TomlLimits) {
    doc.nodes.clear();
    doc.str_buf.clear();
    doc.key_count = 0;
    doc.err = TomlError.Ok;
    doc.err_line = 0;
    doc.err_col = 0;
    doc.valid = false;

    let want = toml_ht_target_cap(limits.max_keys);
    if doc.key_ht.len != want {
        doc.key_ht.clear();
        for _ in want {
            doc.key_ht.push(TomlKeySlot { .. });
        }
    } else {
        for i in doc.key_ht.len {
            doc.key_ht[i] = TomlKeySlot { .. };
        }
    }

    doc.nodes.push(TomlNode {
        kind:   TomlValKind.Table,
        origin: TomlTableOrigin.Root,
        parent: TOML_NODE_NONE,
        line:   1,
        col:    1,
        ..
    });
}

// Rollback helper invoked from `defer if !committed`: clears arena state while keeping error info.
checkfree fn toml_clear_preserving_err(doc: TomlDoc&) {
    doc.nodes.clear();
    doc.str_buf.clear();
    doc.key_count = 0;
    doc.valid = false;
    for i in doc.key_ht.len {
        doc.key_ht[i] = TomlKeySlot { .. };
    }
}

checkfree inline fn toml_set_err(doc: TomlDoc&, err: TomlError, line: u32, col: u32) -> TomlError {
    doc.err = err;
    doc.err_line = line;
    doc.err_col = col;
    return err;
}

// Looks up direct child `key` of table `parent_nid` in O(1) via `doc.key_ht`.
checkfree fn toml_ht_find(doc: const TomlDoc&, parent_nid: u32, key: const u8[:]) -> u32 {
    let cap = doc.key_ht.len;
    guard cap > 0 else { return TOML_NODE_NONE; }
    let mask = (cap - 1) as u32;
    let h = toml_fnv1a_32(parent_nid, key);
    var slot = (h & mask) as i64;
    for _ in cap {
        guard slot >= 0 && slot < doc.key_ht.len else { return TOML_NODE_NONE; }
        let s = doc.key_ht[slot];
        if s.node == TOML_HT_EMPTY {
            return TOML_NODE_NONE;
        }
        if s.parent == parent_nid && s.hash == h {
            let ni = s.node as i64;
            if ni >= 0 && ni < doc.nodes.len {
                let nd = doc.nodes[ni];
                let ksp = StrSpan { off: nd.key_off, len: nd.key_len };
                if span_slice(doc.str_buf[..], ksp) == key {
                    return s.node;
                }
            }
        }
        slot = ((slot as u32) + 1) & mask;
    }
    return TOML_NODE_NONE;
}

// Inserts `(parent_nid, key) -> child_nid` into `doc.key_ht`; fails on duplicate or key ceiling.
checkfree fn toml_ht_insert(
    doc:        TomlDoc&,
    parent_nid: u32,
    key:        const u8[:],
    child_nid:  u32,
    limits:     TomlLimits,
) -> TomlError {
    guard doc.key_count < limits.max_keys else { return TomlError.KeyLimitExceeded; }
    let cap = doc.key_ht.len;
    guard cap > 0 else { return TomlError.KeyLimitExceeded; }
    let mask = (cap - 1) as u32;
    let h = toml_fnv1a_32(parent_nid, key);
    var slot = (h & mask) as i64;
    for _ in cap {
        guard slot >= 0 && slot < doc.key_ht.len else { return TomlError.KeyLimitExceeded; }
        let s = doc.key_ht[slot];
        if s.node == TOML_HT_EMPTY {
            doc.key_ht[slot] = TomlKeySlot { parent: parent_nid, hash: h, node: child_nid };
            doc.key_count = doc.key_count + 1;
            return TomlError.Ok;
        }
        if s.parent == parent_nid && s.hash == h {
            let ni = s.node as i64;
            if ni >= 0 && ni < doc.nodes.len {
                let nd = doc.nodes[ni];
                let ksp = StrSpan { off: nd.key_off, len: nd.key_len };
                if span_slice(doc.str_buf[..], ksp) == key {
                    return TomlError.DuplicateKey;
                }
            }
        }
        slot = ((slot as u32) + 1) & mask;
    }
    return TomlError.KeyLimitExceeded;
}

// Appends raw bytes into `doc.str_buf` respecting `limits.max_str_bytes`.
checkfree fn toml_intern_bytes(
    doc:    TomlDoc&,
    data:   const u8[:],
    limits: TomlLimits,
) -> StrSpan, TomlError {
    let off = doc.str_buf.len;
    let need = (off as u64) + (data.len as u64);
    guard need <= limits.max_str_bytes && need <= 0xFFFFFFFF else {
        return StrSpan { .. }, TomlError.StringLimitExceeded;
    }
    doc.str_buf.append(data);
    return StrSpan { off: off as! u32, len: data.len as! u32 }, TomlError.Ok;
}

// Allocates a new node and links it to `parent_nid`'s child linked list.
checkfree fn toml_alloc_child(
    doc:        TomlDoc&,
    parent_nid: u32,
    node:       TomlNode,
    limits:     TomlLimits,
) -> u32, TomlError {
    guard (doc.nodes.len as u64) < limits.max_nodes else {
        return TOML_NODE_NONE, TomlError.NodeLimitExceeded;
    }
    let pi = parent_nid as i64;
    guard pi >= 0 && pi < doc.nodes.len else {
        return TOML_NODE_NONE, TomlError.SyntaxError;
    }
    if doc.nodes[pi].kind == TomlValKind.Array {
        guard doc.nodes[pi].child_count < limits.max_array_elems else {
            return TOML_NODE_NONE, TomlError.ArrayLimitExceeded;
        }
    }

    let nid = doc.nodes.len as! u32;
    var n = node;
    n.parent = parent_nid;
    n.next_sibling = TOML_NODE_NONE;
    doc.nodes.push(n);

    let last = doc.nodes[pi].last_child;
    if last == TOML_NODE_NONE {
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
    return nid, TomlError.Ok;
}

// Inserts a keyed child node under table `parent_nid`.
checkfree fn toml_add_keyed_child(
    doc:        TomlDoc&,
    parent_nid: u32,
    key:        const u8[:],
    node:       TomlNode,
    limits:     TomlLimits,
) -> u32, TomlError {
    guard (key.len as u64) <= limits.max_key_len else {
        return TOML_NODE_NONE, TomlError.KeyLimitExceeded;
    }
    guard toml_ht_find(doc, parent_nid, key) == TOML_NODE_NONE else {
        return TOML_NODE_NONE, TomlError.DuplicateKey;
    }
    let ksp, kerr = toml_intern_bytes(doc, key, limits);
    guard kerr == TomlError.Ok else { return TOML_NODE_NONE, kerr; }

    var n = node;
    n.key_off = ksp.off;
    n.key_len = ksp.len;
    let nid, nerr = toml_alloc_child(doc, parent_nid, n, limits);
    guard nerr == TomlError.Ok else { return TOML_NODE_NONE, nerr; }

    let herr = toml_ht_insert(doc, parent_nid, key, nid, limits);
    guard herr == TomlError.Ok else { return TOML_NODE_NONE, herr; }
    return nid, TomlError.Ok;
}
