# Architecture

`goose-toml` (`namespace toml;`) is a zero-dependency, pure-Goose Sans-IO TOML 1.0 strict-subset parser and 1:1 RFC 8259 JSON bridge.

## Module DAG

```text
toml.goose (namespace toml)
  |- toml/types.goose       (Error, Limits, StrSpan, Node, Doc, ValKind, TableOrigin, LUT, key_ht)
  |- toml/lex.goose         (checkfree UTF-8 validator, string unescapers, i64/f64/datetime lexer)
  |- toml/parse.goose       (iterative statement loop, table immutability, ParseFrame[..8])
  |- toml/query.goose       (typed getters, child iterator, canonical sorted-key JSON emitter)
  `- toml/json_bridge.goose (bounded RFC 8259 JSON cursor -> Doc under identical Limits)
```

All imports inside `toml/*.goose` use dot-relative sibling paths (`.types`, `.lex`, `.parse`, `.query`) with zero cycles and zero external package dependencies beyond `std`.

## Design invariants

1. **Flat SoA arena**: `toml::Doc` is a single top-level non-nested `root struct` holding `nodes: Node[>..]`, `str_buf: u8[>..]`, and `key_ht: KeySlot[>..]`. Callers reuse one `Doc` across parses; `defer if !committed` rolls back arena state while preserving `(err, err_line, err_col)`.
2. **O(1) key lookup and duplicate rejection**: `key_ht` sizes to a power of two at least `4 * limits.max_keys` (`16,384` slots for default `max_keys = 4096`), keeping load factor at or below 25%.
3. **Zero recursion**: Nested arrays and inline tables parse on fixed stack arrays (`ParseFrame[..8]` for TOML, `ParseFrame[..9]` for JSON root + depth 8), rejecting depth > `limits.max_depth` with `Error.DepthLimitExceeded`.
4. **BCE by construction**: All hot scanners, UTF-8 validation, string decoding, heapsort key ordering, and hash lookups are `checkfree fn` with 0 kept bounds checks.
5. **1:1 JSON data-model parity**: Raw TOML datetimes (`UnsupportedDatetime`), `inf`/`nan` (`UnsupportedFloatSpecial`), and JSON `null` (`NullNotAllowed`) fail closed so every valid `Doc` round-trips losslessly through canonical JSON.
