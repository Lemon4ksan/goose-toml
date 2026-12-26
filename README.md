# goose-toml

<p>
  <a href="https://github.com/Lemon4ksan/goose-toml/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-toml/ci.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="https://github.com/Lemon4ksan/goose-toml/releases"><img src="https://img.shields.io/github/v/release/Lemon4ksan/goose-toml?style=flat-square" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/aardappel/goose"><img src="https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square" alt="Goose"></a>
</p>

Pure-Goose, zero-dependency, Sans-IO streaming TOML 1.0 strict-subset parser (`namespace toml;`, `std`-only, `wasm32`-clean) with a flat SoA arena, 0 kept bounds checks, and a 1:1 RFC 8259 JSON bridge for [Goose](https://github.com/aardappel/goose).

## Quick start

```goose
import std;
import toml from "github.com/Lemon4ksan/goose-toml@v0.1.0";

fn main() {
    let src: const u8[:] = "[package]\nname = \"demo\"\nversion = 1\n";
    var doc = toml::Doc { .. };
    let err = toml::parse(doc, src, toml::Limits { .. });
    assert(err == toml::Error.Ok);

    let pkg, ok_pkg = toml::get_table(doc, 0, "package");
    assert(ok_pkg);
    let name, ok_name = toml::get_str(doc, pkg, "name");
    assert(ok_name && name == "demo");
}
```

## Features and layout

- Flat non-nested `root struct Doc` arena with `u32` node handles (`toml::NODE_NONE`), generation-tagged 16,384-slot open-addressing key hash table (`<= 25%` load factor for O(1) lookup, single-probe insertion, and O(1) arena reset), and `defer if !committed` rollback (`toml/types.goose`).
- `checkfree` byte-LUT and 64-bit SWAR lexer: saturation-safe SWAR UTF-8 and control-byte validation (no BOM, no bare CR), single-line and multiline basic (`"""`) and literal (`'''`) strings with `\uXXXX`/`\UXXXXXXXX` scalar decoding and CRLF normalization, signed `i64` (decimal/hex/oct/bin) and finite `f64` floats, and fail-closed rejection of raw datetimes and `inf`/`nan` (`toml/lex.goose`).
- Iterative zero-recursion, zero-local-stack parser (`ParseFrame[..8]` stack, max depth 8): zero-copy bare-key fast path, dotted keys, `[table]`, `[[array_of_tables]]`, multiline arrays, single-line nested inline tables, and full TOML 1.0 table immutability checks (`toml/parse.goose`).
- Typed query getters (`toml::get_child`, `toml::get_table`, `toml::get_array`, `toml::get_str`, `toml::get_i64`, `toml::get_f64`, `toml::get_bool`, `toml::node_key`, `toml::node_str`, `toml::iter_children`) and zero-local-stack sorted-key canonical JSON serializer `toml::to_canonical_json` (`toml/query.goose`).
- 1:1 RFC 8259 JSON bridge (`toml::parse_json`) with 64-bit SWAR string scanning and zero-copy unescaped key fast path, enforcing identical `toml::Limits`, duplicate-key rejection, and explicit `null` rejection (`toml/json_bridge.goose`).
- Differential fuzzer verified against Python 3.12 stdlib `tomllib` (`tools/toml_fuzz_target.goose`, `tools/fuzz_toml.py`).

## Performance

Measured with `just bench` (`bench/bench_toml.goose`, median of 7 rounds after warmup) on AMD Ryzen 5 5500U with Radeon Graphics, Windows 10 Pro (x86_64), `goose v2026.6-56-g5050acc1` + `clutch -O2` (`clang 23.1.6`), pure Goose, 0 C shims:

| Workload | Input Size | Median Latency | Throughput |
|---|---:|---:|---:|
| `toml_parse_manifest_2kb` | 2,251 B | 12.08 us/op (`12,082.4 ns/op`) | 186.3 MB/s |
| `toml_parse_config_32kb` | 40,866 B | 154.61 us/op (`154,610.2 ns/op`) | 264.3 MB/s |
| `toml_parse_strings_24kb` | 31,350 B | 42.17 us/op (`42,165.2 ns/op`) | 743.5 MB/s |
| `to_canonical_json_2kb` | 2,142 B | 3.20 us/op (`3,200.2 ns/op`) | 669.3 MB/s |
| `parse_json_manifest_2kb` | 2,142 B | 9.77 us/op (`9,769.9 ns/op`) | 219.2 MB/s |

Compiler and static checks (`goose check --stats --bce-lines --stacks bench/bench_toml.goose`, `goose-lit sloc . --smells --bce`, `goose-lit gate . 25`):

- Bounds checks: `0 kept BCE` across `toml/*.goose` and `bench/bench_toml.goose` (`593/593` elided).
- Data stacks: `0 own` data stacks across every `toml::*` function (`toml::parse`, `toml::parse_json`, `toml::to_canonical_json`, `toml::parse_simple_key`; `goose check --stacks toml.goose` reports `0 data stacks + 0 global stacks = 0 regions`; stdlib `parse_flt` accounts for 3 callee stacks during float parsing).
- Complexity and smells: `0` compiler smells, `0` dead functions, `goose-lit gate . 25` passed across 148 functions (`0` panic hazards).

## Verification

```sh
just check
just test
just fuzz
just bench
just crap
just fmt-check
just license-check
just lint
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
