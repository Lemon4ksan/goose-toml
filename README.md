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

- Flat non-nested `root struct Doc` arena with `u32` node handles (`toml::NODE_NONE`), 16,384-slot open-addressing key hash table (`<= 25%` load factor for O(1) lookup and duplicate detection), and `defer if !committed` rollback (`toml/types.goose`).
- `checkfree` byte-LUT lexer: strict UTF-8 and control-byte validation (no BOM, no bare CR), single-line and multiline basic (`"""`) and literal (`'''`) strings with `\uXXXX`/`\UXXXXXXXX` scalar decoding and CRLF normalization, signed `i64` (decimal/hex/oct/bin) and finite `f64` floats, and fail-closed rejection of raw datetimes and `inf`/`nan` (`toml/lex.goose`).
- Iterative zero-recursion parser (`ParseFrame[..8]` stack, max depth 8): dotted keys, `[table]`, `[[array_of_tables]]`, multiline arrays, single-line nested inline tables, and full TOML 1.0 table immutability checks (`toml/parse.goose`).
- Typed query getters (`toml::get_child`, `toml::get_table`, `toml::get_array`, `toml::get_str`, `toml::get_i64`, `toml::get_f64`, `toml::get_bool`, `toml::node_key`, `toml::node_str`, `toml::iter_children`) and sorted-key canonical JSON serializer `toml::to_canonical_json` (`toml/query.goose`).
- 1:1 RFC 8259 JSON bridge (`toml::parse_json`) enforcing identical `toml::Limits`, duplicate-key rejection, and explicit `null` rejection (`toml/json_bridge.goose`).
- Differential fuzzer verified against Python 3.12 stdlib `tomllib` (`tools/toml_fuzz_target.goose`, `tools/fuzz_toml.py`).

## Verification

```sh
just check
just test
just fuzz
just fmt-check
just license-check
just lint
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
