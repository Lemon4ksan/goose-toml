# Agent notes for goose-toml

Pure-Goose (`std`-only, zero external deps, zero C shims) streaming TOML 1.0 strict-subset parser and 1:1 RFC 8259 JSON bridge.

## Layout and build config

- `toml.goose` (`namespace toml;`): package entrypoint importing `toml.types`, `toml.lex`, `toml.parse`, `toml.query`, `toml.json_bridge`.
- `toml.build`: excludes `scratch`, `vendor`, `tools`, `bench`.
- `.litconfig`: `ceiling = 25.0`, `bce = true`, excludes `vendor/`, `tools/`, `examples/`, `bench/`, `.gemini/`.
- `tools/licensing.py`, `tools/gcc_noavx.cmd`, `tools/clutch_cc.sh`, `tools/toml_fuzz_target.goose`, `tools/fuzz_toml.py`.

## Package invariants

- Keep `toml.goose` and `toml/*.goose` strictly `std`-only (zero external packages, zero C shims, zero mutable global `var`s).
- Keep `TomlDoc` a single non-nested `root struct` with transactional `defer if !committed` rollback.
- Keep hot scanners, UTF-8 validation, hash table lookups, and JSON cursor routines `checkfree fn` with 0 kept bounds checks (`goose check --bce-lines`).
- Keep zero recursion on untrusted input (`TomlParseFrame[..8]` / `[..9]`).
- Match Python 3.12 stdlib `tomllib` strictly on every accepted input (0 mismatches in `tools/fuzz_toml.py`).

## Verification commands

- Local:
  - `just fmt-check` (`goose format --check toml.goose toml tests tools`)
  - `just license-check` (`python tools/licensing.py --check`)
  - `just lint` (`ruff check tools/`)
- Remote laptop (`laptop-run`):
  - `laptop-run -- just check`
  - `laptop-run -- just test`
  - `laptop-run -- goose check --bce-lines tests/toml_test.goose`
  - `laptop-run -- python tools/fuzz_toml.py --iters 10000`
