# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Structure-aware differential fuzzer for goose-toml against Python 3.12 stdlib tomllib."""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import pathlib
import random
import struct
import subprocess
import tempfile
import time
import tomllib
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "bin"
TARGET_PATH = BIN_DIR / ("toml_fuzz_target.exe" if os.name == "nt" else "toml_fuzz_target")
BATCH_SIZE = 256
BATCH_TIMEOUT_S = 15.0
MAX_INPUT_BYTES = 16384


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    cc_wrapper = REPO_ROOT / "tools" / ("gcc_noavx.cmd" if os.name == "nt" else "clutch_cc.sh")
    if cc_wrapper.exists():
        env.setdefault("GOOSE_CC", str(cc_wrapper))
    return env


def build_target(target_path: pathlib.Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["goose", "build", "-O2", "-o", str(target_path), "tools/toml_fuzz_target.goose"]
    print(f"[fuzz-build] {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, env=build_env(), check=True)


def contains_excluded_toml_value(obj: Any) -> bool:
    """Return True if parsed tomllib value contains datetime, non-finite float, or out-of-range int."""
    if isinstance(obj, (datetime.date, datetime.time, datetime.datetime)):
        return True
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, int) and not isinstance(obj, bool):
        return obj < -(1 << 63) or obj > (1 << 63) - 1
    if isinstance(obj, list):
        return any(contains_excluded_toml_value(x) for x in obj)
    if isinstance(obj, dict):
        return any(contains_excluded_toml_value(v) for v in obj.values())
    return False


def values_equal(a: Any, b: Any) -> bool:
    """Strict structural and type equality matching TOML/JSON value domains."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, int) and isinstance(b, int):
        return a == b
    if isinstance(a, float) and isinstance(b, float):
        if a == 0.0 and b == 0.0:
            return True
        return math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-15)
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(values_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        if set(a.keys()) != set(b.keys()):
            return False
        return all(values_equal(a[k], b[k]) for k in a)
    return False


def targeted_seeds() -> list[bytes]:
    """Curated corpus covering spec edge cases, immutability, limits, and CRLF handling."""
    return [
        b"",
        b"# comment only\n",
        b'a = 1\nb = "hello\\n\\t\\u00E9\\U0001F600"\nc = true\nd = false\n',
        b"lit = 'raw\\npath'\nml = '''\nline1\n''two''\n'''\n",
        b'mlb = """\nhello \\\n   world "" end"""""\n',
        b"i_min = -9223372036854775808\ni_max = 9223372036854775807\nh = 0x7fff_ffff\no = 0o755\nb = 0b1010\n",
        b"f1 = 0.0\nf2 = -0.0\nf3 = 3.14_15\nf4 = 1e-6\nf5 = -2.5e+10\n",
        b"[a.b]\nx = 1\n[a]\ny = 2\n",
        b"a.b = 1\na.c = 2\n[a.d]\ne = 3\n",
        b'arr = [{ k = "v", n = { p = 1 } }, { k = "w" },]\n',
        b"[[t]]\na = 1\n[[t]]\na = 2\n[t.sub]\nb = 3\n",
        b"d8 = [[[[[[[[1]]]]]]]]\n",
        b"d9 = [[[[[[[[[1]]]]]]]]]\n",
        b"i8 = {a={b={c={d={e={f={g={h=1}}}}}}}}\n",
        b"i9 = {a={b={c={d={e={f={g={h={i=1}}}}}}}}}\n",
        b"a.b = 1\n[a]\nc = 2\n",
        b"[a.b]\nx = 1\n[a]\nb.y = 2\n",
        b"a = { b = 1 }\na.c = 2\n",
        b's = "\\uD800"\n',
        b"d = 2026-12-26\n",
        b"d = 2026-12-26T10:00:00Z\n",
        b"t = 12:34:56\n",
        b"x = inf\ny = -nan\n",
        b"\xef\xbb\xbfa = 1\n",
        b"k = 1\nk = 2\n",
    ]


def gen_random_toml(rng: random.Random) -> bytes:
    """Synthesize a valid or near-valid random TOML document for differential testing."""
    lines: list[str] = []
    keys_used: set[str] = set()
    n_stmts = rng.randint(1, 10)
    cur_section = ""

    for _ in range(n_stmts):
        kind = rng.randrange(5)
        if kind == 0:
            sec = rng.choice(["pkg", "cfg", "net", "a.b", "a.c"])
            if sec not in keys_used:
                keys_used.add(sec)
                cur_section = sec
                lines.append(f"[{sec}]")
        elif kind == 1:
            sec = rng.choice(["items", "rules", "grants"])
            if sec not in keys_used:
                cur_section = f"{sec}[]"
                lines.append(f"[[{sec}]]")
        else:
            k = f"k{rng.randrange(12)}"
            scoped_k = f"{cur_section}:{k}"
            if scoped_k in keys_used and rng.random() < 0.85:
                continue
            keys_used.add(scoped_k)
            val = gen_random_val(rng, depth=0)
            lines.append(f"{k} = {val}")

    return ("\n".join(lines) + "\n").encode("utf-8")


def gen_random_val(rng: random.Random, depth: int) -> str:
    choice = rng.randrange(7 if depth < 3 else 5)
    if choice == 0:
        return rng.choice(
            ["0", "1", "-42", "+1_024", "0x1f", "0o755", "0b1010", "9223372036854775807"]
        )
    if choice == 1:
        return rng.choice(["0.0", "1.5", "-3.25", "1e5", "2.5e-3"])
    if choice == 2:
        return rng.choice(["true", "false"])
    if choice == 3:
        return rng.choice(['""', '"hello"', '"a\\nb\\t\\u00E9"', '"""\nmulti\nline"""'])
    if choice == 4:
        return rng.choice(["''", "'raw\\n'", "'''\nlit'''"])
    if choice == 5:
        n = rng.randint(0, 4)
        elems = ", ".join(gen_random_val(rng, depth + 1) for _ in range(n))
        return f"[{elems}]"
    n = rng.randint(0, 3)
    pairs = ", ".join(f"f{i} = {gen_random_val(rng, depth + 1)}" for i in range(n))
    return "{ " + pairs + " }"


def mutate_bytes(rng: random.Random, base: bytes) -> bytes:
    buf = bytearray(base[:MAX_INPUT_BYTES])
    if not buf:
        return b"a = 1\n"
    for _ in range(rng.randint(1, 3)):
        op = rng.randrange(6)
        if op == 0 and buf:
            idx = rng.randrange(len(buf))
            buf[idx] ^= 1 << rng.randrange(8)
        elif op == 1 and buf:
            idx = rng.randrange(len(buf))
            buf[idx] = rng.choice(list(b"[]{}.,=\"'#\\:\n\r\t0123456789abcdef_+-"))
        elif op == 2 and len(buf) > 2:
            lo = rng.randrange(len(buf))
            hi = min(len(buf), lo + rng.randint(1, 8))
            del buf[lo:hi]
        elif op == 3 and len(buf) < MAX_INPUT_BYTES - 16:
            tok = rng.choice(
                [
                    b"[[a]]\n",
                    b"[a.b]\n",
                    b'"""',
                    b"'''",
                    b"{a=1}",
                    b"\\uD800",
                    b"2026-01-01",
                    b"inf",
                ]
            )
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = tok
        elif op == 4:
            buf = bytearray(buf.replace(b"\n", b"\r\n"))
        else:
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = bytes([rng.randrange(256)])
    return bytes(buf[:MAX_INPUT_BYTES])


def pack_batch(items: list[bytes]) -> bytes:
    parts = [struct.pack("<I", len(items))]
    for data in items:
        parts.append(struct.pack("<I", len(data)))
        parts.append(data)
    return b"".join(parts)


def run_oracle_batch(
    target_path: pathlib.Path, batch_path: pathlib.Path, items: list[bytes]
) -> list[tuple[bool, bytes]] | None:
    batch_path.write_bytes(pack_batch(items))
    proc = subprocess.run(
        [str(target_path), "--oracle", str(batch_path)],
        cwd=REPO_ROOT,
        env=build_env(),
        capture_output=True,
        timeout=BATCH_TIMEOUT_S,
    )
    if proc.returncode != 0:
        print(f"[!] target failed rc={proc.returncode} stderr={proc.stderr!r}", flush=True)
        return None
    out = proc.stdout
    pos = 0
    results: list[tuple[bool, bytes]] = []
    for _ in range(len(items)):
        if pos + 5 > len(out):
            print("[!] truncated oracle output", flush=True)
            return None
        accepted = out[pos] == 1
        pos += 1
        slen = struct.unpack_from("<I", out, pos)[0]
        pos += 4
        if pos + slen > len(out):
            print("[!] truncated oracle payload", flush=True)
            return None
        payload = out[pos : pos + slen]
        pos += slen
        results.append((accepted, payload))
    return results


def verify_differential(src: bytes, accepted: bool, payload: bytes) -> str | None:
    """Compare goose-toml result against Python 3.12 stdlib tomllib."""
    if not accepted:
        return None

    try:
        text = src.decode("utf-8")
    except UnicodeDecodeError as exc:
        return f"accepted invalid UTF-8: {exc}"

    try:
        py_val = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return f"goose-toml accepted input rejected by tomllib: {exc}"

    if contains_excluded_toml_value(py_val):
        return f"goose-toml accepted excluded datetime/non-finite/oob value: {py_val!r}"

    try:
        goose_val = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        return f"invalid canonical JSON from goose-toml: {exc}"

    if not values_equal(py_val, goose_val):
        return f"value mismatch: tomllib={py_val!r} != goose-toml={goose_val!r}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iters", type=int, default=10000, help="Total fuzz inputs to verify")
    parser.add_argument("--seed", type=int, default=20261226)
    parser.add_argument("--no-build", action="store_true", help="Reuse existing target binary")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        if args.no_build and TARGET_PATH.exists():
            target_path = TARGET_PATH
        else:
            target_path = td_path / (
                "toml_fuzz_target.exe" if os.name == "nt" else "toml_fuzz_target"
            )
            build_target(target_path)

        rng = random.Random(args.seed)
        seeds = targeted_seeds()
        started = time.monotonic()
        total = 0
        accepted_count = 0
        mismatches = 0
        batch_path = td_path / "toml_batch.bin"

        res_seeds = run_oracle_batch(target_path, batch_path, seeds)
        if res_seeds is None:
            return 1
        for src, (acc, payload) in zip(seeds, res_seeds, strict=True):
            total += 1
            if acc:
                accepted_count += 1
            err = verify_differential(src, acc, payload)
            if err is not None:
                mismatches += 1
                print(f"[MISMATCH seed] {err}\n  src={src!r}", flush=True)

        while total < args.iters:
            n = min(BATCH_SIZE, args.iters - total)
            batch: list[bytes] = []
            for _ in range(n):
                mode = rng.randrange(3)
                if mode == 0:
                    batch.append(gen_random_toml(rng))
                elif mode == 1:
                    batch.append(mutate_bytes(rng, gen_random_toml(rng)))
                else:
                    batch.append(mutate_bytes(rng, rng.choice(seeds)))

            res = run_oracle_batch(target_path, batch_path, batch)
            if res is None:
                return 1
            for src, (acc, payload) in zip(batch, res, strict=True):
                total += 1
                if acc:
                    accepted_count += 1
                err = verify_differential(src, acc, payload)
                if err is not None:
                    mismatches += 1
                    print(f"[MISMATCH #{total}] {err}\n  src={src!r}", flush=True)
                    if mismatches >= 5:
                        return 1

    dt = max(time.monotonic() - started, 1e-6)
    print(
        f"[fuzz-toml] iters={total} accepted={accepted_count} "
        f"mismatches={mismatches} rate={total / dt:.1f}/s elapsed={dt:.2f}s",
        flush=True,
    )
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
