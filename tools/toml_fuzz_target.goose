// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Hostile fuzz and differential oracle target for `goose-toml`.
// Invoked by `tools/fuzz_toml.py` in batch or `--oracle` mode.
import std;
import os;
import toml from "..";

fn fuzz_read_le_u32(buf: const u8[:], pos: i64&) -> u32, bool {
    guard pos >= 0 && pos <= buf.len - 4 else { return 0, false; }
    let s = buf[pos..pos + 4];
    guard s.len == 4 else { return 0, false; }
    pos = pos + 4;
    return s[0] | ((s[1] as u32) << 8) | ((s[2] as u32) << 16) | ((s[3] as u32) << 24), true;
}

fn fuzz_append_le_u32(dst: u8[>..]&, v: u32) {
    dst.push((v & 0xFF) as! u8);
    dst.push(((v >> 8) & 0xFF) as! u8);
    dst.push(((v >> 16) & 0xFF) as! u8);
    dst.push(((v >> 24) & 0xFF) as! u8);
}

fn verify_one_toml_payload(
    payload: const u8[:],
    doc1:    toml::TomlDoc&,
    doc2:    toml::TomlDoc&,
    json1:   u8[>..]&,
    json2:   u8[>..]&,
    tlim:    toml::TomlLimits,
) -> bool {
    let err = toml::toml_parse(doc1, payload, tlim);
    if err != toml::TomlError.Ok {
        return true;
    }

    let jerr1 = toml::toml_doc_to_canonical_json(doc1, json1);
    if jerr1 != toml::TomlError.Ok {
        write_stderr("fail: jerr1=");
        write_stderr(toml::toml_error_name(jerr1));
        write_stderr("\n");
        return false;
    }

    let berr = toml::json_to_toml_doc(doc2, json1[..], tlim);
    if berr != toml::TomlError.Ok {
        write_stderr("fail: berr=");
        write_stderr(toml::toml_error_name(berr));
        write_stderr("\n");
        return false;
    }

    let jerr2 = toml::toml_doc_to_canonical_json(doc2, json2);
    if jerr2 != toml::TomlError.Ok {
        write_stderr("fail: jerr2=");
        write_stderr(toml::toml_error_name(jerr2));
        write_stderr("\n");
        return false;
    }
    if json1[..] != json2[..] {
        write_stderr("fail: json mismatch\n");
        return false;
    }
    return true;
}

fn run_oracle_batch(batch_path: const u8[:]) {
    var batch: u8[>..] = [];
    guard read_file(batch_path, batch) else {
        write_stderr("failed to read oracle batch\n");
        exit(2);
    }
    var pos: i64 = 0;
    let count, ok_c = fuzz_read_le_u32(batch[..], pos);
    guard ok_c else { exit(3); }

    let tlim = toml::TomlLimits { .. };
    var doc1 = toml::TomlDoc { .. };
    var doc2 = toml::TomlDoc { .. };
    var json1:   u8[>..] = [];
    var json2:   u8[>..] = [];
    var out_buf: u8[>..] = [];

    for _ in count {
        let plen, ok_l = fuzz_read_le_u32(batch[..], pos);
        guard ok_l && plen <= batch.len - pos else { exit(3); }
        let payload = batch[pos..pos + plen];
        pos = pos + plen;

        let err = toml::toml_parse(doc1, payload, tlim);
        if err != toml::TomlError.Ok {
            out_buf.push(0);
            let ename = toml::toml_error_name(err);
            fuzz_append_le_u32(out_buf, ename.len as! u32);
            out_buf.append(ename);
            continue;
        }
        guard verify_one_toml_payload(payload, doc1, doc2, json1, json2, tlim) else {
            write_stderr("round-trip invariant failure\n");
            exit(4);
        }
        out_buf.push(1);
        fuzz_append_le_u32(out_buf, json1.len as! u32);
        out_buf.append(json1[..]);
    }

    write_stdout(out_buf[..]);
}

fn main() {
    let argv = args();
    guard argv.len >= 2 else {
        write_stderr("usage: toml_fuzz_target [--oracle] <batch.bin>\n");
        exit(2);
    }

    if argv[1] == "--oracle" {
        guard argv.len >= 3 else { exit(2); }
        run_oracle_batch(argv[2]);
        return;
    }

    var batch: u8[>..] = [];
    guard read_file(argv[1], batch) else {
        write_stderr("failed to read batch\n");
        exit(2);
    }

    var pos: i64 = 0;
    let count, ok_c = fuzz_read_le_u32(batch[..], pos);
    guard ok_c else { exit(3); }

    let tlim = toml::TomlLimits { .. };
    var doc1 = toml::TomlDoc { .. };
    var doc2 = toml::TomlDoc { .. };
    var json1: u8[>..] = [];
    var json2: u8[>..] = [];

    for _ in count {
        let plen, ok_l = fuzz_read_le_u32(batch[..], pos);
        guard ok_l && plen <= batch.len - pos else { exit(3); }
        let payload = batch[pos..pos + plen];
        pos = pos + plen;

        guard verify_one_toml_payload(payload, doc1, doc2, json1, json2, tlim) else {
            write_stderr("round-trip invariant failure\n");
            exit(4);
        }
    }
}
