// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Goose-native benchmark harness for goose-toml across manifest, large config,
// string-heavy, and canonical JSON round-trip workloads.
import std;
import os;
import toml from "..";

fn build_manifest_2kb(out: u8[>..]&) {
    out.clear();
    out.append("# Pinion v1 manifest benchmark fixture (~2 KB)\n");
    out.append("[package]\n");
    out.append("schema = 1\n");
    out.append("kind = \"hybrid\"\n");
    out.append("id = \"anser.catalog-inspector\"\n");
    out.append("name = \"Catalog Inspector & Verifier\"\n");
    out.append("version = \"1.4.2\"\n");
    out.append("description = \"Inspects pages, extracts structured data, and runs compiled filters.\"\n");
    out.append("license = \"Apache-2.0\"\n");
    out.append("homepage = \"https://anser-web.dev/extensions/catalog-inspector\"\n");
    out.append("repository = \"https://github.com/anser-web/catalog-inspector\"\n");
    out.append("min_anser = \"0.2.0\"\n");
    out.append("default_locale = \"en\"\n");
    out.append("icon = \"icons/inspector.svg\"\n\n");
    out.append("[capabilities.private]\n");
    out.append("storage = { kv_mb = 16, session_mb = 8, collections_mb = 64 }\n");
    out.append("vault = false\n");
    out.append("wasm = { enabled = true, max_memory_mb = 32, jit = true }\n");
    out.append("automation_out_vfs = true\n");
    out.append("mcp_expose = true\n\n");
    out.append("[[capabilities.grants]]\n");
    out.append("session = \"user-tab\"\n");
    out.append("scope = \"active-tab\"\n");
    out.append("actions = [\"dom.read\", \"debug.observe\", \"net.block\"]\n");
    out.append("modality = \"ephemeral\"\n");
    out.append("reason = \"Inspect active tab structure when invoked by the user\"\n\n");
    out.append("[[capabilities.grants]]\n");
    out.append("session = \"isolated\"\n");
    out.append("scope = \"host-pattern\"\n");
    out.append("hosts = [\"https://books.toscrape.com/*\", \"https://*.example.com/*\"]\n");
    out.append("actions = [\"automation.sessions\", \"dom.read\", \"net.block\"]\n");
    out.append("modality = \"install\"\n");
    out.append("reason = \"Run isolated static verification sweeps\"\n\n");
    out.append("[background]\n");
    out.append("runtime = \"hybrid\"\n");
    out.append("entry = \"src/background.js\"\n");
    out.append("hibernation = \"auto\"\n");
    out.append("idle_timeout_sec = 30\n");
    out.append("state_max_kb = 512\n");
    out.append("[background.limits]\n");
    out.append("fuel_per_event = 2_000_000\n");
    out.append("max_code_kb = 4096\n");
    out.append("max_str_mb = 32\n\n");
    out.append("[automation]\n");
    out.append("runtime = \"hybrid\"\n");
    out.append("entry = \"src/scrape.js\"\n");
    out.append("default_profile = \"static\"\n");
    out.append("max_concurrent_pages = 8\n");
    out.append("max_requests_per_min = 120\n");
    out.append("max_download_mb = 256\n");
    out.append("timeout_ms = 30000\n");
    out.append("viewport = { width = 1280, height = 720, scale = 1.0 }\n");
    out.append("retries = { max = 2, backoff_ms = 500, retry_on = [429, 502, 503, 504] }\n\n");
    out.append("[automation.out_vfs]\n");
    out.append("allow_formats = [\"json\", \"jsonl\", \"csv\", \"md\", \"png\", \"pdf\", \"har\", \"trace\"]\n");
    out.append("max_files = 1000\n");
    out.append("max_total_mb = 512\n");
    out.append("atomic_rename = true\n");
    out.append("allow_overwrite = false\n\n");
    out.append("[[network.rulesets]]\n");
    out.append("id = \"strip-heavy-assets\"\n");
    out.append("format = \"ubo\"\n");
    out.append("path = \"rules/strip-media.txt\"\n");
    out.append("enabled = true\n\n");
    out.append("[[ui.commands]]\n");
    out.append("id = \"inspect-page\"\n");
    out.append("title = \"Inspect active page layout and A11y\"\n");
    out.append("shortcut = \"Alt+Shift+I\"\n");
    out.append("mode = \"action\"\n");
    out.append("when = \"tab.isWeb\"\n\n");
    out.append("[[mcp.tools]]\n");
    out.append("name = \"extract_catalog_items\"\n");
    out.append("description = \"Extract structured catalog records with zero page JS.\"\n");
    out.append("read_only = true\n");
    out.append("confirm = \"first-use\"\n");
}

fn build_large_config_32kb(out: u8[>..]&) {
    out.clear();
    out.append("# Multi-section 32 KB benchmark config with comments, dotted keys, inline tables, arrays\n");
    out.append("[global]\n");
    out.append("schema = 1\n");
    out.append("service_name = \"goose-toml-bench-service\"\n");
    out.append("flags.enable_cache = true\n");
    out.append("flags.strict_utf8 = true\n");
    out.append("limits.max_conns = 4096\n");
    out.append("limits.timeout_ratio = 1.75\n\n");

    for i in 80 {
        out.append("# Section comment explaining worker pool configuration and routing overrides\n");
        out.append("[[workers]]\n");
        out.append("id = \"worker-pool-");
        format(out, i);
        out.append("\"\n");
        out.append("enabled = true\n");
        out.append("weight = ");
        format(out, (i + 1) * 10);
        out.append("\n");
        out.append("ratio = 0.875\n");
        out.append("hex_mask = 0x00ff_1234\n");
        out.append("tags = [\"prod\", \"edge\", \"sans-io\", \"zero-alloc\"]\n");
        out.append("endpoint = { host = \"node-");
        format(out, i);
        out.append(".internal.example.com\", port = 8443, tls = true }\n");
        out.append("notes = \"\"\"\n");
        out.append("Automated configuration block for worker node handling static rulesets.\n");
        out.append("Keeps predictable latency under high concurrency.\"\"\"\n");
        out.append("raw_pattern = '^https://cdn\\.example\\.com/assets/[a-z0-9_-]+\\.js$'\n\n");
    }
}

fn build_string_heavy_24kb(out: u8[>..]&) {
    out.clear();
    out.append("[strings]\n");
    for i in 120 {
        out.append("s_");
        format(out, i);
        out.append(" = \"The quick brown fox jumps over the lazy dog while parsing UTF-8 TOML manifests at wire speed without allocation overhead \\\"quoted\\\" \\n\"\n");
        out.append("r_");
        format(out, i);
        out.append(" = 'https://static.example.com/v2/bundles/extension/assets/scripts/content_world_isolated_bridge_runtime.min.js'\n");
    }
}

fn sort_i64(xs: i64[:]) {
    for i in 1..xs.len {
        let v = xs[i];
        var j = i;
        while j > 0 && xs[j - 1] > v {
            xs[j] = xs[j - 1];
            j = j - 1;
        }
        xs[j] = v;
    }
}

fn report_bench(name: const u8[:], bytes: i64, iters: i64, samples_ns: i64[:]) {
    sort_i64(samples_ns);
    let med_ns = samples_ns[samples_ns.len / 2];
    let ns_per_op = (med_ns as f64) / iters;
    let total_bytes = (bytes as f64) * iters;
    let mb_per_s = (total_bytes / med_ns) * 1000.0;
    var line: u8[..256] = [];
    line.append("BENCH ");
    line.append(name);
    line.append(" bytes=");
    format(line, bytes);
    line.append(" iters=");
    format(line, iters);
    line.append(" ns/op=");
    format_flt(line, ns_per_op, 1);
    line.append(" MB/s=");
    format_flt(line, mb_per_s, 1);
    line.push('\n');
    write_stdout(line[..]);
}

fn main() {
    var manifest_2kb: u8[>..] = [];
    var config_32kb:  u8[>..] = [];
    var strings_24kb: u8[>..] = [];
    build_manifest_2kb(manifest_2kb);
    build_large_config_32kb(config_32kb);
    build_string_heavy_24kb(strings_24kb);

    let lim = toml::Limits { .. };
    var doc = toml::Doc { .. };
    var json_out: u8[>..] = [];

    // Pre-generate JSON payload for json_bridge benchmark.
    assert(toml::parse(doc, manifest_2kb[..], lim) == toml::Error.Ok);
    assert(toml::to_canonical_json(doc, json_out) == toml::Error.Ok);
    var manifest_json: u8[>..] = [];
    manifest_json.append(json_out[..]);

    // Warmup all workloads.
    for _ in 50 {
        assert(toml::parse(doc, manifest_2kb[..], lim) == toml::Error.Ok);
    }
    assert(toml::parse(doc, config_32kb[..], lim) == toml::Error.Ok);
    assert(toml::parse(doc, strings_24kb[..], lim) == toml::Error.Ok);
    assert(toml::parse_json(doc, manifest_json[..], lim) == toml::Error.Ok);

    var samples: i64[7] = [0; 7];
    var sink:    i64    = 0;

    // 1. Medium 2 KB manifest parse
    let iters_2kb: i64 = 5000;
    for r in 7 {
        let t0 = time_ns();
        for _ in iters_2kb {
            let e = toml::parse(doc, manifest_2kb[..], lim);
            if e == toml::Error.Ok { sink = sink + doc.nodes.len; }
        }
        samples[r] = time_ns() - t0;
    }
    report_bench("toml_parse_manifest_2kb", manifest_2kb.len, iters_2kb, samples[..]);

    // 2. Large 32 KB multi-section config parse
    let iters_32kb: i64 = 500;
    for r in 7 {
        let t0 = time_ns();
        for _ in iters_32kb {
            let e = toml::parse(doc, config_32kb[..], lim);
            if e == toml::Error.Ok { sink = sink + doc.nodes.len; }
        }
        samples[r] = time_ns() - t0;
    }
    report_bench("toml_parse_config_32kb", config_32kb.len, iters_32kb, samples[..]);

    // 3. String-heavy 24 KB payload parse
    let iters_str: i64 = 500;
    for r in 7 {
        let t0 = time_ns();
        for _ in iters_str {
            let e = toml::parse(doc, strings_24kb[..], lim);
            if e == toml::Error.Ok { sink = sink + doc.nodes.len; }
        }
        samples[r] = time_ns() - t0;
    }
    report_bench("toml_parse_strings_24kb", strings_24kb.len, iters_str, samples[..]);

    // 4. Canonical JSON emit on 2 KB manifest
    assert(toml::parse(doc, manifest_2kb[..], lim) == toml::Error.Ok);
    let iters_emit: i64 = 5000;
    for r in 7 {
        let t0 = time_ns();
        for _ in iters_emit {
            let e = toml::to_canonical_json(doc, json_out);
            if e == toml::Error.Ok { sink = sink + json_out.len; }
        }
        samples[r] = time_ns() - t0;
    }
    report_bench("to_canonical_json_2kb", json_out.len, iters_emit, samples[..]);

    // 5. JSON bridge parse on 2 KB manifest JSON
    let iters_json: i64 = 5000;
    for r in 7 {
        let t0 = time_ns();
        for _ in iters_json {
            let e = toml::parse_json(doc, manifest_json[..], lim);
            if e == toml::Error.Ok { sink = sink + doc.nodes.len; }
        }
        samples[r] = time_ns() - t0;
    }
    report_bench("parse_json_manifest_2kb", manifest_json.len, iters_json, samples[..]);

    assert(sink > 0);
}
