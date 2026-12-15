# SilentDrift Web (Zero-Upload Rust/WASM Browser Scanner)

Standalone 2-crate Rust/WASM companion to [SilentDrift](https://github.com/CollinsNyatundo/silentdrift) for zero-upload browser CSV forensics.

- **Live Scanner (GitHub Pages):** [`https://collinsnyatundo.github.io/silentdrift-web/`](https://collinsnyatundo.github.io/silentdrift-web/)
- **WASM Bundle Size:** `~111.5 KiB` (`web/pkg/silentdrift_wasm_bg.wasm`)
- **Test Suite:** `8/8` Rust unit & parity tests (`spec/detectors_v1.json`, tested in both whole-chunk and 1-byte-stream modes)

## Supported CSV Forensics & Guarantees
- **True `O(N)` Streaming:** Single-pass cursor framing in a Dedicated Web Worker (`web/worker.js`) reading local files in `2 MiB` `File.slice()` chunks — zero bytes ever leave your machine.
- **RFC 4180 & Locale Hardening:** Stateful multi-line quoted records (safe across chunk boundaries), standalone `\r` / `\r\n` / `\n` line endings, literal mid-field quotes (`5" pipe`), UTF-8 BOM stripping on header and concatenated inline headers, blank body row counting, negative currency prefixes (`-$19.99`, `-€1.234,56`), European `;`-delimited decimals, and 2-/3-decimal IEEE-754 `float32_quantization` parity with Python SilentDrift.
- **Safety Ceilings:** `MAX_LINE_BYTES = 1_048_576` (1 MiB per record) with fail-closed scanner poisoning, 0-byte & binary NUL-byte rejection, concurrent upload `jobId` cancellation, and deterministic `scanner.free()` cleanup in `finally`.
- **JS/WASM Constructor:** `new WasmCsvScanner(delimiter?)` validates the ASCII delimiter byte (rejecting `0`, `\n`, `\r`, `"`, and non-ASCII values by throwing a JS error).
- **Content Security Policy:** `web/index.html` ships a zero-egress `<meta>` CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; worker-src 'self'`). Note that Dedicated Worker (`worker.js`) CSP enforcement requires HTTP response headers when self-hosted (GitHub Pages does not support custom response headers).

## Build & Test
```bash
# 1. Run Rust unit & parity tests (loads spec/detectors_v1.json)
cargo test --workspace

# 2. Build release wasm32 binary and regenerate web/pkg/ via pinned wasm-bindgen-cli
cargo build --release --target wasm32-unknown-unknown -p silentdrift-wasm
WBG_VER=$(python3 -c 'import tomllib; d=tomllib.load(open("Cargo.lock","rb")); print(next(p["version"] for p in d["package"] if p["name"]=="wasm-bindgen"))')
cargo install wasm-bindgen-cli --version "$WBG_VER" --locked
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/release/silentdrift_wasm.wasm
```

## License
Dual-licensed under `PolyForm-Noncommercial-1.0.0` (free for noncommercial use) + Paid Commercial License (`COMMERCIAL-LICENSE.md` / `cnyagakan@gmail.com`).
