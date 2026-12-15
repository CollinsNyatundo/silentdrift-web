# Bug Report — SilentDrift Web (`D:\Projects\silentdrift-web`) — 2026-12-15

## Summary
- Critical: 0 open, 4 fixed
- Intermediate: 0 open, 12 fixed
- Normal: 0 open, 3 fixed

---

## 🔴 Critical
*(None open)*

---

## 🟡 Intermediate
*(None open)*

---

## 🟢 Normal
*(None open)*

---

## ✅ Resolved

### 🔴 Critical (4/4 Fixed — 2026-12-15)
- **BUG-001:** Replaced per-line `Vec::drain(..=pos)` with single-pass forward `cursor` scanning and one `self.pending.drain(..cursor)` per chunk (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-002:** Implemented stateful RFC 4180 record framer (`in_quotes`, `field_start`, `scan_pos`) with chunk-boundary `""` and `\r\n` deferral (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-003:** Empty and header-only CSVs (`row_count == 0`) now emit `TIER_3_HARD_REFUSAL` (`authenticity_score: 0.6`) matching Python parity (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-004:** Added incrementing `jobId` cancellation in `web/app.js` and `activeJobId` guards after every `await` in `web/worker.js`.

### 🟡 Intermediate (12/12 Fixed — 2026-12-15)
- **BUG-005:** Blank lines after the header are counted as `row_count += 1` and `inline_header_or_null_rows += 1` (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-006:** Ported Python's `count_float32_noise_values` (2- and 3-decimal currencies, `< 2^24`, exponent exclusion, zero exact-binary FPs, removed `>= 20` gate) (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-007:** Stripped UTF-8 BOM (`0xEF 0xBB 0xBF` / `\u{feff}`) before quote framing and splitting on every row, and aligned `matches_header` to `>= 2` columns (or `1` for 1-col CSV) (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-008:** Wrapped `scanner.free()` inside `try ... finally` in `web/worker.js`.
- **BUG-009:** Registered `worker.onerror` and `worker.onmessageerror` with automatic dead-Worker termination and lazy respawn (`web/app.js`).
- **BUG-010:** Rejected 0-byte and binary NUL-byte files in `web/worker.js`, cleared `#output` on scan start/error, and reset `ev.target.value = ""` (`web/app.js`).
- **BUG-011:** Added `wasm-bindgen-cli` (pinned to `Cargo.lock`) bundle rebuilds in both `.github/workflows/ci.yml` and `.github/workflows/pages.yml`, and added `crates/**`, `spec/**`, `Cargo.toml`, `Cargo.lock` to `pages.yml` `paths`.
- **BUG-012:** Expanded `spec/detectors_v1.json` to 8 parity cases and loaded it in Rust unit tests (`include_str!`) testing both whole-chunk and 1-byte-stream modes (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-013:** Poisoned scanner + cleared `self.pending` on `MAX_LINE_BYTES` error, fixed off-by-one (`rec_len > MAX_LINE_BYTES`), and added standalone `\r` support (`crates/silentdrift-core-rs/src/lib.rs`, `crates/silentdrift-wasm/src/lib.rs`).
- **BUG-014:** Handled `"nan"` and ragged short rows in `ddmmyy_key_wipe` and aligned metric rounding with Python (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-015:** Added exact-before-substring column resolution + exclude list, currency & negative-prefix stripping (`-$19.99`, `-€1.234,56`), and European `;` decimal handling (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-016:** Validated delimiter in `WasmCsvScanner::new` returning `Result<WasmCsvScanner, JsValue>` (`crates/silentdrift-wasm/src/lib.rs`).

### 🟢 Normal (3/3 Fixed — 2026-12-15)
- **BUG-017:** Restricted entering quoted mode in `split_csv_line` to `at_field_start` so unescaped mid-field quotes (`5" pipe`) are preserved literally (`crates/silentdrift-core-rs/src/lib.rs`).
- **BUG-018:** Added `buf.byteLength === 0` guard in `web/worker.js`, externalized `web/styles.css` & `web/app.js`, and added a `'wasm-unsafe-eval'`-compatible zero-egress CSP meta tag to `web/index.html`.
- **BUG-019:** Moved `serde_json` to `[dev-dependencies]` in `crates/silentdrift-core-rs/Cargo.toml`.
