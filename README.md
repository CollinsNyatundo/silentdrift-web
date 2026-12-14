# SilentDrift Web (Zero-Upload Rust/WASM Browser Scanner)

Standalone 2-crate Rust/WASM companion to [SilentDrift](https://github.com/CollinsNyatundo/silentdrift) for zero-upload browser CSV forensics on `https://collinsnyagaka.com/silentdrift`.

## Build & Test
```bash
# Run Rust unit tests (parity with Python spec/detectors_v1.json)
cargo test --workspace

# Build browser WASM bundle into web/pkg/
wasm-pack build crates/silentdrift-wasm --target web --out-dir ../../web/pkg
```

## License
Dual-licensed under `PolyForm-Noncommercial-1.0.0` (free for noncommercial use) + Commercial License (`cnyagakan@gmail.com`).
