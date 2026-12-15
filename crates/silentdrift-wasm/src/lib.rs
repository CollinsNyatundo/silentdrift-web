//! WebAssembly bindings (`wasm-pack --target web`) for zero-upload browser CSV scanning.

use silentdrift_core_rs::CsvScanner;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct WasmCsvScanner {
    inner: Option<CsvScanner>,
}

#[wasm_bindgen]
impl WasmCsvScanner {
    #[wasm_bindgen(constructor)]
    pub fn new(delimiter: Option<u8>) -> Result<WasmCsvScanner, JsValue> {
        let d = delimiter.unwrap_or(b',');
        if d == 0 || d == b'\n' || d == b'\r' || d == b'"' || !d.is_ascii() {
            return Err(JsValue::from_str(
                "Invalid CSV delimiter: must be a printable ASCII byte other than CR, LF, NUL, or '\"'.",
            ));
        }
        Ok(Self {
            inner: Some(CsvScanner::new(d)),
        })
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), JsValue> {
        let sc = self
            .inner
            .as_mut()
            .ok_or_else(|| JsValue::from_str("Scanner already finished."))?;
        sc.push_chunk(chunk).map_err(|e| JsValue::from_str(&e))
    }

    pub fn finish(&mut self) -> Result<String, JsValue> {
        let sc = self
            .inner
            .take()
            .ok_or_else(|| JsValue::from_str("Scanner already finished."))?;
        if sc.is_poisoned() {
            return Err(JsValue::from_str(
                "Scanner poisoned by a previous error; cannot finalize.",
            ));
        }
        let summary = sc.finish();
        serde_json::to_string(&summary).map_err(|e| JsValue::from_str(&e.to_string()))
    }
}
