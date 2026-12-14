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
    pub fn new(delimiter: Option<u8>) -> Self {
        Self {
            inner: Some(CsvScanner::new(delimiter.unwrap_or(b','))),
        }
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
        let summary = sc.finish();
        serde_json::to_string(&summary).map_err(|e| JsValue::from_str(&e.to_string()))
    }
}
