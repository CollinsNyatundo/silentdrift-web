// Zero-upload Web Worker streaming local CSV files in 2 MB slices into silentdrift-wasm
import init, { WasmCsvScanner } from "./pkg/silentdrift_wasm.js";

let ready = false;

self.onmessage = async (e) => {
  const { file, delimiter = 44 } = e.data;
  try {
    if (!ready) {
      await init();
      ready = true;
    }
    const scanner = new WasmCsvScanner(delimiter);
    const chunkBytes = 2 * 1024 * 1024;
    let offset = 0;
    while (offset < file.size) {
      const slice = file.slice(offset, offset + chunkBytes);
      const buf = new Uint8Array(await slice.arrayBuffer());
      scanner.push_chunk(buf);
      offset += buf.byteLength;
      self.postMessage({ type: "progress", bytesProcessed: offset, totalBytes: file.size });
    }
    const summaryJson = scanner.finish();
    self.postMessage({ type: "done", summary: JSON.parse(summaryJson) });
  } catch (err) {
    self.postMessage({ type: "error", message: String(err) });
  }
};
