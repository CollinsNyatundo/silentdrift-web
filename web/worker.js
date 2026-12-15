// Zero-upload Web Worker streaming local CSV files in 2 MB slices into silentdrift-wasm
import init, { WasmCsvScanner } from "./pkg/silentdrift_wasm.js";

let ready = false;
let activeJobId = 0;

self.onmessage = async (e) => {
  const { file, delimiter = 44, jobId = 0 } = e.data;
  activeJobId = jobId;
  let scanner = null;
  try {
    if (!file || file.size === 0) {
      throw new Error("Empty file (0 bytes) — cannot audit as a valid CSV.");
    }
    if (!ready) {
      await init();
      ready = true;
    }
    if (jobId !== activeJobId) return;

    scanner = new WasmCsvScanner(delimiter);
    const chunkBytes = 2 * 1024 * 1024;
    let offset = 0;
    let isFirstChunk = true;

    while (offset < file.size) {
      const slice = file.slice(offset, offset + chunkBytes);
      const buf = new Uint8Array(await slice.arrayBuffer());
      if (jobId !== activeJobId) return;
      if (buf.byteLength === 0) {
        throw new Error("File shrank or became unreadable during local scan.");
      }
      if (isFirstChunk) {
        isFirstChunk = false;
        const probeLen = Math.min(buf.byteLength, 8192);
        for (let i = 0; i < probeLen; i++) {
          if (buf[i] === 0) {
            throw new Error("Binary file detected (NUL byte found); expected UTF-8 CSV.");
          }
        }
      }
      scanner.push_chunk(buf);
      offset += buf.byteLength;
      self.postMessage({ type: "progress", jobId, bytesProcessed: offset, totalBytes: file.size });
    }
    if (jobId !== activeJobId) return;
    const summaryJson = scanner.finish();
    self.postMessage({ type: "done", jobId, summary: JSON.parse(summaryJson) });
  } catch (err) {
    if (jobId === activeJobId) {
      self.postMessage({ type: "error", jobId, message: String(err) });
    }
  } finally {
    if (scanner !== null) {
      try {
        scanner.free();
      } catch (_) {
        // Ignore double-free if already consumed
      }
    }
  }
};
