const statusEl = document.getElementById("status");
const outputEl = document.getElementById("output");
const fileInput = document.getElementById("fileInput");

let worker = null;
let currentJobId = 0;

function resetWorker(reason) {
  if (worker !== null) {
    try {
      worker.terminate();
    } catch (_) {
      // ignore
    }
    worker = null;
  }
  if (reason) {
    statusEl.textContent = `Worker error: ${reason}`;
    outputEl.textContent = "{}";
  }
}

function getWorker() {
  if (worker !== null) return worker;
  worker = new Worker("./worker.js", { type: "module" });
  worker.onmessage = (ev) => {
    const msg = ev.data;
    if (!msg || msg.jobId !== currentJobId) return;
    if (msg.type === "progress") {
      const pct = Math.round((msg.bytesProcessed / Math.max(msg.totalBytes, 1)) * 100);
      statusEl.textContent = `Scanning locally: ${pct}% (${msg.bytesProcessed.toLocaleString()} bytes)`;
    } else if (msg.type === "done") {
      statusEl.textContent = `Complete: ${msg.summary.adjudication_tier} (${msg.summary.row_count.toLocaleString()} rows)`;
      outputEl.textContent = JSON.stringify(msg.summary, null, 2);
    } else if (msg.type === "error") {
      statusEl.textContent = `Error: ${msg.message}`;
      outputEl.textContent = "{}";
    }
  };
  worker.onerror = (ev) => {
    resetWorker(ev.message || "WASM Worker crashed or failed to load.");
  };
  worker.onmessageerror = () => {
    resetWorker("Worker message deserialization failed.");
  };
  return worker;
}

fileInput.addEventListener("change", (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  currentJobId += 1;
  statusEl.textContent = `Scanning ${file.name} locally...`;
  outputEl.textContent = "{}";
  getWorker().postMessage({ file, jobId: currentJobId });
});
