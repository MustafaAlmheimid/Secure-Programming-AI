const dz = document.getElementById("dropzone");
const input = document.getElementById("fileInput");
const list = document.getElementById("fileList");
const clearBtn = document.getElementById("clearBtn");
const scanBtn = document.getElementById("scanBtn");
const stateEl = document.getElementById("scanState");
const bar = document.getElementById("barFill");
const preview = document.getElementById("preview");
const logsEl = document.getElementById("logs");
const downloadJson = document.getElementById("downloadJson");
const downloadMd = document.getElementById("downloadMd");

const endpointEl = document.getElementById("endpoint");
const modelEl = document.getElementById("model");
const tempEl = document.getElementById("temp");
const timeoutEl = document.getElementById("timeout");
const maxLinesEl = document.getElementById("maxLines");
const overlapEl = document.getElementById("overlap");
const fastModeEl = document.getElementById("fastMode");
const concurrencyEl = document.getElementById("concurrency");

let files = [];
let lastResult = null;

function fmtBytes(n){
  if (n < 1024) return `${n} B`;
  const kb = n/1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb/1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  const gb = mb/1024;
  return `${gb.toFixed(1)} GB`;
}

function renderFiles(){
  list.innerHTML = "";
  files.forEach((f, idx) => {
    const row = document.createElement("div");
    row.className = "file";
    row.innerHTML = `
      <div class="left">
        <div class="name">${f.name}</div>
        <div class="size">${fmtBytes(f.size)}</div>
      </div>
      <button class="btn small" data-idx="${idx}">Remove</button>
    `;
    row.querySelector("button").addEventListener("click", () => {
      files.splice(idx, 1);
      renderFiles();
    });
    list.appendChild(row);
  });
}

dz.addEventListener("click", () => input.click());

dz.addEventListener("dragover", (e) => {
  e.preventDefault();
  dz.classList.add("drag");
});
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", (e) => {
  e.preventDefault();
  dz.classList.remove("drag");
  const dropped = Array.from(e.dataTransfer.files || []);
  files = files.concat(dropped);
  renderFiles();
});

input.addEventListener("change", () => {
  const chosen = Array.from(input.files || []);
  files = files.concat(chosen);
  input.value = "";
  renderFiles();
});

clearBtn.addEventListener("click", () => {
  files = [];
  renderFiles();
});

function setProgress(p){
  const pct = Math.max(0, Math.min(1, p));
  bar.style.width = `${Math.round(pct*100)}%`;
}

function setState(s, ok=true){
  stateEl.textContent = s;
  stateEl.style.color = ok ? "var(--accent)" : "rgba(248,113,113,0.95)";
}

function downloadBlob(filename, text){
  const blob = new Blob([text], {type:"text/plain;charset=utf-8"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

downloadJson.addEventListener("click", () => {
  if (!lastResult) return;
  downloadBlob("report.json", JSON.stringify(lastResult, null, 2));
});

downloadMd.addEventListener("click", () => {
  if (!lastResult) return;
  downloadBlob("report.md", lastResult.markdown || "");
});

async function pollJob(jobId){
  while(true){
    const r = await fetch(`/api/scan/status/${jobId}`);
    const data = await r.json();

    if (data.logs){
      logsEl.textContent = data.logs.join("\n");
      logsEl.scrollTop = logsEl.scrollHeight;
    }

    setProgress(data.progress || 0);

    if (data.status === "done"){
      setState("Done", true);
      lastResult = data.result;
      preview.textContent = data.result?.markdown || "(no report)";
      downloadJson.disabled = false;
      downloadMd.disabled = false;
      return;
    }

    if (data.status === "error"){
      setState("Failed", false);
      preview.textContent = `Scan failed.\n\n${data.error || ""}`;
      return;
    }

    setState("Running…", true);
    await new Promise(res => setTimeout(res, 600));
  }
}

scanBtn.addEventListener("click", async () => {
  downloadJson.disabled = true;
  downloadMd.disabled = true;
  lastResult = null;

  if (files.length === 0){
    setState("No files selected", false);
    return;
  }

  setState("Starting…", true);
  setProgress(0.02);
  preview.textContent = "Scanning…";
  logsEl.textContent = "";

  const fd = new FormData();
  files.forEach(f => fd.append("files", f));

  fd.append("endpoint", endpointEl.value.trim());
  fd.append("model", modelEl.value.trim());
  fd.append("temperature", tempEl.value);
  fd.append("timeout_seconds", timeoutEl.value);
  fd.append("max_lines", maxLinesEl.value);
  fd.append("overlap", overlapEl.value);
  fd.append("fast_mode", fastModeEl.checked ? "true" : "false");
  fd.append("concurrency", concurrencyEl.value);

  const resp = await fetch("/api/scan/start", {
    method: "POST",
    body: fd
  });

  if (!resp.ok){
    setState("Failed", false);
    preview.textContent = `Scan failed.\nHTTP ${resp.status}`;
    return;
  }

  const { job_id } = await resp.json();
  await pollJob(job_id);
});
