# app1.py
# Fast OWASP Top 10:2025 Secure Code Inspector (Uploads -> Scan -> Report)
# Run:
#   pip install fastapi uvicorn httpx jinja2 python-multipart pypdf python-docx
#   uvicorn app1:app --host 127.0.0.1 --port 8090

import asyncio
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request


# ---------------------------
# OWASP Top 10:2025 (A01..A10)
# ---------------------------
OWASP_2025: Dict[str, str] = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
OWASP_KEYS = set(OWASP_2025.keys())

DEFAULT_OLLAMA_ENDPOINT = "http://127.0.0.1:11434/api/generate"

# Speed defaults (tune these)
DEFAULT_MAX_LINES = 220
DEFAULT_OVERLAP = 20
DEFAULT_CONCURRENCY = 6
DEFAULT_TIMEOUT = 180
DEFAULT_TEMPERATURE = 0.0

# Safety limits
MAX_TOTAL_FILES = 1500
MAX_TOTAL_CHUNKS = 6000
MAX_FILE_BYTES = 8 * 1024 * 1024  # 8MB per file
MAX_TOTAL_BYTES = 64 * 1024 * 1024  # total upload cap (soft)

# Model options
DEFAULT_NUM_CTX = 2048
NUM_PREDICT_FAST = 520
NUM_PREDICT_NORMAL = 950

# ---------------------------
# App setup
# ---------------------------
app = FastAPI(title="Secure Code Inspector UI")
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

# ---------------------------
# In-memory job store
# ---------------------------
@dataclass
class JobState:
    job_id: str
    created_at: float = field(default_factory=time.time)
    status: str = "queued"  # queued | running | done | error
    progress: float = 0.0
    logs: List[str] = field(default_factory=list)
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

JOBS: Dict[str, JobState] = {}

# ---------------------------
# Utility
# ---------------------------
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def now_ms() -> int:
    return int(time.time() * 1000)

def clamp_int(x: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, x))

def clamp_float(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))

def safe_json_from_text(txt: str) -> Any:
    txt = (txt or "").strip()
    if not txt:
        return []
    # remove markdown fences
    txt = re.sub(r"^\s*```(?:json)?\s*", "", txt, flags=re.IGNORECASE).strip()
    txt = re.sub(r"\s*```\s*$", "", txt).strip()

    try:
        return json.loads(txt)
    except Exception:
        pass

    m = re.search(r"(\[[\s\S]*\]|\{[\s\S]*\})", txt)
    if not m:
        return []
    try:
        return json.loads(m.group(1))
    except Exception:
        return []

def chunk_text_by_lines(text: str, max_lines: int, overlap: int) -> List[Tuple[int, int, str]]:
    lines = text.splitlines(True)
    n = len(lines)
    out: List[Tuple[int, int, str]] = []
    i = 0
    while i < n:
        start = i
        end = min(i + max_lines, n)
        out.append((start + 1, end, "".join(lines[start:end])))
        if end == n:
            break
        i = max(0, end - overlap)
    return out

def is_probably_binary(b: bytes) -> bool:
    if not b:
        return False
    sample = b[:4096]
    return (b"\x00" in sample)

def try_extract_text(filename: str, content: bytes) -> Tuple[str, str]:
    name = (filename or "").lower().strip()

    if len(content) > MAX_FILE_BYTES:
        return "", f"skipped (too large > {MAX_FILE_BYTES} bytes)"

    # Skip binary except PDF/DOCX (we can extract)
    if is_probably_binary(content) and not (name.endswith(".pdf") or name.endswith(".docx")):
        return "", "binary (skipped)"

    # PDF
    if name.endswith(".pdf"):
        try:
            from pypdf import PdfReader  # type: ignore
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as f:
                f.write(content)
                tmp = f.name
            reader = PdfReader(tmp)
            pages = [(p.extract_text() or "") for p in reader.pages]
            os.unlink(tmp)
            txt = "\n".join(pages).strip()
            return txt, "pdf extracted"
        except Exception:
            try:
                return content.decode("utf-8", errors="replace"), "pdf decode fallback"
            except Exception:
                return "", "pdf extraction failed"

    # DOCX
    if name.endswith(".docx"):
        try:
            import docx  # type: ignore
            with tempfile.NamedTemporaryFile(delete=False, suffix=".docx") as f:
                f.write(content)
                tmp = f.name
            d = docx.Document(tmp)
            os.unlink(tmp)
            txt = "\n".join([p.text for p in d.paragraphs]).strip()
            return txt, "docx extracted"
        except Exception:
            try:
                return content.decode("utf-8", errors="replace"), "docx decode fallback"
            except Exception:
                return "", "docx extraction failed"

    # Default text decode
    try:
        return content.decode("utf-8", errors="replace"), "text decoded (utf-8 replace)"
    except Exception:
        return "", "decode failed"

# ---------------------------
# Fast prefilter (covers A01..A10 signals)
# ---------------------------
SUSPICIOUS_PATTERNS = [
    # A01 / A07 auth & access control
    r"\b(isAdmin|admin|role|permission|authorize|authz|acl|rbac|idor)\b",
    r"\b(jwt|bearer|authorization|session|cookie)\b",
    r"\b(login|signin|authenticate|mfa|2fa|otp|totp|password reset)\b",

    # A02 misconfig / dangerous defaults
    r"\b(debug|traceback|stack trace|dev mode|cors|allow-origin)\b",
    r"\b(0\.0\.0\.0|localhost)\b.*\b(allow|expose|public)\b",

    # A03 supply chain / CI/CD / deps
    r"\b(package\.json|requirements\.txt|pom\.xml|build\.gradle|go\.mod)\b",
    r"\b(github action|ci/cd|pipeline|artifact|registry)\b",

    # A04 crypto issues
    r"\b(md5|sha1|rc4|des|aes-ecb|plaintext|hardcoded key|iv)\b",
    r"\b(private key|secret key|encryption key)\b",

    # A05 injection (SQL/NoSQL/OS/template), XSS, SSRF-ish
    r"\b(select|insert|update|delete|drop|union\s+select)\b",
    r"\b(innerHTML|dangerouslySetInnerHTML|document\.write|<script|onerror=|onload=)\b",
    r"\b(eval\(|exec\(|system\(|popen\(|subprocess)\b",
    r"\b(http(s)?://)\b.*\b(req|request|get|post|fetch)\b",

    # A08 integrity / deserialization
    r"\b(deserialize|pickle|yaml\.load|ObjectInputStream)\b",
    r"\b(signature|checksum|verify|integrity)\b",

    # A09 logging gaps
    r"\b(logger|log\(|console\.log|print\(|audit)\b",
    r"\b(no log|disable(d)? logging|suppress)\b",

    # A10 exception handling
    r"\b(except\s*:\s*pass|catch\s*\([^)]*\)\s*\{\s*\})\b",
    r"\b(throw|raise)\b.*\b(silent|ignore)\b",

    # secrets anywhere
    r"\b(api[_-]?key|secret|token|password)\b",
]
SUSP_RE = re.compile("(" + "|".join(SUSPICIOUS_PATTERNS) + ")", re.IGNORECASE | re.MULTILINE)

def should_send_chunk_to_llm(chunk: str, fast_mode: bool) -> bool:
    if not chunk.strip():
        return False
    if fast_mode:
        return bool(SUSP_RE.search(chunk))
    # Normal mode: avoid tiny chunks
    return sum(c.isalnum() for c in chunk) >= 60

# ---------------------------
# Prompts (OWASP 2025, full A01..A10)
# ---------------------------
OWASP_REFERENCE_2025_SHORT = "\n".join([
    "OWASP Top 10:2025 (short reference):",
    "A01 Broken Access Control: missing/weak authorization, IDOR, privilege issues",
    "A02 Security Misconfiguration: insecure defaults, headers, debug, permissions, cloud misconfig",
    "A03 Software Supply Chain Failures: dependency compromise, CI/CD, registry, build tampering",
    "A04 Cryptographic Failures: weak crypto, missing encryption, bad key mgmt, insecure TLS",
    "A05 Injection: SQL/NoSQL/OS/LDAP/template injection, unsafe concatenation, untrusted eval",
    "A06 Insecure Design: missing threat modeling, unsafe flows, missing rate limits, logic flaws",
    "A07 Authentication Failures: weak auth, session issues, brute force, poor MFA, token flaws",
    "A08 Software or Data Integrity Failures: unsigned updates, deserialization, integrity gaps",
    "A09 Security Logging and Alerting Failures: missing logs, poor detection, no alerts/monitoring",
    "A10 Mishandling of Exceptional Conditions: silent failures, info leaks, unsafe error handling",
])

def build_detector_prompt(file: str, ls: int, le: int, chunk: str) -> str:
    return f"""Output ONLY valid JSON array. No markdown.

You must classify issues using OWASP Top 10:2025 codes A01..A10.
Return [] if nothing is suspicious.

Schema for each finding (exact keys):
title, owasp, severity, confidence, risk_summary, fix_recommendation, line_start, line_end, evidence_code

Rules:
- owasp must be one of: A01,A02,A03,A04,A05,A06,A07,A08,A09,A10
- severity must be: Low, Medium, High, Critical
- confidence is 0.0 to 1.0
- evidence_code must be copied from the provided chunk

Important classification:
- If the issue is unparameterized SQL query / concatenation -> title must include "SQL Injection" and owasp="A05"
- If the issue is unsafe HTML output -> title must include "Cross-Site Scripting (XSS)" and owasp="A05"

{OWASP_REFERENCE_2025_SHORT}

File: {file}
Lines: {ls}-{le}

CHUNK:
{chunk}
"""

# ---------------------------
# Normalize + Dedupe
# ---------------------------
ALLOWED_SEVERITY = {"Low", "Medium", "High", "Critical"}

def normalize_findings(parsed: Any, file_rel: str, chunk_ls: int, chunk_le: int) -> List[Dict[str, Any]]:
    if not isinstance(parsed, list):
        return []

    needed = {"title","owasp","severity","confidence","risk_summary","fix_recommendation","line_start","line_end","evidence_code"}
    out: List[Dict[str, Any]] = []

    for f in parsed:
        if not isinstance(f, dict):
            continue
        if not needed.issubset(set(f.keys())):
            continue

        o = str(f.get("owasp", "")).strip()
        if o not in OWASP_KEYS:
            continue

        sev = str(f.get("severity", "Medium")).strip().title()
        if sev not in ALLOWED_SEVERITY:
            sev = "Medium"

        try:
            conf = float(f.get("confidence", 0.5))
        except Exception:
            conf = 0.5
        conf = clamp_float(conf, 0.0, 1.0)

        title = (str(f.get("title", "")).strip() or "Security issue").strip()
        risk = (str(f.get("risk_summary", "")).strip()).strip()
        fix = (str(f.get("fix_recommendation", "")).strip()).strip()
        evidence = (str(f.get("evidence_code", "")).strip()).strip()

        try:
            l1 = int(f.get("line_start", chunk_ls))
            l2 = int(f.get("line_end", chunk_le))
        except Exception:
            l1, l2 = chunk_ls, chunk_le
        if l2 < l1:
            l1, l2 = l2, l1

        l1 = max(chunk_ls, min(chunk_le, l1))
        l2 = max(chunk_ls, min(chunk_le, l2))

        out.append({
            "title": title,
            "owasp": o,
            "severity": sev,
            "confidence": conf,
            "risk_summary": risk,
            "fix_recommendation": fix,
            "file": file_rel,
            "line_start": l1,
            "line_end": l2,
            "evidence_code": evidence,
        })

    return out

def dedupe_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: set[str] = set()
    out: List[Dict[str, Any]] = []

    for f in findings:
        key = (
            f.get("file",""),
            f.get("owasp",""),
            f.get("title",""),
            int(f.get("line_start",0)),
            int(f.get("line_end",0)),
            (f.get("evidence_code","") or "")[:220],
        )
        h = hashlib.sha1(repr(key).encode("utf-8", errors="ignore")).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        out.append(f)

    rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    out.sort(key=lambda x: (rank.get(x.get("severity","Medium"), 2), float(x.get("confidence",0.5))), reverse=True)
    return out

# ---------------------------
# Report formatting
# ---------------------------
def build_report(findings: List[Dict[str, Any]], files: List[str]) -> Dict[str, Any]:
    by = {k: 0 for k in OWASP_2025.keys()}
    for f in findings:
        o = f.get("owasp")
        if o in by:
            by[o] += 1

    report: Dict[str, Any] = {
        "tool": "secure-code-inspector-ui",
        "target": {
            "repo_path": "(uploads)",
            "scope": {"files_count": len(files), "files": files},
        },
        "summary": {"findings_count": len(findings), "by_owasp": by},
        "findings": [],
    }

    for i, f in enumerate(findings, start=1):
        report["findings"].append({
            "id": f"F-{i:04d}",
            "title": f["title"],
            "owasp": f["owasp"],
            "severity": f["severity"],
            "confidence": f["confidence"],
            "risk_summary": f["risk_summary"],
            "file": f["file"],
            "line_start": f["line_start"],
            "line_end": f["line_end"],
            "evidence": {"code_snippet": f["evidence_code"], "reasoning": ""},
            "fix_recommendation": f["fix_recommendation"],
            "references": [f"OWASP Top 10:2025 {f['owasp']} - {OWASP_2025.get(f['owasp'], '')}"],
        })
    return report

def make_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# Secure Code Inspector Report")
    lines.append("")
    lines.append(f"Repo: {report['target']['repo_path']}")
    lines.append(f"Files analyzed: {report['target']['scope']['files_count']}")
    lines.append(f"Total findings: {report['summary']['findings_count']}")
    lines.append("")
    lines.append("## Findings by OWASP Top 10 (2025)")
    for k in ["A01","A02","A03","A04","A05","A06","A07","A08","A09","A10"]:
        lines.append(f"- {k}: {report['summary']['by_owasp'].get(k,0)} — {OWASP_2025[k]}")
    lines.append("")
    lines.append("## Detailed Findings")
    for f in report.get("findings", []):
        lines.append(f"### {f.get('id','')} — {f.get('title','')}")
        lines.append(f"- OWASP: {f.get('owasp','')} — {OWASP_2025.get(f.get('owasp',''),'')}")
        lines.append(f"- Severity: {f.get('severity','')}")
        lines.append(f"- Confidence: {f.get('confidence','')}")
        lines.append(f"- Location: {f.get('file','')}:{f.get('line_start','')}-{f.get('line_end','')}")
        lines.append("")
        lines.append("Risk summary:")
        lines.append(f"{f.get('risk_summary','')}")
        lines.append("")
        lines.append("Evidence:")
        lines.append("```")
        lines.append(((f.get("evidence") or {}).get("code_snippet","")) or "")
        lines.append("```")
        lines.append("")
        lines.append("Fix recommendation:")
        lines.append(f"{f.get('fix_recommendation','')}")
        lines.append("")
    return "\n".join(lines).strip() + "\n"

# ---------------------------
# Ollama client (async, tuned)
# ---------------------------
class OllamaClient:
    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        timeout = httpx.Timeout(connect=10.0, read=600.0, write=30.0, pool=30.0)
        limits = httpx.Limits(max_keepalive_connections=20, max_connections=40)
        self._client = httpx.AsyncClient(timeout=timeout, limits=limits)

    async def close(self):
        await self._client.aclose()

    async def generate(
        self,
        model: str,
        prompt: str,
        temperature: float,
        timeout_seconds: int,
        num_predict: int,
        num_ctx: int = DEFAULT_NUM_CTX,
    ) -> str:
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": int(num_predict),
                "num_ctx": int(num_ctx),
            },
            "keep_alive": "10m",
        }
        # Override read timeout per-request if needed
        r = await self._client.post(self.endpoint, json=payload, timeout=httpx.Timeout(connect=10.0, read=float(timeout_seconds), write=30.0, pool=30.0))
        r.raise_for_status()
        data = r.json()
        return str(data.get("response", "") or "")

# ---------------------------
# Scan job (ONE LLM PASS, fast)
# ---------------------------
async def run_scan_job(
    job: JobState,
    files: List[Tuple[str, bytes]],
    endpoint: str,
    model: str,
    temperature: float,
    timeout_seconds: int,
    max_lines: int,
    overlap: int,
    fast_mode: bool,
    concurrency: int,
):
    job.status = "running"
    job.progress = 0.01
    job.logs.append(f"endpoint={endpoint}")
    job.logs.append(f"model={model}, temp={temperature}, fast_mode={fast_mode}, concurrency={concurrency}")
    job.logs.append(f"chunking=max_lines:{max_lines}, overlap:{overlap}")
    job.logs.append("mode=ONE_PASS (OWASP A01..A10)")

    client = OllamaClient(endpoint)
    sem = asyncio.Semaphore(max(1, concurrency))

    # cache per scan (and helps within scan)
    chunk_cache: Dict[str, List[Dict[str, Any]]] = {}

    try:
        extracted: List[Tuple[str, str]] = []
        total_bytes = 0

        for (fname, content) in files:
            total_bytes += len(content)
            if total_bytes > MAX_TOTAL_BYTES:
                job.logs.append("Upload too large in total; remaining files skipped.")
                break

            text, note = try_extract_text(fname, content)
            job.logs.append(f"{fname}: {note}")
            if text.strip():
                extracted.append((fname, text))

        if not extracted:
            raise RuntimeError("No scannable text found in uploaded files.")

        tasks: List[Tuple[str, int, int, str, str]] = []
        for fname, text in extracted:
            chunks = chunk_text_by_lines(text, max_lines=max_lines, overlap=overlap)
            for (ls, le, chunk) in chunks:
                if not should_send_chunk_to_llm(chunk, fast_mode=fast_mode):
                    continue
                chunk_id = f"{fname}:{ls}-{le}"
                h = sha256_bytes((chunk_id + "\n" + chunk).encode("utf-8", errors="replace"))
                tasks.append((fname, ls, le, chunk, h))

        if not tasks:
            empty = build_report([], [x[0] for x in extracted])
            empty["markdown"] = make_markdown(empty)
            job.result = empty
            job.status = "done"
            job.progress = 1.0
            job.logs.append("No suspicious chunks matched fast filter.")
            return

        if len(tasks) > MAX_TOTAL_CHUNKS:
            job.logs.append("safety: too many chunks; truncating")
            tasks = tasks[:MAX_TOTAL_CHUNKS]

        total = len(tasks)
        done = 0
        findings_all: List[Dict[str, Any]] = []

        async def scan_one(fname: str, ls: int, le: int, chunk: str, h: str) -> List[Dict[str, Any]]:
            if h in chunk_cache:
                return chunk_cache[h]

            prompt = build_detector_prompt(fname, ls, le, chunk)

            async with sem:
                raw = await client.generate(
                    model=model,
                    prompt=prompt,
                    temperature=temperature,
                    timeout_seconds=timeout_seconds,
                    num_predict=NUM_PREDICT_FAST if fast_mode else NUM_PREDICT_NORMAL,
                    num_ctx=DEFAULT_NUM_CTX,
                )

            parsed = safe_json_from_text(raw)
            norm = normalize_findings(parsed, fname, ls, le)
            chunk_cache[h] = norm
            return norm

        coros = [asyncio.create_task(scan_one(*t)) for t in tasks]

        for c in asyncio.as_completed(coros):
            try:
                res = await c
                if res:
                    findings_all.extend(res)
            except Exception as e:
                job.logs.append(f"chunk error: {type(e).__name__}: {e}")

            done += 1
            if done % 8 == 0 or done == total:
                job.progress = 0.05 + 0.90 * (done / total)

        findings_all = dedupe_findings(findings_all)
        report = build_report(findings_all, [x[0] for x in extracted])
        report["markdown"] = make_markdown(report)

        job.result = report
        job.progress = 1.0
        job.status = "done"
        job.logs.append(f"done: chunks={total}, findings={report['summary']['findings_count']}")

    except Exception as e:
        job.status = "error"
        job.error = str(e)
        job.logs.append(f"ERROR: {e}")
    finally:
        await client.close()

# ---------------------------
# Routes
# ---------------------------
@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse("index.html", {
        "request": request,
        "default_ollama": DEFAULT_OLLAMA_ENDPOINT,
        "default_model": "gemma3:4b",
        "default_temp": DEFAULT_TEMPERATURE,
        "default_timeout": DEFAULT_TIMEOUT,
        "default_max_lines": DEFAULT_MAX_LINES,
        "default_overlap": DEFAULT_OVERLAP,
        "default_fast_mode": True,
        "default_concurrency": DEFAULT_CONCURRENCY,
    })

@app.post("/api/scan/start")
async def scan_start(
    files: List[UploadFile] = File(...),
    endpoint: str = Form(DEFAULT_OLLAMA_ENDPOINT),
    model: str = Form("gemma3:4b"),
    temperature: float = Form(DEFAULT_TEMPERATURE),
    timeout_seconds: int = Form(DEFAULT_TIMEOUT),
    max_lines: int = Form(DEFAULT_MAX_LINES),
    overlap: int = Form(DEFAULT_OVERLAP),
    fast_mode: bool = Form(True),
    concurrency: int = Form(DEFAULT_CONCURRENCY),
):
    payload_files: List[Tuple[str, bytes]] = []
    for f in files[:MAX_TOTAL_FILES]:
        b = await f.read()
        payload_files.append((f.filename or "file", b))

    job_id = sha256_bytes(f"{now_ms()}:{len(payload_files)}:{os.urandom(8).hex()}".encode())
    job = JobState(job_id=job_id)
    JOBS[job_id] = job

    asyncio.create_task(run_scan_job(
        job=job,
        files=payload_files,
        endpoint=endpoint.strip(),
        model=model.strip(),
        temperature=clamp_float(float(temperature), 0.0, 1.2),
        timeout_seconds=clamp_int(int(timeout_seconds), 30, 1200),
        max_lines=clamp_int(int(max_lines), 80, 360),
        overlap=clamp_int(int(overlap), 0, 120),
        fast_mode=bool(fast_mode),
        concurrency=clamp_int(int(concurrency), 1, 12),
    ))

    return {"job_id": job_id}

@app.get("/api/scan/status/{job_id}")
async def scan_status(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        return JSONResponse({"error": "job not found"}, status_code=404)
    return {
        "job_id": job.job_id,
        "status": job.status,
        "progress": job.progress,
        "logs": job.logs[-350:],
        "error": job.error,
        "result": job.result if job.status == "done" else None,
    }


# ---------------------------
# Auto-create minimal UI files if missing
# ---------------------------
def _ensure_ui_files():
    Path("templates").mkdir(exist_ok=True)
    Path("static").mkdir(exist_ok=True)

    idx = Path("templates/index.html")
    if not idx.exists():
        idx.write_text("""<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Secure Code Inspector</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0b1220;color:#e9eefc;margin:0}
    .wrap{max-width:1100px;margin:0 auto;padding:24px}
    .card{background:#121a2d;border:1px solid #1f2a44;border-radius:14px;padding:18px;margin-bottom:16px}
    .row{display:flex;gap:12px;flex-wrap:wrap}
    label{font-size:12px;color:#b7c4e6}
    input,select{background:#0f1628;border:1px solid #253254;color:#e9eefc;border-radius:10px;padding:10px;width:100%}
    button{background:#4f7cff;border:none;color:white;border-radius:12px;padding:10px 14px;font-weight:600;cursor:pointer}
    button:disabled{opacity:.55;cursor:not-allowed}
    .pill{display:inline-block;padding:4px 10px;border-radius:999px;border:1px solid #2b3a62;color:#cfe0ff;font-size:12px}
    pre{background:#0f1628;border:1px solid #253254;border-radius:12px;padding:12px;overflow:auto;max-height:280px}
    table{width:100%;border-collapse:collapse}
    th,td{border-bottom:1px solid #223053;padding:10px;font-size:13px;vertical-align:top}
    th{color:#b7c4e6;text-align:left}
    .sev{font-weight:700}
    .sev-Critical{color:#ff6b6b}
    .sev-High{color:#ffb86b}
    .sev-Medium{color:#ffd86b}
    .sev-Low{color:#86e1a0}
    details{background:#0f1628;border:1px solid #253254;border-radius:12px;padding:10px}
    summary{cursor:pointer;color:#cfe0ff;font-weight:600}
  </style>
</head>
<body>
  <div class="wrap">
    <h2 style="margin:0 0 10px 0">Secure Code Inspector</h2>
    <div class="card">
      <div class="row">
        <div style="flex:2;min-width:260px">
          <label>Upload files (any format)</label>
          <input id="files" type="file" multiple />
        </div>
        <div style="flex:2;min-width:260px">
          <label>Ollama endpoint</label>
          <input id="endpoint" value="{{ default_ollama }}" />
        </div>
        <div style="flex:1;min-width:180px">
          <label>Model</label>
          <input id="model" value="{{ default_model }}" />
        </div>
        <div style="flex:1;min-width:140px">
          <label>Fast mode</label>
          <select id="fast_mode">
            <option value="true" {% if default_fast_mode %}selected{% endif %}>true</option>
            <option value="false" {% if not default_fast_mode %}selected{% endif %}>false</option>
          </select>
        </div>
      </div>

      <div class="row" style="margin-top:12px">
        <div style="flex:1;min-width:160px">
          <label>Concurrency</label>
          <input id="concurrency" type="number" value="{{ default_concurrency }}" min="1" max="12"/>
        </div>
        <div style="flex:1;min-width:160px">
          <label>Max lines</label>
          <input id="max_lines" type="number" value="{{ default_max_lines }}" min="80" max="360"/>
        </div>
        <div style="flex:1;min-width:160px">
          <label>Overlap</label>
          <input id="overlap" type="number" value="{{ default_overlap }}" min="0" max="120"/>
        </div>
        <div style="flex:1;min-width:160px">
          <label>Timeout (sec)</label>
          <input id="timeout_seconds" type="number" value="{{ default_timeout }}" min="30" max="1200"/>
        </div>
        <div style="flex:1;min-width:160px">
          <label>Temperature</label>
          <input id="temperature" type="number" step="0.1" value="{{ default_temp }}" min="0" max="1.2"/>
        </div>
      </div>

      <div class="row" style="margin-top:14px;align-items:center">
        <button id="scanBtn" onclick="startScan()">Scan</button>
        <span class="pill" id="statusPill">idle</span>
        <span style="color:#b7c4e6;font-size:12px" id="progressText"></span>
      </div>
    </div>

    <div class="card">
      <h3 style="margin-top:0">Logs</h3>
      <pre id="logs"></pre>
    </div>

    <div class="card">
      <h3 style="margin-top:0">Results</h3>
      <div id="summary"></div>
      <div id="findings"></div>
      <details style="margin-top:12px">
        <summary>Raw Markdown Report</summary>
        <pre id="md"></pre>
      </details>
    </div>
  </div>

<script>
let currentJob = null;
let timer = null;

function el(id){ return document.getElementById(id); }

function setStatus(text){
  el("statusPill").textContent = text;
}

function setLogs(lines){
  el("logs").textContent = (lines || []).join("\\n");
  el("logs").scrollTop = el("logs").scrollHeight;
}

function render(report){
  if(!report){ return; }
  const s = report.summary || {};
  const by = (s.by_owasp || {});
  let html = "";
  html += "<div class='row' style='gap:10px;margin-bottom:10px'>";
  html += "<span class='pill'>Files: " + (report.target?.scope?.files_count || 0) + "</span>";
  html += "<span class='pill'>Findings: " + (s.findings_count || 0) + "</span>";
  html += "</div>";

  html += "<table><thead><tr><th>OWASP</th><th>Count</th><th>Name</th></tr></thead><tbody>";
  const order = ["A01","A02","A03","A04","A05","A06","A07","A08","A09","A10"];
  for(const k of order){
    html += "<tr><td><b>"+k+"</b></td><td>"+(by[k]||0)+"</td><td>"+(k in by ? "" : "") + ({"A01":"Broken Access Control","A02":"Security Misconfiguration","A03":"Software Supply Chain Failures","A04":"Cryptographic Failures","A05":"Injection","A06":"Insecure Design","A07":"Authentication Failures","A08":"Software or Data Integrity Failures","A09":"Security Logging and Alerting Failures","A10":"Mishandling of Exceptional Conditions"}[k]) + "</td></tr>";
  }
  html += "</tbody></table>";
  el("summary").innerHTML = html;

  const fs = report.findings || [];
  if(!fs.length){
    el("findings").innerHTML = "<p style='color:#b7c4e6'>No findings.</p>";
    el("md").textContent = report.markdown || "";
    return;
  }
  let fhtml = "<h4>Detailed Findings</h4>";
  for(const f of fs){
    const sev = f.severity || "Medium";
    fhtml += "<details style='margin:10px 0'>";
    fhtml += "<summary><span class='sev sev-"+sev+"'>"+sev+"</span> — <b>"+(f.title||"")+"</b> <span class='pill' style='margin-left:8px'>"+(f.owasp||"")+"</span> <span class='pill' style='margin-left:6px'>conf "+(f.confidence ?? "")+"</span></summary>";
    fhtml += "<div style='margin-top:10px;color:#b7c4e6;font-size:13px'>";
    fhtml += "<div><b>Location:</b> "+(f.file||"")+":"+ (f.line_start||"") + "-" + (f.line_end||"") + "</div>";
    fhtml += "<div style='margin-top:8px'><b>Risk:</b><br/>"+(f.risk_summary||"")+"</div>";
    fhtml += "<div style='margin-top:8px'><b>Evidence:</b><pre>"+((f.evidence?.code_snippet)||"")+"</pre></div>";
    fhtml += "<div style='margin-top:8px'><b>Fix:</b><br/>"+(f.fix_recommendation||"")+"</div>";
    fhtml += "</div></details>";
  }
  el("findings").innerHTML = fhtml;
  el("md").textContent = report.markdown || "";
}

async function startScan(){
  const files = el("files").files;
  if(!files || !files.length){
    alert("Please select files to scan.");
    return;
  }

  const fd = new FormData();
  for(const f of files){ fd.append("files", f); }
  fd.append("endpoint", el("endpoint").value);
  fd.append("model", el("model").value);
  fd.append("fast_mode", el("fast_mode").value);
  fd.append("concurrency", el("concurrency").value);
  fd.append("max_lines", el("max_lines").value);
  fd.append("overlap", el("overlap").value);
  fd.append("timeout_seconds", el("timeout_seconds").value);
  fd.append("temperature", el("temperature").value);

  el("scanBtn").disabled = true;
  setStatus("starting...");
  setLogs([]);
  el("progressText").textContent = "";
  el("summary").innerHTML = "";
  el("findings").innerHTML = "";
  el("md").textContent = "";

  const r = await fetch("/api/scan/start", { method:"POST", body: fd });
  const j = await r.json();
  currentJob = j.job_id;
  setStatus("queued");
  el("scanBtn").disabled = false;

  if(timer) clearInterval(timer);
  timer = setInterval(poll, 700);
}

async function poll(){
  if(!currentJob) return;
  const r = await fetch("/api/scan/status/" + currentJob);
  const j = await r.json();
  if(j.error){
    setStatus("error");
  } else {
    setStatus(j.status);
  }
  el("progressText").textContent = "progress " + Math.round((j.progress||0)*100) + "%";
  setLogs(j.logs || []);
  if(j.status === "done"){
    render(j.result);
    clearInterval(timer);
    timer = null;
  }
  if(j.status === "error"){
    clearInterval(timer);
    timer = null;
  }
}
</script>
</body>
</html>
""", encoding="utf-8")

_ensure_ui_files()
