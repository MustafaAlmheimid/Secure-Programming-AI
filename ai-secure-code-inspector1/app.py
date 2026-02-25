# app.py
# Fast OWASP Top 10:2025 Secure Code Inspector (Uploads -> Scan -> Report)    ==> Focus on Sql Injection + XSS detection with heuristic prefilter and prompt engineering for better accuracy.
# Run:
#   pip install fastapi uvicorn httpx jinja2 python-multipart pypdf python-docx
#   uvicorn app:app --host 127.0.0.1 --port 8090
import asyncio
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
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
OWASP_2025 = {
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

# Speed defaults
DEFAULT_MAX_LINES = 200
DEFAULT_OVERLAP = 20
DEFAULT_CONCURRENCY = 6
DEFAULT_TIMEOUT = 180
DEFAULT_TEMPERATURE = 0.0

# safety limits
MAX_TOTAL_FILES = 1500
MAX_TOTAL_CHUNKS = 5000
MAX_FILE_BYTES = 4 * 1024 * 1024  # 4MB


# ---------------------------
# App setup
# ---------------------------
app = FastAPI()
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
# Helpers
# ---------------------------
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def clamp_int(x: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, x))

def clamp_float(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))

def now_ms() -> int:
    return int(time.time() * 1000)

def safe_json_from_text(txt: str) -> Any:
    txt = (txt or "").strip()
    if not txt:
        return []
    # remove markdown fences
    txt = re.sub(r"^```(?:json)?", "", txt.strip(), flags=re.IGNORECASE).strip()
    txt = re.sub(r"```$", "", txt.strip()).strip()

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
    out = []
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

    if is_probably_binary(content) and not (name.endswith(".pdf") or name.endswith(".docx")):
        return "", "binary (skipped)"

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

    try:
        return content.decode("utf-8", errors="replace"), "text decoded (utf-8 replace)"
    except Exception:
        return "", "decode failed"


# ---------------------------
# Fast suspicious prefilter (regex compiled once)
# ---------------------------
SUSPICIOUS_PATTERNS = [
    # SQL-ish
    r"\bselect\b.*\bfrom\b", r"\binsert\b", r"\bupdate\b", r"\bdelete\b", r"\bdrop\b",
    r"\bwhere\b.*(\+|%s|\{|\$)", r"\bunion\b\s+\bselect\b",
    # typical concatenation + query building
    r"(query|execute|exec)\s*\(", r"(cursor|db|conn)\.(execute|query)\b",
    r"(sequelize|knex|typeorm|mongoose)\b",
    # XSS-ish
    r"\binnerHTML\b", r"\bdangerouslySetInnerHTML\b", r"\bdocument\.write\b",
    # OS/RCE-ish
    r"\beval\s*\(", r"\bexec\s*\(", r"\bos\.system\s*\(", r"\bsubprocess\.",
    # Secrets
    r"\b(api[_-]?key|secret|token|password)\b",
]
SUSP_RE = re.compile("(" + "|".join(SUSPICIOUS_PATTERNS) + ")", re.IGNORECASE | re.MULTILINE)

def should_send_chunk_to_llm(chunk: str, fast_mode: bool) -> bool:
    if not chunk.strip():
        return False
    if fast_mode:
        return bool(SUSP_RE.search(chunk))
    # non-fast: skip tiny chunks
    return sum(c.isalnum() for c in chunk) >= 50


# ---------------------------
# Heuristic: classify SQLi vs XSS correctly (before LLM)
# ---------------------------
SQLI_HINTS = re.compile(
    r"(\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|\bunion\b\s+\bselect\b|"
    r"\bwhere\b|mysql|postgres|sqlite|mssql|oracle|"
    r"\bexecute(Query)?\b|\bcursor\.execute\b|\bdb\.query\b|\bprepare(d)?Statement\b)",
    re.IGNORECASE,
)

XSS_HINTS = re.compile(
    r"(innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|"
    r"res\.send\(|render\(|template|{{|<script|onerror\s*=|onload\s*=)",
    re.IGNORECASE,
)

def primary_injection_type(chunk: str) -> str:
    # returns: "SQLI" | "XSS" | "GENERIC"
    sqli = bool(SQLI_HINTS.search(chunk))
    xss = bool(XSS_HINTS.search(chunk))
    if sqli and not xss:
        return "SQLI"
    if xss and not sqli:
        return "XSS"
    if sqli and xss:
        # prefer SQLi when DB calls exist
        return "SQLI"
    return "GENERIC"


# ---------------------------
# Ollama client (async, reusable)
# ---------------------------
class OllamaClient:
    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self._client = httpx.AsyncClient()

    async def close(self):
        await self._client.aclose()

    async def generate(
        self,
        model: str,
        prompt: str,
        temperature: float,
        timeout_seconds: int,
        num_predict: int,
    ) -> str:
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": num_predict,
                "num_ctx": 4096,
            },
            "keep_alive": "10m",
        }
        r = await self._client.post(self.endpoint, json=payload, timeout=timeout_seconds)
        r.raise_for_status()
        data = r.json()
        return str(data.get("response", "") or "")


# ---------------------------
# Prompt: force A05 Injection + correct type (SQLi vs XSS)
# ---------------------------
def build_detector_prompt(file: str, ls: int, le: int, chunk: str, inj_type: str) -> str:
    # Make the model pick A05 with explicit type label.
    # Also keep prompt short to speed inference.
    type_line = {
        "SQLI": "This looks like SQL Injection risk. Focus on SQL injection patterns (string concatenation, unparameterized queries).",
        "XSS": "This looks like XSS risk. Focus on unsafe HTML/JS output and missing encoding/sanitization.",
        "GENERIC": "Focus on any OWASP Top 10:2025 issues, especially Injection (A05).",
    }[inj_type]

    return f"""Output ONLY valid JSON array. No markdown.

You must classify issues using OWASP Top 10:2025 codes A01..A10.
If you find SQL Injection or XSS, set owasp="A05" and title must explicitly say "SQL Injection" or "Cross-Site Scripting (XSS)".

{type_line}

Schema for each finding:
title, owasp, severity, confidence, risk_summary, fix_recommendation, line_start, line_end, evidence_code

File: {file}
Lines: {ls}-{le}

CODE:
{chunk}
"""

def normalize_findings(parsed: Any, file_rel: str, chunk_ls: int, chunk_le: int) -> List[Dict[str, Any]]:
    if not isinstance(parsed, list):
        return []
    out: List[Dict[str, Any]] = []
    needed = {"title","owasp","severity","confidence","risk_summary","fix_recommendation","line_start","line_end","evidence_code"}

    for f in parsed:
        if not isinstance(f, dict):
            continue
        if not needed.issubset(set(f.keys())):
            continue

        o = str(f.get("owasp","")).strip()
        if o not in OWASP_KEYS:
            continue

        try:
            conf = float(f.get("confidence", 0.5))
        except Exception:
            conf = 0.5
        conf = clamp_float(conf, 0.0, 1.0)

        sev = str(f.get("severity", "Medium")).strip().title()
        if sev not in {"Low","Medium","High","Critical"}:
            sev = "Medium"

        title = str(f.get("title","")).strip() or "Security issue"
        risk = str(f.get("risk_summary","")).strip()
        fix = str(f.get("fix_recommendation","")).strip()
        evidence = str(f.get("evidence_code","")).strip()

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
    seen = set()
    out = []
    for f in findings:
        key = (
            f.get("file",""),
            f.get("owasp",""),
            f.get("title",""),
            int(f.get("line_start",0)),
            int(f.get("line_end",0)),
            (f.get("evidence_code","") or "")[:180],
        )
        h = hashlib.sha1(repr(key).encode("utf-8", errors="ignore")).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        out.append(f)

    rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    out.sort(key=lambda x: (rank.get(x.get("severity","Medium"), 2), float(x.get("confidence",0.5))), reverse=True)
    return out

def build_report(findings: List[Dict[str, Any]], files: List[str]) -> Dict[str, Any]:
    by = {k: 0 for k in OWASP_2025.keys()}
    for f in findings:
        o = f.get("owasp")
        if o in by:
            by[o] += 1

    report = {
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
            "references": [f"OWASP Top 10:2025 {f['owasp']} - {OWASP_2025.get(f['owasp'],'')}"],
        })
    return report

def make_markdown(report: Dict[str, Any]) -> str:
    lines = []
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
# Scan job (ONE LLM PASS)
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
    job.logs.append("mode=ONE_PASS (no verify/aggregate)")

    client = OllamaClient(endpoint)
    sem = asyncio.Semaphore(max(1, concurrency))

    # chunk cache (huge speed boost on repeated scans)
    chunk_cache: Dict[str, List[Dict[str, Any]]] = {}

    try:
        extracted: List[Tuple[str, str]] = []
        for (fname, content) in files:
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
            job.logs.append("No suspicious chunks found.")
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

            inj_type = primary_injection_type(chunk)
            prompt = build_detector_prompt(fname, ls, le, chunk, inj_type)

            async with sem:
                raw = await client.generate(
                    model=model,
                    prompt=prompt,
                    temperature=temperature,
                    timeout_seconds=timeout_seconds,
                    num_predict=520 if fast_mode else 900,
                )

            parsed = safe_json_from_text(raw)
            norm = normalize_findings(parsed, fname, ls, le)

            # Heuristic correction: if it looks SQL-ish, force title to SQL Injection for A05
            # (prevents “XSS” mislabel on SQL code)
            if inj_type == "SQLI":
                for f in norm:
                    if f.get("owasp") == "A05":
                        if "sql" not in f.get("title","").lower():
                            f["title"] = "SQL Injection"
            chunk_cache[h] = norm
            return norm

        # fire tasks with as_completed to stream progress
        coros = [asyncio.create_task(scan_one(*t)) for t in tasks]

        for c in asyncio.as_completed(coros):
            try:
                res = await c
                if res:
                    findings_all.extend(res)
            except Exception as e:
                job.logs.append(f"chunk error: {type(e).__name__}: {e}")
            done += 1
            if done % 10 == 0 or done == total:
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
        "endpoint": "127.0.0.1:8090",
        "default_ollama": DEFAULT_OLLAMA_ENDPOINT,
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
        max_lines=clamp_int(int(max_lines), 60, 320),
        overlap=clamp_int(int(overlap), 0, 80),
        fast_mode=bool(fast_mode),
        concurrency=clamp_int(int(concurrency), 1, 10),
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
        "logs": job.logs[-300:],
        "error": job.error,
        "result": job.result if job.status == "done" else None,
    }
