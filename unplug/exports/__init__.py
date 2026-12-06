"""Every export is rendered from the same report dict (share-safe in, share-safe out).

Output safety: HTML has a strict hash-pinned CSP and renders data with textContent only; CSV/Excel
store formula-looking cells as text; PDF/Word escape and strip control characters."""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
from importlib import resources

FORMATS = {
    "html": ("Interactive report", "text/html", "html", "The full report. Opens in any browser, works offline."),
    "pdf": ("PDF report", "application/pdf", "pdf", "Printable incident summary: verdict, rogue devices, steps, evidence."),
    "docx": ("Word report", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx",
             "Editable incident report for clients, leadership or your ticket."),
    "xlsx": ("Excel workbook", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx",
             "Devices, indicators, users, timeline and coverage on separate sheets."),
    "ps1": ("Remediation script", "text/plain", "remediate.ps1", "Ordered clean-up for flagged devices and users. Dry run until -Execute."),
    "kql": ("Hunt pack (KQL)", "text/plain", "hunt.kql", "Sentinel / Log Analytics queries to hunt the same pattern across your logs."),
    "md": ("Markdown", "text/markdown", "md", "For tickets, wikis and GitHub issues."),
    "csv": ("Devices CSV", "text/csv", "csv", "One row per device with verdict, score and reasons."),
    "json": ("Full JSON", "application/json", "json", "Everything, machine-readable."),
}
ORDER = ["html", "pdf", "docx", "xlsx", "ps1", "kql", "md", "csv", "json"]
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def clean(v) -> str:
    return _CTRL.sub("", "" if v is None else str(v))


def cell(v) -> str:
    s = clean(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def available(data: dict | None = None) -> list[str]:
    ok = []
    for f in ORDER:
        if f in ("pdf", "xlsx", "docx"):
            try:
                __import__({"pdf": "reportlab", "xlsx": "openpyxl", "docx": "docx"}[f])
            except ImportError:
                continue
        if f == "ps1" and data is not None and data["meta"].get("redacted"):
            continue
        ok.append(f)
    return ok


def filename(data: dict, fmt: str) -> str:
    if fmt == "ps1":
        return "unplug-remediate.ps1"
    if fmt == "kql":
        return "unplug-hunt.kql"
    stamp = (data["meta"].get("generated") or "")[:16].replace(":", "").replace("T", "-")
    mode = "share-safe" if data["meta"].get("redacted") else "full"
    return f"unplug-{stamp}-{mode}.{FORMATS[fmt][2]}"


def _asset(name: str) -> str:
    return resources.files("unplug.assets").joinpath(name).read_text(encoding="utf-8")


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def safe_json(obj) -> str:
    return (json.dumps(obj, ensure_ascii=False, default=str).replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def render_html(data: dict) -> tuple[str, str]:
    style, script = _asset("report.css"), _asset("report.js")
    csp = (f"default-src 'none'; script-src {_sha(script)}; style-src {_sha(style)}; img-src data:; "
           "base-uri 'none'; form-action 'none'")
    page = _asset("report.html").replace("__CSP__", csp).replace("__STYLE__", style).replace("__SCRIPT__", script)
    return page.replace("__DATA__", safe_json(data)), csp


def reasons(d: dict) -> str:
    return "; ".join(i["title"] for i in d["indicators"] if i["weight"] > 0)


def to_csv(data: dict) -> str:
    buf = io.StringIO()
    cols = ["verdict", "score", "device", "os_version", "trust", "registered", "people", "reasons", "has_hwid",
            "managed", "compliant", "signins_from_device", "touched", "object_id", "device_id", "tenant", "source"]
    w = csv.writer(buf)
    w.writerow(cols)
    for d in data["devices"]:
        w.writerow([cell(x) for x in [d["verdict"], d["score"], d["name"], d["os_version"], d["trust"], d["registered"],
                                      "; ".join(d["people"]), reasons(d), d["has_hwid"], d["managed"], d["compliant"],
                                      d["activity"]["signins"], "; ".join(d["activity"]["touched"]), d["object_id"],
                                      d["device_id"], d["tenant"], d["source"]]])
    return buf.getvalue()


def _esc(s) -> str:
    return clean(s).replace("|", "\\|").replace("\n", " ")


def to_md(data: dict) -> str:
    m, s = data["meta"], data["summary"]
    L = data["verdict_labels"]
    out = [f"# UNPLUG: {m['title']}", "", f"**{m['classification']}** · generated {m['generated']} · UNPLUG v{m['version']}", "",
           "## Summary", "",
           f"- **{s['likely']}** likely rogue and **{s['suspicious']}** suspicious device(s), out of {s['devices']} checked",
           f"- **{s['users_affected']}** user account(s) involved; {s['orphans']} with a registration token but no device on record",
           f"- {s['device_code_users']} account(s) used device-code sign-in",
           f"- {s['checks_ran']} of {s['checks_total']} checks could run with the data provided", "", "## What to do", ""]
    for i, st in enumerate(data["next_steps"], 1):
        out.append(f"{i}. **{_esc(st['title'])}.** {_esc(st['text'])}")
    out += ["", "## Flagged devices", "", "| Verdict | Score | Device | Build | Users | Registered | Why |", "|---|---|---|---|---|---|---|"]
    for d in data["devices"]:
        if d["verdict"] in ("likely", "suspicious", "review"):
            out.append(f"| {L.get(d['verdict'], d['verdict'])} | {d['score']} | `{_esc(d['name'])}` | {_esc(d['os_version'])} | "
                       f"{_esc(', '.join(d['people']))} | {(d['registered'] or '')[:16]} | {_esc(reasons(d))} |")
    if data["orphans"]:
        out += ["", "## Registration tokens with no device on record", ""]
        for o in data["orphans"]:
            out.append(f"- `{_esc(o['user'])}`: {_esc(o['detail'])}")
    out += ["", "## Coverage", ""]
    for c in data["coverage"]:
        out.append(f"- [{'x' if c['ran'] else ' '}] {_esc(c['check'])}" + ("" if c["ran"] else f" - needs: {_esc(c['needs'])}"))
    out.append("\n_UNPLUG · github.com/neatlabs-ai/unplug · findings are leads to confirm, not proof._")
    return "\n".join(out) + "\n"


def render(data: dict, fmt: str) -> tuple[bytes, str, str]:
    if fmt not in FORMATS:
        raise ValueError(fmt)
    mime, name = FORMATS[fmt][1], filename(data, fmt)
    if fmt == "html":
        return render_html(data)[0].encode("utf-8"), name, mime
    if fmt == "json":
        return json.dumps(data, indent=2, default=str).encode("utf-8"), name, mime
    if fmt == "csv":
        return ("\ufeff" + to_csv(data)).encode("utf-8"), name, mime
    if fmt == "md":
        return to_md(data).encode("utf-8"), name, mime
    if fmt == "kql":
        return data["remediation"]["kql"].encode("utf-8"), name, mime
    if fmt == "ps1":
        if data["meta"].get("redacted"):
            raise ValueError("no remediation script in share-safe mode")
        r = data["remediation"]
        text = r["powershell"] or "\r\n".join(f"# ===== tenant: {t} =====\r\n{v}" for t, v in r["powershell_by_tenant"].items())
        return ("\ufeff" + text).encode("utf-8"), name, mime  # BOM: Windows PowerShell 5.1 reads UTF-8 correctly
    if fmt == "pdf":
        from . import pdf
        return pdf.render(data), name, mime
    if fmt == "xlsx":
        from . import xlsx
        return xlsx.render(data), name, mime
    if fmt == "docx":
        from . import docx as d
        return d.render(data), name, mime
    raise ValueError(fmt)
