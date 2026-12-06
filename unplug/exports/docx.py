"""Editable Word incident report."""
from __future__ import annotations

import io

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

from . import clean, reasons

RED, ORANGE, AMBER, GREEN, GREY = (RGBColor(0xC6, 0x28, 0x28), RGBColor(0xD9, 0x66, 0x1F), RGBColor(0xA8, 0x7A, 0x00),
                                   RGBColor(0x1F, 0x9D, 0x5C), RGBColor(0x7D, 0x89, 0x94))
VFILL = {"likely": "FFC9C9", "suspicious": "FFDDBF", "review": "FBEFC5", "clean": "E3E7EB", "allowed": "C9F2DA"}


def _shade(c, hexcolor):
    tcPr = c._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hexcolor)
    tcPr.append(shd)


def _table(doc, headers, rows, vcol=None, labels=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    for i, h in enumerate(headers):
        t.rows[0].cells[i].text = h
    for r in rows:
        cells = t.add_row().cells
        for i, v in enumerate(r):
            cells[i].text = clean(labels.get(v, v) if (labels and i == vcol) else v)
        if vcol is not None and r[vcol] in VFILL:
            _shade(cells[vcol], VFILL[r[vcol]])
    for row in t.rows:
        for c in row.cells:
            for p in c.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8.5)
    return t


def render(data: dict) -> bytes:
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name, st.font.size = "Calibri", Pt(10.5)
    m, s, L = data["meta"], data["summary"], data["verdict_labels"]
    p = doc.add_paragraph()
    r = p.add_run(f"{m['classification']}  -  " + ("share-safe copy (names replaced with aliases)" if m.get("redacted")
                                                    else "contains user names, device names and IP addresses"))
    r.bold, r.font.size, r.font.color.rgb = True, Pt(8.5), AMBER
    doc.add_heading("Rogue device hunt (Entra ID device-code phishing)", 0)
    doc.add_paragraph(f"{clean(m['title'])} · generated {m['generated'][:16].replace('T', ' ')} UTC · UNPLUG v{m['version']}")
    doc.add_heading("Verdict", 1)
    hit = s["likely"] + s["suspicious"] + s["orphans"]
    v = (f"{s['likely']} device(s) look like attacker-registered devices; {s['suspicious']} more are suspicious." if s["likely"] + s["suspicious"]
         else f"{s['orphans']} account(s) handed a device registration token to another address." if s["orphans"]
         else "No rogue devices found in the data provided.")
    vr = doc.add_paragraph().add_run(v)
    vr.bold, vr.font.size = True, Pt(13)
    vr.font.color.rgb = RED if s["likely"] else (ORANGE if hit else GREEN)
    for line in (f"{s['devices']} devices checked; {s['users_affected']} account(s) involved.",
                 f"{s['device_code_users']} account(s) used device-code sign-in in this data.",
                 f"Flagged devices reached: {', '.join(s['touched']) or 'nothing in these logs'}.",
                 f"{s['checks_ran']} of {s['checks_total']} checks could run with the data provided."):
        doc.add_paragraph(line, style="List Bullet")
    doc.add_paragraph("In this campaign a victim enters a code at microsoft.com/devicelogin; the attacker's script then "
                      "registers a device in Entra ID and gets a long-lived token tied to it. Resetting the password alone "
                      "doesn't remove that access - the device has to be deleted.")
    doc.add_heading("What to do", 1)
    for st_ in data["next_steps"]:
        para = doc.add_paragraph(style="List Number")
        para.add_run(clean(st_["title"]) + ". ").bold = True
        para.add_run(clean(st_["text"]))
    flagged = [d for d in data["devices"] if d["verdict"] in ("likely", "suspicious", "review")]
    doc.add_heading("Flagged devices", 1)
    if flagged:
        _table(doc, ["Verdict", "Score", "Device", "Build", "Users", "Registered"],
               [[d["verdict"], str(d["score"]), d["name"], d["os_version"], ", ".join(d["people"]), (d["registered"] or "")[:16].replace("T", " ")]
                for d in flagged], vcol=0, labels=L)
        for d in flagged:
            doc.add_heading(f"{clean(d['name'])}  ({L.get(d['verdict'], d['verdict'])}, {d['score']}/100)", 3)
            doc.add_paragraph(f"Object ID {clean(d['object_id'])} · device ID {clean(d['device_id'])} · {clean(d['trust'])} · "
                              f"sign-ins from it: {d['activity']['signins']}")
            for i in d["indicators"]:
                para = doc.add_paragraph(style="List Bullet")
                t = para.add_run(f"{'+' if i['weight'] >= 0 else ''}{i['weight']}  ")
                t.bold, t.font.color.rgb = True, (RED if i["weight"] >= 40 else ORANGE if i["weight"] >= 15 else GREY if i["weight"] >= 0 else GREEN)
                para.add_run(clean(i["title"]) + ". ").bold = True
                para.add_run(clean(i["detail"]))
    else:
        doc.add_paragraph("None.")
    if data["orphans"]:
        doc.add_heading("Registration tokens with no device on record", 1)
        doc.add_paragraph("The account approved a device code and, minutes later, a token for the Device Registration Service "
                          "was redeemed from a different address - but no matching device was in the data. Pull a fresh "
                          "device list; the device may have been registered after the export, or deleted.")
        for o in data["orphans"]:
            doc.add_paragraph(f"{clean(o['user'])}: {clean(o['detail'])}", style="List Bullet")
    doc.add_heading("Accounts", 1)
    users = [u for u in data["users"] if u["worst"] in ("likely", "suspicious", "review") or u["orphan"]]
    _table(doc, ["Account", "Worst", "Devices", "Device-code", "Scripted"],
           [[u["user"], u["worst"], ", ".join(x["name"] for x in u["devices"]), str(u["device_code_signins"]), str(u["scripted_signins"])]
            for u in users], vcol=1, labels=L)
    doc.add_heading("Prevent it", 1)
    for pv in data["remediation"]["prevent"]:
        para = doc.add_paragraph(style="List Bullet")
        para.add_run(clean(pv["title"]) + ". ").bold = True
        para.add_run(" ".join(clean(x) for x in pv["steps"]) + (" " + clean(pv["note"]) if pv.get("note") else ""))
    doc.add_heading("Coverage and limits", 1)
    for c in data["coverage"]:
        doc.add_paragraph(("Ran: " if c["ran"] else "Did not run: ") + clean(c["check"]) + ("" if c["ran"] else f" (needs {clean(c['needs'])})"),
                          style="List Bullet")
    doc.add_paragraph("Findings are leads for a person to confirm, built from the logs provided. Sign-in logs are kept 7 days "
                      "on free tenants and 30 days with Entra ID P1/P2, so older activity may be missing.")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
