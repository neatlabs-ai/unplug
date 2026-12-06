"""Printable PDF incident brief (reportlab, pure Python). Every data string is XML-escaped before it
reaches reportlab's paragraph markup."""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate, PageBreak,
                                PageTemplate, Paragraph, Spacer, Table, TableStyle)

from . import clean

W, H = LETTER
INK, INK2, INK3 = colors.HexColor("#111820"), colors.HexColor("#4a5662"), colors.HexColor("#7d8994")
RULE, PANEL, DARK = colors.HexColor("#d9dee3"), colors.HexColor("#f4f6f8"), colors.HexColor("#0b1016")
GREEN, GREEN_LT = colors.HexColor("#1f9d5c"), colors.HexColor("#3ddc84")
VCOL = {"likely": "#c62828", "suspicious": "#d9661f", "review": "#a87a00", "clean": "#7d8994", "allowed": "#1f9d5c"}
_MAP = {"→": "->", "…": "...", "✓": "v", "✗": "x", "–": "-", "—": "-", "’": "'", "‘": "'", "“": '"', "”": '"', "·": "-"}


def e(text) -> str:
    t = clean(text)
    for a, b in _MAP.items():
        t = t.replace(a, b)
    return escape(t.encode("cp1252", "replace").decode("cp1252"))


def P(text, style) -> Paragraph:
    return Paragraph(e(text), style)


S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=INK, spaceAfter=8),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=INK, spaceBefore=12, spaceAfter=6),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=INK, spaceBefore=8, spaceAfter=3),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK),
    "muted": ParagraphStyle("muted", fontName="Helvetica", fontSize=8.5, leading=12, textColor=INK2),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=7.6, leading=10, textColor=INK2),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8, leading=10.4, textColor=INK),
    "cellm": ParagraphStyle("cellm", fontName="Courier", fontSize=7.4, leading=9.6, textColor=INK),
    "th": ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=INK2),
    "kv": ParagraphStyle("kv", fontName="Helvetica-Bold", fontSize=20, leading=23, textColor=INK),
    "kl": ParagraphStyle("kl", fontName="Helvetica", fontSize=7.6, leading=9.6, textColor=INK2),
    "step": ParagraphStyle("step", fontName="Helvetica", fontSize=9.4, leading=13.2, textColor=INK, leftIndent=16,
                           bulletIndent=0, spaceAfter=5),
}


def _table(rows, widths, extra=None):
    t = Table(rows, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5),
                           ("RIGHTPADDING", (0, 0), (-1, -1), 5), ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5), ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
                           ("BACKGROUND", (0, 0), (-1, 0), PANEL), ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK3)] + (extra or [])))
    return t


def _v(v: str, labels: dict) -> Paragraph:
    return Paragraph(f'<font color="{VCOL.get(v, "#7d8994")}"><b>{e(labels.get(v, v))}</b></font>', S["cell"])


def _banner(data) -> str:
    m = data["meta"]
    return f"{m['classification']}  -  " + ("SHARE-SAFE COPY (ALIASES)" if m.get("redacted") else
                                            "CONTAINS USER NAMES, DEVICE NAMES AND IP ADDRESSES")


def _cover(canvas, doc, data):
    m, s = data["meta"], data["summary"]
    canvas.saveState()
    canvas.setFillColor(DARK)
    canvas.rect(0, 0, W, H, stroke=0, fill=1)
    canvas.setStrokeColor(colors.HexColor("#15212c"))
    for i in range(18):
        canvas.line(0, 90 + i * 16, W, 90 + i * 16)
    canvas.setFillColor(GREEN)
    canvas.rect(0, H - 26, W, 26, stroke=0, fill=1)
    canvas.rect(0, 0, W, 26, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)
    for y in (H - 17, 9):
        canvas.drawCentredString(W / 2, y, _banner(data))
    # brand: a plug with a gap
    canvas.setFillColor(GREEN_LT)
    canvas.roundRect(66, H - 110, 30, 22, 4, stroke=0, fill=1)
    canvas.rect(96, H - 103, 8, 3, stroke=0, fill=1)
    canvas.rect(96, H - 97, 8, 3, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#2a3a32"))
    canvas.roundRect(116, H - 110, 20, 22, 4, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 15)
    canvas.drawString(150, H - 104, "U N P L U G")
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#9aa7b4"))
    canvas.drawString(150, H - 118, "Rogue device hunt for Microsoft Entra ID")
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 30)
    canvas.drawString(66, H - 240, "Device-code phishing")
    canvas.drawString(66, H - 276, "Incident Brief")
    canvas.setFillColor(GREEN_LT)
    canvas.rect(66, H - 296, 64, 3, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#c9d3dc"))
    canvas.setFont("Helvetica", 11)
    canvas.drawString(66, H - 322, e(m.get("title") or "")[:80])
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#9aa7b4"))
    canvas.drawString(66, H - 338, f"Generated {m['generated'][:16].replace('T', ' ')} UTC  -  UNPLUG v{m['version']}")
    stats = [(str(s["likely"]), "likely rogue devices", "#ff5c5c"), (str(s["suspicious"]), "suspicious", "#ff9b42"),
             (str(s["users_affected"]), "accounts involved", "#e6edf3"), (str(s["device_code_users"]), "use device-code sign-in", "#3ddc84")]
    x = 66
    for v, lab, col in stats:
        canvas.setFillColor(colors.HexColor("#121a22"))
        canvas.roundRect(x, 150, 112, 78, 8, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor(col))
        canvas.setFont("Helvetica-Bold", 26)
        canvas.drawString(x + 12, 192, v)
        canvas.setFillColor(colors.HexColor("#9aa7b4"))
        canvas.setFont("Helvetica", 8.5)
        canvas.drawString(x + 12, 168, lab)
        x += 122
    canvas.setFillColor(colors.HexColor("#6c7a88"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(66, 120, f"{s['devices']} devices checked; {s['checks_ran']} of {s['checks_total']} checks ran. "
                               "Findings are leads to confirm, not proof.")
    canvas.restoreState()


def _page(canvas, doc, data):
    canvas.saveState()
    canvas.setFillColor(GREEN)
    canvas.rect(0, H - 18, W, 18, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 7.5)
    canvas.drawCentredString(W / 2, H - 12, _banner(data))
    canvas.setFillColor(INK3)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(0.7 * inch, 0.45 * inch, f"UNPLUG v{data['meta']['version']}  -  github.com/neatlabs-ai/unplug")
    canvas.drawRightString(W - 0.7 * inch, 0.45 * inch, f"Page {doc.page}")
    canvas.restoreState()


def render(data: dict) -> bytes:
    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=LETTER, leftMargin=0.7 * inch, rightMargin=0.7 * inch, topMargin=0.65 * inch,
                          bottomMargin=0.7 * inch, title="UNPLUG incident brief", author="UNPLUG",
                          subject="Rogue Entra ID devices from device-code phishing")
    fw = W - 1.4 * inch
    doc.addPageTemplates([
        PageTemplate("cover", [Frame(0, 0, W, H, id="c")], onPage=lambda c, d: _cover(c, d, data)),
        PageTemplate("body", [Frame(0.7 * inch, 0.7 * inch, fw, H - 1.35 * inch, id="b")], onPage=lambda c, d: _page(c, d, data)),
    ])
    m, s, L = data["meta"], data["summary"], data["verdict_labels"]
    st: list = [NextPageTemplate("body"), PageBreak()]
    hit = s["likely"] + s["suspicious"]
    verdict = (f"{s['likely']} device(s) look attacker-registered; {s['suspicious']} more are suspicious." if hit else
               f"{s['orphans']} account(s) handed a device registration token to another address." if s["orphans"]
               else "No rogue devices found in the data provided.")
    st += [P("Verdict", S["h1"]),
           P(verdict, ParagraphStyle("v", parent=S["body"], fontSize=12, leading=16,
                                     textColor=colors.HexColor(VCOL["likely"] if s["likely"] else VCOL["suspicious"] if hit or s["orphans"] else VCOL["allowed"]))),
           Spacer(1, 6),
           P("In this campaign the victim types a code at microsoft.com/devicelogin. The attacker's script redeems it, "
             "registers a device in Entra ID and gets a long-lived token bound to that device. A password reset alone "
             "leaves that token working: the device has to be deleted, then sessions revoked.", S["muted"]), Spacer(1, 10)]
    tiles = [(s["likely"], "likely rogue", "likely"), (s["suspicious"], "suspicious", "suspicious"), (s["review"], "worth a look", "review"),
             (s["orphans"], "token, no device", "suspicious"), (s["users_affected"], "accounts involved", "clean"),
             (s["device_code_users"], "use device code", "clean")]
    cells = [[Paragraph(f'<font color="{VCOL[c]}">{v}</font>', S["kv"]) for v, _, c in tiles], [P(lab, S["kl"]) for _, lab, _ in tiles]]
    t = Table(cells, colWidths=[fw / 6] * 6)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("LINEAFTER", (0, 0), (-2, -1), 2, colors.white),
                           ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, 0), 8),
                           ("BOTTOMPADDING", (0, 1), (-1, 1), 8)]))
    st += [t, Spacer(1, 10), P("What to do, in order", S["h2"])]
    for i, x in enumerate(data["next_steps"], 1):
        st.append(Paragraph(f"<b>{e(x['title'])}.</b> {e(x['text'])}", S["step"], bulletText=f"{i}."))
    flagged = [d for d in data["devices"] if d["verdict"] in ("likely", "suspicious", "review")]
    st += [CondPageBreak(2.5 * inch), P("Flagged devices", S["h2"])]
    if flagged:
        rows = [[P(h, S["th"]) for h in ("Verdict", "Score", "Device", "Build", "Users", "Registered (UTC)")]]
        for d in flagged[:80]:
            rows.append([_v(d["verdict"], L), P(str(d["score"]), S["cell"]), P(d["name"], S["cellm"]), P(d["os_version"], S["cellm"]),
                         P(", ".join(d["people"]), S["cell"]), P((d["registered"] or "-")[:16].replace("T", " "), S["cell"])])
        st.append(_table(rows, [0.85 * inch, 0.45 * inch, 1.6 * inch, 1.05 * inch, fw - 5.0 * inch, 1.05 * inch]))
    else:
        st.append(P("None.", S["muted"]))
    if data["orphans"]:
        st += [P("Registration tokens with no device on record", S["h2"]),
               P("Pull a fresh device list: the device may have been registered after the export, or already deleted.", S["muted"])]
        rows = [[P("Account", S["th"]), P("What happened", S["th"])]]
        for o in data["orphans"]:
            rows.append([P(o["user"], S["cell"]), P(o["detail"], S["cell"])])
        st.append(_table(rows, [2.2 * inch, fw - 2.2 * inch]))
    if flagged:
        st += [PageBreak(), P("Device detail", S["h1"]),
               P("Each device shows the points behind its score and the events around its registration.", S["muted"])]
        for d in flagged[:40]:
            block = [Paragraph(f'<font color="{VCOL.get(d["verdict"])}"><b>{e(L.get(d["verdict"], d["verdict"]))} {d["score"]}/100</b></font>'
                               f"  {e(d['name'])}", S["h3"]),
                     P(f"Object ID {d['object_id']}  -  device ID {d['device_id']}  -  {d['trust']}  -  "
                       f"{d['activity']['signins']} sign-in(s) from it" + (f"  -  reached {', '.join(d['activity']['touched'])}" if d["activity"]["touched"] else ""),
                       S["small"])]
            for i in d["indicators"]:
                col = "#c62828" if i["weight"] >= 40 else "#d9661f" if i["weight"] >= 15 else "#1f9d5c" if i["weight"] < 0 else "#7d8994"
                block.append(Paragraph(f'<font color="{col}"><b>{"+" if i["weight"] >= 0 else ""}{i["weight"]}</b></font>  '
                                       f"<b>{e(i['title'])}.</b> {e(i['detail'])}", S["cell"]))
                block.append(Spacer(1, 2))
            tl = d["timeline"][:12]
            if tl:
                rows = [[P(h, S["th"]) for h in ("Time (UTC)", "Event", "IP", "Client")]]
                for ev in tl:
                    rows.append([P((ev["time"] or "")[:16].replace("T", " "), S["cell"]), P(ev["what"], S["cell"]),
                                 P(ev["ip"], S["cellm"]), P((ev["ua"] or ev["app"])[:60], S["cell"])])
                block += [Spacer(1, 3), _table(rows, [1.1 * inch, 2.3 * inch, 1.0 * inch, fw - 4.4 * inch])]
            block.append(Spacer(1, 8))
            st.append(KeepTogether(block[:3]))
            st += block[3:]
    st += [PageBreak(), P("Prevent it", S["h1"])]
    for pv in data["remediation"]["prevent"]:
        block = [P(pv["title"], S["h3"])]
        for i, x in enumerate(pv["steps"], 1):
            block.append(Paragraph(e(x), S["step"], bulletText=f"{i}."))
        if pv.get("note"):
            block.append(P(pv["note"], S["muted"]))
        st.append(KeepTogether(block))
    st += [P("Coverage and limits", S["h2"])]
    rows = [[P("Check", S["th"]), P("Ran", S["th"]), P("Needs", S["th"])]]
    for c in data["coverage"]:
        rows.append([P(c["check"], S["cell"]), Paragraph(f'<font color="{"#1f9d5c" if c["ran"] else "#c62828"}"><b>{"yes" if c["ran"] else "no"}</b></font>', S["cell"]),
                     P(c["needs"], S["cell"])])
    st.append(_table(rows, [2.6 * inch, 0.5 * inch, fw - 3.1 * inch]))
    st += [Spacer(1, 8), P("Findings come only from the exports provided and are leads for a person to confirm. Sign-in logs "
                           "are kept 7 days on free tenants and 30 days with Entra ID P1/P2. Indicators are from the "
                           "November 2026 campaign reporting and will drift as attackers change tools.", S["small"])]
    doc.build(st)
    return buf.getvalue()
