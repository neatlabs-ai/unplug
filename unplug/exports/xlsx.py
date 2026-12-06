"""Excel workbook: Summary, Devices, Indicators, Users, Timeline, Registration tokens, Coverage, Files."""
from __future__ import annotations

import io

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import cell, reasons

HEAD = PatternFill("solid", fgColor="0B1016")
HFONT = Font(bold=True, color="FFFFFF")
VFILL = {"likely": "FFC9C9", "suspicious": "FFDDBF", "review": "FBEFC5", "clean": "E3E7EB", "allowed": "C9F2DA"}


def _sheet(wb, title, headers, rows, widths=None, vcol=None):
    ws = wb.create_sheet(title)
    ws.append(headers)
    for c in ws[1]:
        c.fill, c.font = HEAD, HFONT
    for r in rows:
        ws.append([cell(v) if isinstance(v, str) else v for v in r])
    for i, w in enumerate(widths or [18] * len(headers), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(rows) + 1}"
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
        if vcol is not None and row[vcol].value in VFILL:
            row[vcol].fill = PatternFill("solid", fgColor=VFILL[row[vcol].value])
    return ws


def render(data: dict) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    m, s = data["meta"], data["summary"]
    ws.append(["UNPLUG - rogue device hunt"])
    ws["A1"].font = Font(bold=True, size=16)
    for k, v in [("Classification", m["classification"]), ("Title", m["title"]), ("Generated (UTC)", m["generated"]),
                 ("Devices checked", s["devices"]), ("Likely rogue", s["likely"]), ("Suspicious", s["suspicious"]),
                 ("Worth a look", s["review"]), ("Allowlisted", s["allowed"]), ("Accounts involved", s["users_affected"]),
                 ("Registration tokens with no device on record", s["orphans"]),
                 ("Accounts using device-code sign-in", s["device_code_users"]),
                 ("Services reached by flagged devices", ", ".join(s["touched"])),
                 ("Checks that could run", f"{s['checks_ran']} of {s['checks_total']}"), ("UNPLUG version", m["version"])]:
        ws.append([k, cell(v) if isinstance(v, str) else v])
    ws.append([])
    ws.append(["What to do"])
    ws.cell(ws.max_row, 1).font = Font(bold=True)
    for i, st in enumerate(data["next_steps"], 1):
        ws.append([f"{i}. {st['title']}", cell(st["text"])])
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 44, 100
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
    devs = data["devices"]
    _sheet(wb, "Devices", ["Verdict", "Score", "Device", "OS build", "Join type", "Registered (UTC)", "Users", "Why",
                           "HWID", "Managed", "Compliant", "Sign-ins from it", "Reached", "Allowlist note",
                           "Object ID", "Device ID", "Tenant"],
           [[d["verdict"], d["score"], d["name"], d["os_version"], d["trust"], (d["registered"] or "")[:16], ", ".join(d["people"]),
             reasons(d), "yes" if d["has_hwid"] else "no", d["managed"], d["compliant"], d["activity"]["signins"],
             ", ".join(d["activity"]["touched"]), d["allowed_reason"], d["object_id"], d["device_id"], d["tenant"]] for d in devs],
           [11, 7, 26, 15, 11, 16, 30, 60, 7, 9, 10, 9, 30, 30, 38, 38, 14], vcol=0)
    ind = [[d["name"], d["verdict"], i["id"], i["weight"], i["title"], i["detail"]]
           for d in devs if d["verdict"] != "clean" for i in d["indicators"]]
    _sheet(wb, "Indicators", ["Device", "Verdict", "Indicator", "Points", "What", "Detail"], ind, [26, 11, 24, 7, 44, 90], vcol=1)
    _sheet(wb, "Users", ["Account", "Worst", "Score", "Devices", "Device-code sign-ins", "Scripted sign-ins", "Token, no device", "IPs"],
           [[u["user"], u["worst"], u["score"], ", ".join(f"{x['name']} ({x['verdict']})" for x in u["devices"]),
             u["device_code_signins"], u["scripted_signins"], "yes" if u["orphan"] else "", ", ".join(u["ips"][:20])]
            for u in data["users"]], [34, 11, 7, 44, 10, 10, 9, 44], vcol=1)
    tl = [[d["name"], d["verdict"], e["time"], e["what"], e["user"], e["ip"], e["app"], e["resource"], e["ua"], e["error"]]
          for d in devs if d["verdict"] in ("likely", "suspicious", "review") for e in d["timeline"]]
    _sheet(wb, "Timeline", ["Device", "Verdict", "Time (UTC)", "Event", "Account", "IP", "App", "Resource", "User agent", "Error"],
           tl, [26, 11, 22, 34, 30, 16, 28, 28, 40, 8], vcol=1)
    _sheet(wb, "Tokens, no device", ["Account", "Time (UTC)", "What happened", "In device list"],
           [[o["user"], o["time"], o["detail"], "yes" if o["in_device_list"] else "no"] for o in data["orphans"]], [34, 22, 90, 10])
    _sheet(wb, "Coverage", ["Check", "Ran", "Needs"], [[c["check"], "yes" if c["ran"] else "NO", c["needs"]] for c in data["coverage"]],
           [44, 6, 60])
    _sheet(wb, "Files", ["File", "Kind", "Rows", "Format", "From", "To", "Note"],
           [[f["file"], f["kind"], f["rows"], f["format"], f["from"] or "", f["to"] or "", f["note"]] for f in m["files"]],
           [44, 10, 8, 8, 26, 26, 40])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
