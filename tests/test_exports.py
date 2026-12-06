import copy
import csv
import io
import json
import re

import pytest

from unplug import exports, report


@pytest.mark.parametrize("fmt", exports.ORDER)
def test_every_format_renders(demo_report, fmt):
    body, name, mime = exports.render(demo_report, fmt)
    assert body and name and mime


@pytest.mark.parametrize("fmt", ["html", "pdf", "docx", "xlsx", "md", "csv", "json", "kql"])
def test_share_safe_formats(demo_report, fmt):
    safe = report.share_safe(demo_report)
    body, name, _ = exports.render(safe, fmt)
    assert "share-safe" in name or fmt == "kql"
    if fmt in ("html", "md", "csv", "json"):
        assert b"alice" not in body


def test_no_ps1_in_share_safe(demo_report):
    safe = report.share_safe(demo_report)
    assert "ps1" not in exports.available(safe)
    with pytest.raises(ValueError):
        exports.render(safe, "ps1")


def _hostile(demo_report):
    r = copy.deepcopy(demo_report)
    d = r["devices"][0]
    d["name"] = '</script><script>alert(1)</script>=HYPERLINK("http://x")'
    d["people"] = ["=cmd|' /C calc'!A0"]
    r["meta"]["title"] = "<img src=x onerror=alert(1)>"
    return r


def test_html_cannot_be_broken_out_of(demo_report):
    html, csp = exports.render_html(_hostile(demo_report))
    assert "</script><script>alert(1)" not in html
    assert html.count("<script") == 2  # the data island and the app script, nothing else
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp
    m = re.search(r'<script type="application/json" id="unplug-data">(.*?)</script>', html, re.S)
    assert json.loads(m.group(1))["devices"][0]["name"].startswith("</script>")


def test_csv_formula_guard(demo_report):
    body, _, _ = exports.render(_hostile(demo_report), "csv")
    rows = list(csv.reader(io.StringIO(body.decode("utf-8-sig"))))
    for row in rows[1:]:
        for c in row:
            assert not c.startswith(("=", "+", "@")), c


def test_xlsx_formula_guard(demo_report):
    from openpyxl import load_workbook
    body, _, _ = exports.render(_hostile(demo_report), "xlsx")
    wb = load_workbook(io.BytesIO(body))
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            for v in row:
                assert not (isinstance(v, str) and v.startswith("=")), (ws.title, v)


def test_pdf_and_docx_with_hostile_text(demo_report):
    h = _hostile(demo_report)
    h["devices"][0]["indicators"][0]["detail"] = "<b>unclosed & \x00\x07 control \ud83d\ude00 emoji"
    assert exports.render(h, "pdf")[0][:4] == b"%PDF"
    assert exports.render(h, "docx")[0][:2] == b"PK"


def test_ps1_has_bom_and_crlf(demo_report):
    body, name, _ = exports.render(demo_report, "ps1")
    assert body.startswith("\ufeff".encode()) and b"\r\n" in body and name == "unplug-remediate.ps1"
