import io
import json
import re
import tempfile
import time
import zipfile
from pathlib import Path

import pytest

from unplug import web

H = {"Host": "127.0.0.1:8771"}


@pytest.fixture()
def client():
    app = web.create_app("secret-token", 8771, max_upload_mb=5)
    c = app.test_client()
    c.get("/login?t=secret-token", headers=H)
    st = json.loads(re.search(r'id="state">(.*?)</script>', c.get("/", headers=H).get_data(as_text=True)).group(1))
    c.csrf = st["csrf"]
    return c


def _wait(c, loc):
    for _ in range(200):
        s = c.get(loc + "/status", headers=H).get_json()
        if s["status"] != "running":
            return s
        time.sleep(0.05)
    raise AssertionError("job never finished")


def test_locked_without_key():
    c = web.create_app("k", 8771).test_client()
    assert c.get("/", headers=H).status_code == 403
    assert c.get("/login?t=wrong", headers=H).status_code == 403


def test_dns_rebinding_blocked(client):
    assert client.get("/", headers={"Host": "attacker.example:8771"}).status_code == 421


def test_csrf_and_origin(client):
    assert client.post("/demo", headers=H).status_code == 403
    assert client.post("/demo", headers={**H, "X-CSRF": client.csrf, "Origin": "http://evil.example"}).status_code == 403


def test_security_headers(client):
    r = client.get("/", headers=H)
    assert "script-src 'sha256-" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY" and r.headers["Cache-Control"] == "no-store"


def test_demo_to_report_and_exports(client):
    s = _wait(client, client.post("/demo", headers={**H, "X-CSRF": client.csrf}).headers["Location"])
    assert s["status"] == "done", s
    rid = s["run"]
    assert client.get(f"/report/{rid}", headers=H).status_code == 200
    assert client.get(f"/export/{rid}/ps1", headers=H).status_code == 200
    assert client.get(f"/export/{rid}/ps1?mode=share", headers=H).status_code == 404
    share = client.get(f"/report/{rid}?mode=share", headers=H).get_data(as_text=True)
    assert "alice" not in share and "TLP:GREEN" in share


def test_upload_zip_with_allowlist_and_cleanup(client, demo_dir):
    before = set(Path(tempfile.gettempdir()).glob("unplug-*"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for f in demo_dir.iterdir():
            z.write(f, "export/" + f.name)
    buf.seek(0)
    r = client.post("/hunt", headers={**H, "X-CSRF": client.csrf}, content_type="multipart/form-data",
                    data={"files": (buf, "../../export.zip"), "tenant": "contoso\x00",
                          "allowlist": (io.BytesIO(b"NW-LEGACY-0417 # Erin's laptop\n"), "a.txt")})
    s = _wait(client, r.headers["Location"])
    assert s["status"] == "done", s
    data = json.loads(client.get(f"/export/{s['run']}/json", headers=H).data)
    assert data["meta"]["tenants"] == ["contoso"]
    assert all(not f["file"].startswith(("/", "unplug-")) for f in data["meta"]["files"])
    assert any(d["verdict"] == "allowed" for d in data["devices"])
    assert set(Path(tempfile.gettempdir()).glob("unplug-*")) <= before


def test_bad_uploads(client):
    r = client.post("/hunt", headers={**H, "X-CSRF": client.csrf}, content_type="multipart/form-data",
                    data={"files": (io.BytesIO(b"MZ"), "x.exe")})
    assert r.status_code == 400
    r = client.post("/hunt", headers={**H, "X-CSRF": client.csrf}, content_type="multipart/form-data",
                    data={"files": (io.BytesIO(b"a,b\n1,2\n"), "junk.csv")})
    s = _wait(client, r.headers["Location"])
    assert s["status"] == "error" and "Couldn't find" in s["error"]
    r = client.post("/hunt", headers={**H, "X-CSRF": client.csrf}, content_type="multipart/form-data",
                    data={"files": (io.BytesIO(b"x" * (6 * 1024 * 1024)), "big.csv")})
    assert r.status_code == 413


def test_unknown_report_404(client):
    assert client.get("/report/nope", headers=H).status_code == 404
    assert client.get("/export/nope/html", headers=H).status_code == 404


def test_non_loopback_refused():
    assert web.serve(host="0.0.0.0", open_browser=False) == 1
