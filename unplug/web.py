"""Local web UI.

Security model:
- Listens on 127.0.0.1 only; other machines can't reach it.
- A random access key is minted at start-up and handed to your browser once (the link printed in
  the terminal). Every request must carry it as an HttpOnly, SameSite=Strict cookie.
- The Host header must be loopback (blocks DNS rebinding); every POST carries a CSRF token and is
  checked against Origin.
- Uploaded exports go to a private temp folder that is deleted as soon as they've been read.
  Results live in memory only and vanish on Clear or exit. Nothing is sent anywhere.
- Strict security headers; no third-party assets.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import tempfile
import threading
import time
import webbrowser
from collections import OrderedDict
from importlib import resources
from pathlib import Path

from flask import Flask, Response, abort, jsonify, make_response, redirect, request

from . import __version__, allow as allowlist, demo as demo_mod, detect, exports, ingest, report
from .exports import _asset, _sha, safe_json

MAX_RUNS = 6
COOKIE = "unplug_session"
UPLOAD_EXT = {".csv", ".json", ".jsonl", ".txt", ".tsv", ".zip"}


def _verdict_line(data: dict) -> str:
    s = data["summary"]
    if s["likely"] or s["suspicious"]:
        return f"{s['likely']} likely rogue · {s['suspicious']} suspicious"
    if s["orphans"]:
        return f"{s['orphans']} token(s), no device"
    return f"nothing flagged in {s['devices']} devices"


def create_app(token: str, port: int, max_upload_mb: int = 2048) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = max_upload_mb * 1024 ** 2
    app.config["MAX_FORM_MEMORY_SIZE"] = 2 * 1024 ** 2
    csrf = hmac.new(token.encode(), b"unplug-csrf", hashlib.sha256).hexdigest()
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    runs: "OrderedDict[str, dict]" = OrderedDict()
    jobs: dict[str, dict] = {}
    lock = threading.Lock()
    app_css, app_js = _asset("app.css"), _asset("app.js")
    app_csp = (f"default-src 'none'; script-src {_sha(app_js)}; style-src {_sha(app_css)}; img-src data:; "
               "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

    @app.before_request
    def guard():
        if request.host not in allowed_hosts:
            abort(421)
        if request.path == "/login":
            return None
        cookie = request.cookies.get(COOKIE, "")
        if not cookie or not hmac.compare_digest(cookie, token):
            return Response("UNPLUG is locked. Open it with the link printed in the terminal window "
                            "(it carries a one-time access key).", status=403, mimetype="text/plain")
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and origin not in {f"http://{h}" for h in allowed_hosts}:
                abort(403)
            if not hmac.compare_digest(request.headers.get("X-CSRF", "") or request.form.get("csrf", ""), csrf):
                abort(403)
        return None

    @app.after_request
    def headers(resp: Response):
        resp.headers.setdefault("Content-Security-Policy", app_csp)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), clipboard-read=()"
        return resp

    @app.get("/login")
    def login():
        if not hmac.compare_digest(request.args.get("t", ""), token):
            return Response("Wrong or missing access key.", status=403, mimetype="text/plain")
        resp = make_response(redirect("/"))
        resp.set_cookie(COOKIE, token, httponly=True, samesite="Strict", path="/")
        return resp

    def page(state: dict, status: int = 200) -> Response:
        html = (_asset("app.html").replace("__CSS__", app_css).replace("__JS__", app_js)
                .replace("__STATE__", safe_json(state)))
        return Response(html, status=status, mimetype="text/html")

    def state(view="hunt", **kw) -> dict:
        with lock:
            items = [{"id": k, "title": v["title"], "created": v["created"], "headline": v["headline"],
                      "level": v["level"]} for k, v in reversed(runs.items())]
            active = [{"id": k, "title": j["title"], "stage": j["stage"]} for k, j in jobs.items() if j["status"] == "running"]
        return {"csrf": csrf, "version": __version__, "view": view, "runs": items, "jobs": active,
                "max_upload_mb": app.config["MAX_CONTENT_LENGTH"] // 1024 ** 2, **kw}

    @app.get("/")
    def index():
        return page(state("hunt"))

    @app.get("/<view>")
    def views(view):
        if view not in ("help", "export"):
            abort(404)
        return page(state(view))

    # ------------------------------------------------------------ jobs
    def _store(data: dict, title: str) -> str:
        rid = secrets.token_urlsafe(9)
        s = data["summary"]
        with lock:
            runs[rid] = {"title": title[:90], "created": time.strftime("%H:%M:%S"), "data": data, "share": None,
                         "headline": _verdict_line(data),
                         "level": "bad" if s["likely"] else "warn" if s["suspicious"] or s["orphans"] else "ok"}
            while len(runs) > MAX_RUNS:
                runs.popitem(last=False)
        return rid

    def _start(title: str, fn) -> str:
        jid = secrets.token_urlsafe(9)
        job = {"title": title, "status": "running", "stage": "Starting", "run": None, "error": None, "started": time.time()}
        with lock:
            jobs[jid] = job

        def runner():
            try:
                job["run"] = _store(fn(job), title)
                job["status"] = "done"
            except Exception as exc:  # noqa: BLE001 - surface to the UI, never crash the server
                job["status"], job["error"] = "error", f"{type(exc).__name__}: {exc}"
        threading.Thread(target=runner, daemon=True).start()
        return jid

    def _analyse(job: dict, folder: Path, tenant: str, allow: dict, title: str) -> dict:
        job["stage"] = "Reading your exports"
        ds = ingest.read_paths([folder], tenant=tenant, strip_prefix=True)
        if not (ds.devices or ds.audits or ds.signins):
            kinds = ", ".join(f"{f['file']}: {f.get('error') or f['kind']}" for f in ds.files[:8]) or "no files"
            raise ValueError("Couldn't find device, audit or sign-in records in what you uploaded (" + kinds + "). "
                             "See Help for which exports UNPLUG reads.")
        job["stage"] = f"Checking {len(ds.devices)} devices against {len(ds.signins)} sign-ins and {len(ds.audits)} audit events"
        findings = detect.Analyzer(ds, allow=allow).run()
        job["stage"] = "Writing the report"
        return report.build(ds, findings, title=title)

    @app.post("/hunt")
    def start_hunt():
        f = request.form
        files = [u for u in request.files.getlist("files") if u and u.filename]
        if not files:
            return page(state("hunt", error="Add at least one export file (CSV, JSON or a .zip of them)."), 400)
        bad = [u.filename for u in files if Path(u.filename).suffix.lower() not in UPLOAD_EXT]
        if bad:
            return page(state("hunt", error="UNPLUG reads .csv, .json, .jsonl, .tsv, .txt and .zip files. Not: " + ", ".join(bad[:5])), 400)
        allow = {}
        up = request.files.get("allowlist")
        if up and up.filename:
            try:
                allow = allowlist.parse(up.read(allowlist.MAX_BYTES).decode("utf-8", "replace"))
            except ValueError as exc:
                return page(state("hunt", error=f"Couldn't read the allowlist: {exc}"), 400)
        tmp = tempfile.TemporaryDirectory(prefix="unplug-")
        for i, u in enumerate(files):
            stem = re.sub(r"[^A-Za-z0-9._ -]+", "_", Path(u.filename.replace("\\", "/")).name)[:100] or "upload"
            u.save(Path(tmp.name) / f"{i:03d}-{stem}")
        tenant = re.sub(r"[\x00-\x1f]", "", (f.get("tenant") or "").strip())[:80]
        title = re.sub(r"[\x00-\x1f]", "", (f.get("title") or "").strip())[:90] or (f"Hunt: {tenant}" if tenant else f"Hunt of {len(files)} file(s)")

        def work(job):
            try:
                return _analyse(job, Path(tmp.name), tenant, allow, title)
            finally:
                tmp.cleanup()  # uploads are gone as soon as they've been read
        return redirect(f"/job/{_start(title, work)}", 303)

    @app.post("/demo")
    def demo():
        def work(job):
            with tempfile.TemporaryDirectory(prefix="unplug-demo-") as t:
                job["stage"] = "Building a sample tenant with planted rogue devices"
                demo_mod.generate(Path(t))
                return _analyse(job, Path(t), "", {}, "Demo: Northwind (synthetic tenant)")
        return redirect(f"/job/{_start('Demo: Northwind (synthetic tenant)', work)}", 303)

    @app.get("/job/<jid>")
    def job_page(jid):
        j = jobs.get(jid)
        if not j:
            abort(404)
        if j["status"] == "done":
            return redirect(f"/report/{j['run']}")
        return page(state("job", job_id=jid, job_title=j["title"]))

    @app.get("/job/<jid>/status")
    def job_status(jid):
        j = jobs.get(jid)
        if not j:
            abort(404)
        return jsonify({"status": j["status"], "stage": j["stage"], "error": j["error"], "run": j["run"],
                        "elapsed": int(time.time() - j["started"])})

    def _run(rid: str) -> dict:
        with lock:
            r = runs.get(rid)
        if not r:
            abort(404)
        return r

    def _data(r: dict, share: bool) -> dict:
        if not share:
            return r["data"]
        if r["share"] is None:
            r["share"] = report.share_safe(r["data"])
        return r["share"]

    @app.get("/report/<rid>")
    def view(rid):
        r = _run(rid)
        share = request.args.get("mode") == "share"
        data = dict(_data(r, share))
        meta = dict(data["meta"])
        q = "?mode=share" if share else ""
        meta["exports"] = [{"label": exports.FORMATS[k][0], "desc": exports.FORMATS[k][3], "href": f"/export/{rid}/{k}{q}"}
                           for k in exports.available(data)]
        meta["share_href"] = f"/report/{rid}" + ("" if share else "?mode=share")
        meta["home"] = "/"
        data["meta"] = meta
        html, csp = exports.render_html(data)
        resp = Response(html, mimetype="text/html")
        resp.headers["Content-Security-Policy"] = csp + "; frame-ancestors 'none'"
        return resp

    @app.get("/export/<rid>/<fmt>")
    def export(rid, fmt):
        r = _run(rid)
        data = _data(r, request.args.get("mode") == "share")
        if fmt not in exports.available(data):
            abort(404)
        body, fname, mime = exports.render(data, fmt)
        resp = Response(body, mimetype=mime)
        resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
        return resp

    @app.get("/download/export-script")
    def export_script():
        body = resources.files("unplug.data").joinpath("Export-UnplugData.ps1").read_bytes()
        resp = Response(body, mimetype="text/plain")
        resp.headers["Content-Disposition"] = 'attachment; filename="Export-UnplugData.ps1"'
        return resp

    @app.post("/clear")
    def clear():
        with lock:
            runs.clear()
        return redirect("/", 303)

    @app.errorhandler(413)
    def too_big(_):
        return page(state("hunt", error=f"Upload is larger than {app.config['MAX_CONTENT_LENGTH'] // 1024 ** 2} MB. "
                                        "Use the command line for very large exports: unplug hunt <folder>"), 413)

    return app


def serve(port: int = 8771, open_browser: bool = True, host: str = "127.0.0.1", max_upload_mb: int = 2048) -> int:
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        print("Refusing to listen on a non-loopback address. UNPLUG's web UI is for this computer only.")
        return 1
    import socket
    for candidate in range(port, port + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex(("127.0.0.1", candidate)) != 0:
                break
    else:
        print(f"Ports {port}-{port + 19} are all busy. Pick one: unplug serve --port 9000")
        return 1
    if candidate != port:
        print(f"  Port {port} is busy (is UNPLUG already open?). Using {candidate}.")
        port = candidate
    token = secrets.token_urlsafe(32)
    app = create_app(token, port, max_upload_mb)
    url = f"http://127.0.0.1:{port}/login?t={token}"
    print(f"\n  UNPLUG {__version__} is running on this computer only.")
    print(f"  Open: {url}")
    print("  (the link carries a one-time key; press Ctrl+C to stop and wipe results)\n")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        from waitress import serve as wserve
        wserve(app, host="127.0.0.1", port=port, threads=8, max_request_body_size=max_upload_mb * 1024 ** 2)
    except ImportError:
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)
    return 0
