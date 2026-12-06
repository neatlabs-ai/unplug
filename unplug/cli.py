"""Command line.

  unplug                          open the local web UI
  unplug <folder|file|zip> ...    same as: unplug hunt ...
  unplug hunt <paths> [options]   analyse exports and write reports
  unplug demo                     run on a synthetic tenant with planted rogue devices
  unplug serve                    local web UI (127.0.0.1 only)
  unplug export-script            write the read-only Export-UnplugData.ps1
  unplug kql                      print the Sentinel hunt pack
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import webbrowser
from importlib import resources
from pathlib import Path

from . import __version__, allow as allowlist, detect, exports, ingest, remediate, report

LEVELS = {"likely": 0, "suspicious": 1, "review": 2}
SUBCOMMANDS = {"hunt", "demo", "serve", "export-script", "kql", "-h", "--help", "--version"}


def _c(code: str, text: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{code}m{text}\033[0m"


def _print_summary(data: dict) -> None:
    s, L = data["summary"], data["verdict_labels"]
    col = {"likely": "91", "suspicious": "93", "review": "33", "allowed": "92", "clean": "90"}
    print()
    if s["likely"] or s["suspicious"]:
        print(_c("1;91", f"  {s['likely']} likely rogue, {s['suspicious']} suspicious") + f"  (of {s['devices']} devices)")
    elif s["orphans"]:
        print(_c("1;93", f"  {s['orphans']} account(s) handed a registration token to another address") + " - no device on record")
    else:
        print(_c("1;92", f"  No rogue devices in this data") + f"  ({s['devices']} devices, {s['signins']} sign-ins, {s['audits']} audit events)")
    for d in data["devices"]:
        if d["verdict"] in LEVELS:
            why = "; ".join(i["title"] for i in d["indicators"] if i["weight"] > 0)[:110]
            print(f"   {_c(col[d['verdict']], L[d['verdict']].ljust(13))} {str(d['score']).rjust(3)}  {d['name'][:30]:<30}  "
                  f"{', '.join(d['people'])[:40]:<40}  {why}")
    for o in data["orphans"]:
        print(f"   {_c('93', 'Token only'.ljust(13))}      {o['user']}: {o['detail'][:120]}")
    missing = [c for c in data["coverage"] if not c["ran"]]
    if missing:
        print(_c("33", f"\n  {len(missing)} check(s) couldn't run:") + " " + "; ".join(f"{c['check']} (needs {c['needs']})" for c in missing))
    print()


def _write(data: dict, outdir: Path, fmts: list[str]) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    written = []
    for f in fmts:
        if f not in exports.available(data):
            continue
        body, name, _ = exports.render(data, f)
        if data["meta"].get("redacted") and f in ("ps1",):
            continue
        p = outdir / name
        p.write_bytes(body)
        if not data["meta"].get("redacted") and os.name != "nt":
            try:
                os.chmod(p, 0o600)  # full reports name people and devices
            except OSError:
                pass
        written.append(p)
    return written


def _formats(spec: str) -> list[str]:
    if spec == "all":
        return list(exports.ORDER)
    out = [x.strip().lower() for x in spec.split(",") if x.strip()]
    bad = [x for x in out if x not in exports.FORMATS]
    if bad:
        raise SystemExit(f"Unknown format(s): {', '.join(bad)}. Choose from: {', '.join(exports.ORDER)} or all")
    return out


def _run(paths: list[Path], tenant: str, allow: dict, title: str, strip: bool = False) -> dict:
    ds = ingest.read_paths(paths, tenant=tenant, strip_prefix=strip)
    for f in ds.files:
        if f.get("kind") == "error":
            print(_c("33", f"  ! {f['file']}: {f.get('error')}"), file=sys.stderr)
    if not (ds.devices or ds.audits or ds.signins):
        raise SystemExit("No device, audit or sign-in records found. Run `unplug export-script` for the read-only "
                         "exporter, or see QUICKSTART.md for the portal exports.")
    findings = detect.Analyzer(ds, allow=allow).run()
    return report.build(ds, findings, title=title)


def _expand(specs: list[str]) -> list[Path]:
    """Expand wildcards ourselves: Windows shells pass customers\\* through unexpanded."""
    import glob
    out: list[Path] = []
    for spec in specs:
        hits = sorted(glob.glob(spec)) if any(ch in spec for ch in "*?[") else []
        out += [Path(h) for h in hits] if hits else [Path(spec)]
    return out


def cmd_hunt(a) -> int:
    paths = _expand(a.paths)
    for p in paths:
        if not p.exists():
            raise SystemExit(f"Not found: {p}")
    allow = allowlist.load(a.allow) if a.allow else {}
    fmts = _formats(a.formats)
    out = Path(a.out)
    groups = [(p, p.stem) for p in paths] if a.per_tenant else [(None, a.tenant)]
    worst = 9
    for p, tenant in groups:
        data = _run([p] if p else paths, tenant, allow, a.title or (f"Hunt: {tenant}" if tenant else "UNPLUG hunt"))
        if not a.quiet:
            if tenant and a.per_tenant:
                print(_c("1", f"\n== {tenant} =="))
            _print_summary(data)
        dest = out / tenant if (a.per_tenant and tenant) else out
        written = []
        if not a.share_safe_only:
            written += _write(data, dest, fmts)
        if a.share_safe or a.share_safe_only:
            written += _write(report.share_safe(data), dest, [f for f in fmts if f != "ps1"])
        for w in written:
            print(f"  wrote {w}")
        for d in data["devices"]:
            worst = min(worst, LEVELS.get(d["verdict"], 9))
        if data["orphans"]:
            worst = min(worst, LEVELS["suspicious"])
        if a.open and written:
            html = [w for w in written if w.suffix == ".html"]
            if html:
                webbrowser.open(html[0].resolve().as_uri())
    if not a.quiet and not a.share_safe and not a.share_safe_only:
        print(_c("90", "  Full reports name people and devices (TLP:AMBER). Add --share-safe for a copy you can pass on."))
    if a.fail_on != "never" and worst <= LEVELS[a.fail_on]:
        return 3
    return 0


def cmd_demo(a) -> int:
    from . import demo
    with tempfile.TemporaryDirectory(prefix="unplug-demo-") as t:
        demo.generate(Path(t))
        data = _run([Path(t)], "", {}, "Demo: Northwind (synthetic tenant)", strip=True)
    _print_summary(data)
    written = _write(data, Path(a.out), _formats(a.formats))
    for w in written:
        print(f"  wrote {w}")
    html = [w for w in written if w.suffix == ".html"]
    if html and not a.no_browser:
        webbrowser.open(html[0].resolve().as_uri())
    return 0


def cmd_serve(a) -> int:
    from . import web
    return web.serve(port=a.port, open_browser=not a.no_browser, host=a.host, max_upload_mb=a.max_upload_mb)


def cmd_export_script(a) -> int:
    body = resources.files("unplug.data").joinpath("Export-UnplugData.ps1").read_bytes()
    out = Path(a.out)
    if out.is_dir():
        out = out / "Export-UnplugData.ps1"
    out.write_bytes(body)
    print(f"  wrote {out}\n  Read it first (it only uses GET requests), then:\n"
          "    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser\n"
          f"    .\\{out.name} -Days 30\n    unplug hunt .\\unplug-export")
    return 0


def cmd_kql(_a) -> int:
    print(remediate.kql())
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="unplug", description="Find rogue devices planted in Microsoft Entra ID by "
                                 "device-code phishing. Reads exports; never signs in to your tenant.")
    ap.add_argument("--version", action="version", version=f"UNPLUG {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    h = sub.add_parser("hunt", help="analyse exports (folders, files or .zip)")
    h.add_argument("paths", nargs="+")
    h.add_argument("--tenant", default="", help="label for this tenant")
    h.add_argument("--per-tenant", action="store_true", help="one report per folder/zip (MSPs)")
    h.add_argument("--allow", help="allowlist file (device IDs, one per line, # reason)")
    h.add_argument("-o", "--out", default="unplug-reports")
    h.add_argument("--formats", default="html,pdf,xlsx,ps1,json", help="comma list or 'all': " + ",".join(exports.ORDER))
    h.add_argument("--share-safe", action="store_true", help="also write a share-safe copy (aliases, TLP:GREEN)")
    h.add_argument("--share-safe-only", action="store_true", help="write only the share-safe copy")
    h.add_argument("--title", default="")
    h.add_argument("--fail-on", choices=["likely", "suspicious", "review", "never"], default="never",
                   help="exit with code 3 when something at this level or worse is found")
    h.add_argument("--open", action="store_true", help="open the HTML report")
    h.add_argument("-q", "--quiet", action="store_true")
    h.set_defaults(fn=cmd_hunt)
    d = sub.add_parser("demo", help="run on a synthetic tenant with planted rogue devices")
    d.add_argument("-o", "--out", default="unplug-demo")
    d.add_argument("--formats", default="html,pdf,xlsx,ps1")
    d.add_argument("--no-browser", action="store_true")
    d.set_defaults(fn=cmd_demo)
    s = sub.add_parser("serve", help="local web UI (this computer only)")
    s.add_argument("--port", type=int, default=8771)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--no-browser", action="store_true")
    s.add_argument("--max-upload-mb", type=int, default=2048)
    s.set_defaults(fn=cmd_serve)
    e = sub.add_parser("export-script", help="write the read-only Export-UnplugData.ps1")
    e.add_argument("-o", "--out", default="Export-UnplugData.ps1")
    e.set_defaults(fn=cmd_export_script)
    k = sub.add_parser("kql", help="print the Sentinel / Log Analytics hunt pack")
    k.set_defaults(fn=cmd_kql)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        argv = ["serve"]
    elif argv[0] not in SUBCOMMANDS:
        argv = ["hunt"] + argv
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a) or 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
