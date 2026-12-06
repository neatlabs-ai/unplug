"""Assemble the report data (one dict drives every export) and make share-safe copies."""
from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone

from . import __version__, detect, remediate
from .ingest import Dataset, window


def build(ds: Dataset, findings: dict, title: str = "", tenant_filter: str = "") -> dict:
    devs = findings["devices"]
    cnt = {v: sum(1 for d in devs if d["verdict"] == v) for v in ("likely", "suspicious", "review", "clean", "allowed")}
    users_hit = {u for d in devs if d["verdict"] in ("likely", "suspicious") for u in d["people"]} | \
                {o["user"] for o in findings["orphans"]}
    win = window(ds)
    cov = findings["coverage"]
    summary = {
        "devices": len(devs), **cnt, "users_affected": len(users_hit), "orphans": len(findings["orphans"]),
        "windows_devices": sum(1 for d in devs if "windows" in d["os"].lower() or d["os_version"].startswith("10.0")),
        "device_code_users": findings["tenant_signals"]["device_code_user_count"],
        "checks_ran": sum(1 for c in cov if c["ran"]), "checks_total": len(cov),
        "signins": len(ds.signins), "audits": len(ds.audits),
        "touched": sorted({r for d in devs if d["verdict"] in ("likely", "suspicious") for r in d["activity"]["touched"]}),
    }
    for f in ds.files:
        for k in ("format", "from", "to", "note", "error", "tenant"):
            f.setdefault(k, "" if k not in ("from", "to") else None)
        if f["error"] and not f["note"]:
            f["note"] = f["error"]
    meta = {
        "tool": "UNPLUG", "version": __version__, "title": title or "UNPLUG hunt",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tenants": [t for t in ds.tenants if t], "files": ds.files, "classification": "TLP:AMBER", "redacted": False,
        "window": {k: [v[0].isoformat() if v[0] else None, v[1].isoformat() if v[1] else None] for k, v in win.items()},
    }
    tenants = sorted({d["tenant"] for d in devs if d["tenant"]}) or [""]
    data = {
        "meta": meta, "summary": summary, "devices": devs, "users": findings["users"], "orphans": findings["orphans"],
        "tenant_signals": findings["tenant_signals"], "coverage": cov,
        "remediation": {"powershell": remediate.powershell(findings) if len(tenants) == 1 else "",
                        "powershell_by_tenant": {t: remediate.powershell(findings, tenant=t) for t in tenants} if len(tenants) > 1 else {},
                        "kql": remediate.kql(), "graph": remediate.graph_quick_check(), "prevent": remediate.PREVENT},
        "verdict_labels": detect.VERDICT_LABEL, "method": METHOD,
    }
    data["next_steps"] = next_steps(data)
    return data


METHOD = [
    ("BUILD-ROADTOOLS", 45, "OS version 10.0.19041.928, the build hard-coded in ROADtools"),
    ("BUILD-REPORTED", 15, "Another build reported on rogue devices (19045.2006, 19045.0, 26100)"),
    ("NAME-PATTERN", 45, "Name matches MH-<16 hex> or GraphSpy-Device (10 for a bare 'Device-...' name)"),
    ("NAME-IOC", 15, "Exact name published as an indicator (MH-51FB898341CEA47A, seen in 24 organisations)"),
    ("NAME-MULTI-TENANT", 15, "Same device name in more than one tenant you loaded"),
    ("DC-THEN-REGISTER-NEW-IP", 40, "Device-code sign-in, then a Device Registration Service token from a different IP within 45 minutes"),
    ("DC-NEAR-REGISTER", 25, "Device-code sign-in shortly before the registration (no IP hand-off seen)"),
    ("SCRIPTED-UA", 25, "python-requests, node or similar used by the account around the registration"),
    ("BROKER-50199", 20, "Microsoft Authentication Broker interrupt (AADSTS50199) before the registration"),
    ("NO-HWID", 20, "No [HWID] in physicalIds on an Entra-joined device (10 if only registered)"),
    ("NO-MAKE-MODEL", 10, "Manufacturer and model empty"),
    ("REG-IP-UNSEEN", 10, "Registered from an address the user never otherwise signed in from"),
    ("BURST", 10, "Several Windows devices registered for the same user within a day"),
    ("UNMANAGED", 5, "Joined but not managed by Intune or another MDM"),
    ("CORPORATE", -25, "Has a hardware ID and is managed and compliant - looks like a real corporate device"),
]


def next_steps(data: dict) -> list[dict]:
    s = data["summary"]
    steps = []
    if s["likely"] or s["suspicious"] or s["orphans"]:
        steps.append({"title": "Pull the rogue devices out, in this order",
                      "text": "For each flagged device: delete it in Entra ID, revoke the owner's sessions, then reset their "
                              "credentials. A password reset on its own leaves the device's access in place. The Fix tab has a "
                              "script that does this for you (dry run until you say otherwise)."})
        if s["touched"]:
            steps.append({"title": "Find out what they took",
                          "text": "Flagged devices reached " + ", ".join(s["touched"]) + ". Review mailbox access, "
                                  "inbox rules, OneDrive/SharePoint downloads and sharing for the affected users."})
        steps.append({"title": "Check the people involved",
                      "text": "Remove MFA methods and devices they don't recognise, and look for mail-forwarding rules."})
    if s["review"]:
        steps.append({"title": "Look over the 'worth a look' devices",
                      "text": "They share one or two traits with rogue devices but also look like real machines. "
                              "Confirm with the owner, then add them to your allowlist."})
    steps.append({"title": "Close the door",
                  "text": f"{s['device_code_users']} account(s) used device-code sign-in in this data. Block device code "
                          "flow with Conditional Access (exclude only the accounts that truly need it), limit who can "
                          "join devices, and require MFA to register them. Details on the Prevent tab."})
    missing = [c for c in data["coverage"] if not c["ran"]]
    if missing:
        steps.append({"title": f"Fill the gaps ({len(missing)} check(s) couldn't run)",
                      "text": "Add: " + "; ".join(c["needs"] for c in missing) + ". The bundled Export-UnplugData.ps1 "
                              "pulls everything read-only. Sign-in logs age out (7 days on free tenants, 30 on P1/P2), so export soon."})
    return steps


# ------------------------------------------------------------------ share-safe
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)")
EMAIL_RE = re.compile(r"(?<![\w.%+'-])[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
TOKEN_RE = re.compile(r"[^\s,;:'\"()\[\]{}<>|=/\\]+")


def _walk(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, tuple):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    return obj


def share_safe(data: dict) -> dict:
    """Users, tenants, your own device names and victim-side IPs become aliases. Attacker-chosen
    device names, builds, user agents and attacker-side IPs stay: they're the indicators peers need.
    Works on the objects (not one big regex over the JSON), so it stays fast on large tenants."""
    r = copy.deepcopy(data)
    users: dict[str, str] = {}
    devices: dict[str, str] = {}
    tenants: dict[str, str] = {}
    attacker_ips: set = set()

    def user_alias(u: str) -> str:
        return users.setdefault(u.lower(), f"user-{len(users) + 1:02d}@tenant.example")

    for d in r["devices"]:
        flagged = d["verdict"] in ("likely", "suspicious")
        for i in d["indicators"]:
            for e in i.get("evidence", []):
                if e.get("what") in ("Device Registration Service", "scripted sign-in", "Broker 50199") and e.get("ip"):
                    attacker_ips.add(e["ip"])
        if flagged:
            attacker_ips |= set(d["activity"].get("ips", []))
            for e in d["timeline"]:
                if e["what"].startswith("Audit") and e.get("ip"):
                    attacker_ips.add(e["ip"])
        elif d["name"]:
            devices.setdefault(d["name"], f"device-{len(devices) + 1:03d}")
        for u in d["people"]:
            user_alias(u)
        if d["tenant"]:
            tenants.setdefault(d["tenant"], f"tenant-{len(tenants) + 1:02d}")
        d["object_id"] = d["device_id"] = "(removed)"
        d["source"] = re.sub(r".*[\\/]", "", d.get("source") or "")
    for o in r["orphans"]:
        for e in o["evidence"]:
            if e.get("what") == "Device Registration Service" and e.get("ip"):
                attacker_ips.add(e["ip"])
    for u in r["users"]:
        user_alias(u["user"])
    for u in r["tenant_signals"].get("device_code_users", []):
        user_alias(u)
    for t in r["meta"].get("tenants", []):
        tenants.setdefault(t, f"tenant-{len(tenants) + 1:02d}")
    r["remediation"]["powershell"] = "# Remediation scripts are left out of share-safe copies (they name your users and devices)."
    r["remediation"]["powershell_by_tenant"] = {}
    for f in r["meta"]["files"]:
        f["file"] = re.sub(r".*[\\/]", "", f["file"])

    # names with spaces can't be found token by token: replace them inside their own device record
    spaced = {n: a for n, a in devices.items() if TOKEN_RE.fullmatch(n) is None}
    for d in r["devices"]:
        if d["name"] in spaced:
            pat = re.compile(r"(?<![\w-])" + re.escape(d["name"]) + r"(?![\w-])")
            d.update(_walk({k: v for k, v in d.items()}, lambda t, p=pat, a=spaced[d["name"]]: p.sub(a, t)))
    lower_tenants = {k.lower(): v for k, v in tenants.items()}
    ipmap: dict[str, str] = {}

    def ip_sub(m):
        ip = m.group(0)
        return ip if ip in attacker_ips else ipmap.setdefault(ip, f"ip-{len(ipmap) + 1:02d}")

    def tok(m):
        t = m.group(0)
        return devices.get(t) or tenants.get(t) or lower_tenants.get(t.lower()) or t

    def clean(t: str) -> str:
        if not t:
            return t
        if t in devices:
            return devices[t]
        t = EMAIL_RE.sub(lambda m: user_alias(m.group(0)), t)
        t = TOKEN_RE.sub(tok, t)
        return IP_RE.sub(ip_sub, t)

    out = _walk(r, clean)
    out["verdict_labels"] = data["verdict_labels"]
    out["meta"]["classification"] = "TLP:GREEN"
    out["meta"]["redacted"] = True
    out["meta"]["title"] = "UNPLUG hunt (share-safe)"
    out["meta"]["attacker_ips_kept"] = sorted(attacker_ips)
    return out
