"""Find rogue Entra devices. Every point a device scores comes with a plain-language reason and the
evidence behind it, so an admin can check the call before pulling anything out."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .ingest import Audit, Dataset, Device, SignIn, near

# ---- indicators published for the November 2026 device-code campaign (Huntress, via press coverage)
ROADTOOLS_BUILD = "10.0.19041.928"           # ROADtools' hard-coded default
OTHER_REPORTED_BUILDS = {"10.0.19045.2006", "10.0.19045.0", "10.0.26100"}
NAME_RULES = [
    (re.compile(r"^MH-[0-9A-F]{16}$"), 45, "Name matches the campaign's MH-<16 hex> pattern"),
    (re.compile(r"^GraphSpy-Device$", re.I), 45, "Name is GraphSpy's default device name"),
    (re.compile(r"^Device-[A-Za-z0-9]{1,16}$"), 10, "Generic 'Device-' name reported in related activity"),
]
KNOWN_IOC_NAMES = {"MH-51FB898341CEA47A"}    # reused across 24 organisations
SCRIPTED_UA = re.compile(r"python-requests|python-urllib|aiohttp|httpx|^node(?:/|$| )|node-fetch|axios|undici|"
                         r"go-http-client|okhttp|^curl/|libwww-perl|roadtools|graphspy", re.I)
BROKER_APP_ID = "29d9ed98-a469-4536-ade2-f981bc1d605e"   # Microsoft Authentication Broker
DRS_RESOURCE_ID = "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"  # Device Registration Service
INTERESTING_RESOURCES = ("exchange", "sharepoint", "onedrive", "graph", "office 365", "outlook", "teams")
REGISTER_ACTIVITIES = {"register device", "add device", "add registered owner to device",
                       "add registered users to device"}


@dataclass
class Indicator:
    id: str
    weight: int
    title: str
    detail: str
    evidence: list = field(default_factory=list)

    def as_dict(self):
        return {"id": self.id, "weight": self.weight, "title": self.title, "detail": self.detail,
                "evidence": self.evidence[:8]}


def _is_drs(s: SignIn) -> bool:
    return s.resource_id == DRS_RESOURCE_ID or "device registration" in s.resource.lower()


def _is_broker(s: SignIn) -> bool:
    return s.app_id == BROKER_APP_ID or "authentication broker" in s.app.lower()


def _fmt(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC") if t else "?"


def _ev_signin(s: SignIn, what: str) -> dict:
    return {"time": s.time.isoformat() if s.time else None, "what": what, "user": s.upn, "ip": s.ip,
            "app": s.app or s.app_id, "resource": s.resource or s.resource_id, "ua": s.user_agent[:160],
            "error": s.error, "source": s.source}


def verdict(score: int) -> str:
    return "likely" if score >= 70 else "suspicious" if score >= 40 else "review" if score >= 20 else "clean"


VERDICT_LABEL = {"likely": "Likely rogue", "suspicious": "Suspicious", "review": "Worth a look", "clean": "Looks normal", "allowed": "Allowlisted"}


def merge_devices(ds: Dataset) -> list[Device]:
    """Devices from the device export, enriched with (or added from) device registration audit events."""
    devs: dict[str, Device] = {}
    by_name: dict[str, list[Device]] = defaultdict(list)
    for d in ds.devices:
        k = (d.tenant + "|" + d.key)
        if k in devs:
            continue
        devs[k] = d
        by_name[(d.tenant + "|" + d.name).lower()].append(d)
    for a in ds.audits:
        if a.activity.lower() not in REGISTER_ACTIVITIES or not (a.device_name or a.device_id):
            continue
        match = None
        if a.device_id:
            match = devs.get(a.tenant + "|" + a.device_id.lower())
            if not match:
                match = next((d for d in devs.values() if d.tenant == a.tenant and d.object_id.lower() == a.device_id.lower()), None)
        if not match and a.device_name:
            cands = by_name.get((a.tenant + "|" + a.device_name).lower(), [])
            match = cands[0] if len(cands) == 1 else None
        if match:
            match.users = sorted(set(match.users) | set(a.users))
            if not match.os_version and a.os_version:
                match.os_version = a.os_version
            if not match.registered and a.time:
                match.registered = a.time
            continue
        d = Device(name=a.device_name or a.device_id, device_id=a.device_id, os_version=a.os_version,
                   os="Windows" if a.os_version.startswith("10.0") else "", trust="joined" if "azuread" in a.trust.lower()
                   or "joined" in a.trust.lower() else ("registered" if "workplace" in a.trust.lower() else "unknown"),
                   registered=a.time, users=a.users, tenant=a.tenant, source=a.source, from_audit_only=True)
        devs[a.tenant + "|" + d.key] = d
        by_name[(a.tenant + "|" + d.name).lower()].append(d)
    return list(devs.values())


class Analyzer:
    def __init__(self, ds: Dataset, allow: dict | None = None):
        self.ds = ds
        self.allow = allow or {}
        self.devices = merge_devices(ds)
        self.by_user: dict[str, list[SignIn]] = defaultdict(list)
        self.by_device: dict[str, list[SignIn]] = defaultdict(list)
        for s in ds.signins:
            if s.upn:
                self.by_user[s.tenant + "|" + s.upn].append(s)
            if s.device_id:
                self.by_device[s.tenant + "|" + s.device_id].append(s)
        for v in list(self.by_user.values()) + list(self.by_device.values()):
            v.sort(key=lambda s: (s.time is None, s.time))
        self.reg_audits: dict[str, list[Audit]] = defaultdict(list)
        for a in ds.audits:
            if a.activity.lower() in REGISTER_ACTIVITIES:
                for key in {a.device_id.lower(), a.device_name.lower()} - {""}:
                    self.reg_audits[a.tenant + "|" + key].append(a)
        self.have = {"devices": bool(ds.devices), "audits": bool(ds.audits), "signins": bool(ds.signins),
                     "hwid": any(d.physical_ids is not None for d in ds.devices),
                     "noninteractive": any(s.interactive is False or s.user_agent.lower().startswith(("python", "node"))
                                           for s in ds.signins)}
        name_tenants: dict[str, set] = defaultdict(set)
        for d in self.devices:
            name_tenants[d.name.upper()].add(d.tenant or "-")
        self.name_tenants = name_tenants
        self.win_by_user: dict[str, list] = defaultdict(list)
        for o in self.devices:
            if o.registered and ("windows" in o.os.lower() or o.os_version.startswith("10.0")):
                for u in o.people:
                    self.win_by_user[o.tenant + "|" + u].append(o)

    # ------------------------------------------------------------ per device
    def score_device(self, d: Device) -> dict:
        ind: list[Indicator] = []
        windows = "windows" in d.os.lower() or d.os_version.startswith("10.0")
        if d.os_version == ROADTOOLS_BUILD:
            ind.append(Indicator("BUILD-ROADTOOLS", 45, "Reports the ROADtools default Windows build",
                                 f"OS version {d.os_version} is the build hard-coded in ROADtools, an open-source Entra "
                                 "toolkit; every device in the November 2026 campaign reported it. It's a Windows 10 2004 "
                                 "build Microsoft stopped supporting in 2021, so real devices rarely report it."))
        elif d.os_version in OTHER_REPORTED_BUILDS:
            ind.append(Indicator("BUILD-REPORTED", 15, "Reports a build seen on rogue devices",
                                 f"OS version {d.os_version} was among the builds reported on rogue devices in related activity."))
        for rx, w, title in NAME_RULES:
            if rx.match(d.name):
                ind.append(Indicator("NAME-PATTERN", w, title, f"Device name '{d.name}'."))
                break
        if d.name.upper() in KNOWN_IOC_NAMES:
            ind.append(Indicator("NAME-IOC", 15, "Exact device name published as an indicator",
                                 f"'{d.name}' was seen in 24 organisations in the campaign."))
        if d.has_hwid is False and windows:
            ind.append(Indicator("NO-HWID", 20 if d.trust == "joined" else 10, "No hardware identifier",
                                 "The device's physical IDs contain no [HWID] entry. Real Windows machines that join "
                                 "Entra almost always register one; tools that register devices from a script don't."))
        elif d.has_hwid is None and d.has_make_model_cols and windows and d.trust == "joined" and not d.manufacturer and not d.model:
            ind.append(Indicator("NO-MAKE-MODEL", 10, "No manufacturer or model",
                                 "The export shows no manufacturer or model for this Entra-joined Windows device."))
        if windows and d.trust == "joined" and d.managed is False and d.compliant is not True and ind:
            ind.append(Indicator("UNMANAGED", 5, "Entra joined but not managed",
                                 "Joined straight to Entra with no MDM or compliance state - typical of a device "
                                 "registered from outside your normal enrolment."))
        if len(self.name_tenants.get(d.name.upper(), ())) > 1 and (d.name.upper().startswith("MH-") or ind):
            ind.append(Indicator("NAME-MULTI-TENANT", 15, "Same device name in several of your tenants",
                                 f"'{d.name}' appears in {len(self.name_tenants[d.name.upper()])} tenants you scanned. "
                                 "Attackers reused device names across victims."))
        # ---- sign-in correlation around the registration
        timeline: list[dict] = []
        reg_ips: set = set()
        for a in self.reg_audits.get(d.tenant + "|" + d.device_id.lower(), []) + \
                (self.reg_audits.get(d.tenant + "|" + d.name.lower(), []) if not d.device_id else []):
            timeline.append({"time": a.time.isoformat() if a.time else None, "what": f"Audit: {a.activity}",
                             "user": ", ".join(a.users), "ip": a.ip, "app": a.actor, "resource": d.name,
                             "ua": a.user_agent[:160], "error": a.result, "source": a.source})
            if a.ip:
                reg_ips.add(a.ip)
        ref = d.registered
        people = d.people
        dc_hits, drs_hits, broker_hits, scripted = [], [], [], []
        for u in people:
            for s in self.by_user.get(d.tenant + "|" + u, []):
                if not s.time or not ref:
                    continue
                if s.device_code and near(s.time, ref, timedelta(minutes=90), timedelta(minutes=10)):
                    dc_hits.append(s)
                if _is_drs(s) and near(s.time, ref, timedelta(minutes=45), timedelta(minutes=10)):
                    drs_hits.append(s)
                if _is_broker(s) and s.error == "50199" and near(s.time, ref, timedelta(minutes=90), timedelta(minutes=10)):
                    broker_hits.append(s)
                if s.user_agent and SCRIPTED_UA.search(s.user_agent) and near(s.time, ref, timedelta(hours=3), timedelta(days=14)):
                    scripted.append(s)
        dc_ips = {s.ip for s in dc_hits if s.ip}
        drs_ips = {s.ip for s in drs_hits if s.ip} | reg_ips
        new_ip = sorted(drs_ips - dc_ips) if dc_ips else []
        if dc_hits and new_ip:
            ind.append(Indicator("DC-THEN-REGISTER-NEW-IP", 40, "Registered from a new IP minutes after a device-code sign-in",
                                 f"{dc_hits[0].upn} completed a device-code sign-in from {', '.join(sorted(dc_ips))} at "
                                 f"{_fmt(dc_hits[0].time)}; the device was registered from {', '.join(new_ip)}. That hand-off "
                                 "is the core of the device-code phishing playbook: the victim approves the code, a script "
                                 "elsewhere redeems it.", [_ev_signin(s, "device-code sign-in") for s in dc_hits[:4]]
                                 + [_ev_signin(s, "Device Registration Service") for s in drs_hits[:4]]))
        elif dc_hits:
            ind.append(Indicator("DC-NEAR-REGISTER", 25, "Device-code sign-in just before this device was registered",
                                 f"{dc_hits[0].upn} used a device-code sign-in at {_fmt(dc_hits[0].time)}, shortly before the "
                                 "registration. Few legitimate Windows joins start with a device code.",
                                 [_ev_signin(s, "device-code sign-in") for s in dc_hits[:6]]))
        if broker_hits and (drs_hits or reg_ips):
            ind.append(Indicator("BROKER-50199", 20, "Authentication Broker interrupt (50199) before the registration",
                                 "Microsoft Authentication Broker sign-ins with error 50199 shortly before a Device "
                                 "Registration Service redemption match the published pattern.",
                                 [_ev_signin(s, "Broker 50199") for s in broker_hits[:4]]))
        if scripted:
            uas = sorted({s.user_agent[:60] for s in scripted})
            ind.append(Indicator("SCRIPTED-UA", 25, "Scripted client used this account around the registration",
                                 f"Sign-ins with {', '.join(uas[:3])} - a script, not a person in a browser.",
                                 [_ev_signin(s, "scripted sign-in") for s in scripted[:6]]))
        if reg_ips and people:
            usual = Counter(s.ip for u in people for s in self.by_user.get(d.tenant + "|" + u, []) if s.ip and s not in drs_hits)
            if sum(usual.values()) >= 5 and not (reg_ips & set(usual)):
                ind.append(Indicator("REG-IP-UNSEEN", 10, "Registered from an address this user never otherwise used",
                                     f"Registration from {', '.join(sorted(reg_ips))}; none of the user's other "
                                     f"{sum(usual.values())} sign-ins came from it."))
        if people and windows and ref:
            seen: set = set()
            same = []
            for u in people:
                for o in self.win_by_user.get(d.tenant + "|" + u, []):
                    if o is not d and id(o) not in seen and abs((o.registered - ref).total_seconds()) < 86400:
                        seen.add(id(o))
                        same.append(o)
            if same and ind:
                ind.append(Indicator("BURST", 10, "Several Windows devices registered for the same user within a day",
                                     "Also: " + ", ".join(o.name for o in same[:4])))
        # reducer: looks like a properly enrolled corporate machine
        if d.has_hwid and d.managed and d.compliant and ind:
            ind.append(Indicator("CORPORATE", -25, "Has a hardware ID and is managed and compliant",
                                 "That's what an enrolled corporate device looks like, so the other signals count for less."))
        # ---- what the device did afterwards
        activity = self.by_device.get(d.tenant + "|" + d.device_id.lower(), []) if d.device_id else []
        res = Counter((s.resource or s.app or "?") for s in activity)
        touched = [r for r in res if any(k in r.lower() for k in INTERESTING_RESOURCES)]
        for s in dc_hits:
            timeline.append(_ev_signin(s, "Device-code sign-in (user approved a code)"))
        for s in broker_hits:
            timeline.append(_ev_signin(s, "Authentication Broker interrupt 50199"))
        for s in drs_hits:
            timeline.append(_ev_signin(s, "Token for Device Registration Service"))
        if d.registered:
            timeline.append({"time": d.registered.isoformat(), "what": f"Device registered ({d.trust})", "user": ", ".join(people),
                             "ip": "", "app": "", "resource": d.name, "ua": "", "error": "", "source": d.source})
        for s in scripted[:5]:
            timeline.append(_ev_signin(s, "Scripted sign-in"))
        for s in activity[:12]:
            timeline.append(_ev_signin(s, "Sign-in from this device"))
        timeline.sort(key=lambda e: e["time"] or "")
        score = max(0, min(100, sum(i.weight for i in ind)))
        allowed, by_id = self._allowed(d)
        v = verdict(score)
        if allowed and (by_id or v != "likely"):
            v = "allowed"
        elif allowed:
            # a name is attacker-chosen: an allowlisted *name* never silences a likely-rogue device
            allowed = "name is on your allowlist, but the device ID isn't and it looks rogue - check it"
        return {
            "key": d.tenant + "|" + d.key, "name": d.name, "object_id": d.object_id, "device_id": d.device_id,
            "os": d.os, "os_version": d.os_version, "trust": d.trust, "tenant": d.tenant,
            "registered": d.registered.isoformat() if d.registered else None,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            "people": people, "managed": d.managed, "compliant": d.compliant, "mdm": d.mdm,
            "manufacturer": d.manufacturer, "model": d.model, "has_hwid": d.has_hwid,
            "from_audit_only": d.from_audit_only, "source": d.source, "enabled": d.enabled,
            "score": score, "verdict": v, "allowed_reason": allowed,
            "indicators": [i.as_dict() for i in sorted(ind, key=lambda i: -i.weight)],
            "timeline": timeline[:60], "activity": {"signins": len(activity), "resources": res.most_common(12),
                                                    "touched": touched,
                                                    "ips": sorted({s.ip for s in activity if s.ip})[:12],
                                                    "first": activity[0].time.isoformat() if activity and activity[0].time else None,
                                                    "last": activity[-1].time.isoformat() if activity and activity[-1].time else None},
        }

    def _allowed(self, d: Device) -> tuple[str, bool]:
        a = self.allow.get("devices", {})
        for k in (d.device_id, d.object_id):
            if k and k.lower() in a:
                return a[k.lower()] or "on your allowlist", True
        if d.name and d.name.lower() in a:
            return a[d.name.lower()] or "on your allowlist", False
        return "", False

    # ------------------------------------------------------------ users without a device record
    def orphan_registrations(self, known_users: set) -> list[dict]:
        out = []
        for key, sis in self.by_user.items():
            tenant, upn = key.split("|", 1)
            dcs = [s for s in sis if s.device_code and s.time]
            if not dcs:
                continue
            drs = [s for s in sis if _is_drs(s) and s.time]
            for dc in dcs:
                follow = [s for s in drs if timedelta(0) <= (s.time - dc.time) <= timedelta(minutes=45) and s.ip and s.ip != dc.ip]
                if follow:
                    out.append({"tenant": tenant, "user": upn, "time": dc.time.isoformat(),
                                "detail": f"Device-code sign-in from {dc.ip} at {_fmt(dc.time)}, then a Device "
                                          f"Registration Service token from {follow[0].ip} at {_fmt(follow[0].time)}.",
                                "in_device_list": upn in known_users,
                                "evidence": [_ev_signin(dc, "device-code sign-in")] + [_ev_signin(s, "Device Registration Service") for s in follow[:3]]})
                    break
        return out

    # ------------------------------------------------------------ run
    def run(self) -> dict:
        devs = [self.score_device(d) for d in self.devices]
        order = {"likely": 0, "suspicious": 1, "review": 2, "allowed": 3, "clean": 4}
        devs.sort(key=lambda x: (order[x["verdict"]], -x["score"], x["registered"] or ""))
        flagged_users = {u for d in devs if d["verdict"] in ("likely", "suspicious") for u in d["people"]}
        orphans = [o for o in self.orphan_registrations(flagged_users) if o["user"] not in flagged_users]
        users = self.user_stories(devs, orphans)
        dc_users = sorted({s.upn for s in self.ds.signins if s.device_code and s.upn})
        dc_apps = Counter(s.app or s.app_id for s in self.ds.signins if s.device_code)
        scripted = Counter(s.user_agent[:80] for s in self.ds.signins if s.user_agent and SCRIPTED_UA.search(s.user_agent))
        reg_days = Counter(d["registered"][:10] for d in devs if d["registered"] and
                           ("windows" in d["os"].lower() or d["os_version"].startswith("10.0")))
        return {"devices": devs, "users": users, "orphans": orphans,
                "tenant_signals": {"device_code_users": dc_users[:500], "device_code_user_count": len(dc_users),
                                   "device_code_apps": dc_apps.most_common(10),
                                   "scripted_user_agents": scripted.most_common(10),
                                   "windows_registrations_by_day": sorted(reg_days.items())},
                "coverage": self.coverage()}

    def user_stories(self, devs: list[dict], orphans: list[dict]) -> list[dict]:
        by: dict[str, dict] = {}
        for d in devs:
            if d["verdict"] not in ("likely", "suspicious", "review"):
                continue
            for u in d["people"] or ["(no user recorded)"]:
                k = d["tenant"] + "|" + u
                e = by.setdefault(k, {"user": u, "tenant": d["tenant"], "devices": [], "worst": "clean", "score": 0,
                                      "device_code_signins": 0, "scripted_signins": 0, "orphan": None})
                e["devices"].append({"name": d["name"], "verdict": d["verdict"], "score": d["score"], "key": d["key"]})
                if d["score"] > e["score"]:
                    e["score"], e["worst"] = d["score"], d["verdict"]
        for o in orphans:
            k = o["tenant"] + "|" + o["user"]
            e = by.setdefault(k, {"user": o["user"], "tenant": o["tenant"], "devices": [], "worst": "suspicious",
                                  "score": 45, "device_code_signins": 0, "scripted_signins": 0, "orphan": None})
            e["orphan"] = o
            if e["score"] < 45:
                e["score"], e["worst"] = 45, "suspicious"
        for k, e in by.items():
            sis = self.by_user.get(k, [])
            e["device_code_signins"] = sum(1 for s in sis if s.device_code)
            e["scripted_signins"] = sum(1 for s in sis if s.user_agent and SCRIPTED_UA.search(s.user_agent))
            e["ips"] = [ip for ip, _ in Counter(s.ip for s in sis if s.ip).most_common(8)]
        return sorted(by.values(), key=lambda e: -e["score"])

    def coverage(self) -> list[dict]:
        h = self.have
        rows = [
            ("Device names and builds", h["devices"] or h["audits"], "Device list or audit log"),
            ("Hardware identifiers", h["hwid"], "Device export with physicalIds (use Export-UnplugData.ps1; the portal CSV leaves them out)"),
            ("Device-code -> registration hand-off", h["signins"], "Sign-in logs, interactive and non-interactive"),
            ("Scripted clients (python-requests, node)", h["signins"] and h["noninteractive"], "Non-interactive sign-in logs"),
            ("Registration IP and audit trail", h["audits"], "Audit logs (Register device / Add device)"),
            ("What rogue devices accessed afterwards", h["signins"], "Sign-in logs (device ID on each sign-in)"),
        ]
        return [{"check": c, "ran": bool(ok), "needs": need} for c, ok, need in rows]
