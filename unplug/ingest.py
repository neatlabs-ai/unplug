"""Read Entra exports into three normalized record types: devices, audit events, sign-ins.

Accepted shapes (detected automatically, any mix, any file names):
  - Entra admin center CSV downloads (Devices > Download devices; Audit logs; Sign-in logs,
    interactive and non-interactive)
  - Microsoft Graph JSON ({"value": [...]}, a bare list, or JSON lines), e.g. from the bundled
    Export-UnplugData.ps1
  - Microsoft Sentinel / Log Analytics exports of AuditLogs, SigninLogs and
    AADNonInteractiveUserSignInLogs (nested columns as JSON strings are unpacked)

Safety: files are read as plain text/JSON/CSV only. Sizes and line lengths are capped. Nothing is
executed, and nothing is sent anywhere.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_FILE = 1024 ** 3          # 1 GB per file
MAX_CELL = 256 * 1024
MAX_RECORDS = 2_000_000
csv.field_size_limit(MAX_CELL)


class IngestError(Exception):
    pass


# ------------------------------------------------------------------ time
_MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def parse_ts(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e14:
            v /= 1e6
        elif v > 1e11:
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip().strip('"')
    if not s:
        return None
    s = re.sub(r"\s+(UTC|GMT)$", "", s)
    iso = s.replace("Z", "+00:00")
    if re.match(r"^\d{4}-\d{2}-\d{2} \d", iso):
        iso = iso.replace(" ", "T", 1)
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
    try:
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y, %I:%M:%S.%f %p", "%m/%d/%Y %I:%M:%S.%f %p",
                "%m/%d/%Y, %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S.%f", "%m/%d/%Y, %H:%M:%S", "%m/%d/%Y %H:%M:%S",
                "%m/%d/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y, %H:%M:%S", "%Y/%m/%d %H:%M:%S",
                "%m/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# ------------------------------------------------------------------ keys
def norm_key(k: str) -> str:
    """'IP address' -> 'ipaddress', 'joinType (trustType)' -> 'jointypetrusttype', keep dots for nesting."""
    return re.sub(r"[^a-z0-9.]", "", str(k).lower())


def _maybe_json(v):
    if isinstance(v, str) and len(v) < MAX_CELL:
        t = v.strip()
        if (t.startswith("{") and t.endswith("}")) or (t.startswith("[") and t.endswith("]")):
            try:
                return json.loads(t)
            except ValueError:
                return v
    return v


def flatten(obj, prefix: str = "", out: dict | None = None, depth: int = 0) -> dict:
    out = {} if out is None else out
    if depth > 8:
        return out
    obj = _maybe_json(obj) if depth > 0 or isinstance(obj, str) else obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f"{prefix}{norm_key(k)}.", out, depth + 1)
    elif isinstance(obj, list):
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[prefix[:-1]] = obj  # keep simple lists whole (e.g. physicalIds)
        else:
            for i, v in enumerate(obj[:24]):
                flatten(v, f"{prefix}{i}.", out, depth + 1)
    else:
        out[prefix[:-1]] = obj
    return out


def pick(rec: dict, *cands, default=None):
    for c in cands:
        v = rec.get(c)
        if v not in (None, "", [], "null", "None"):
            return v
    return default


def as_bool(v):
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "yes", "1", "y"):
        return True
    if s in ("false", "no", "0", "n"):
        return False
    return None


def _strip_val(v) -> str:
    """Audit newValue fields look like '"10.0.19041.928"' or '["x"]'."""
    if v is None:
        return ""
    v = _maybe_json(v) if isinstance(v, str) else v
    if isinstance(v, list):
        v = v[0] if v else ""
    s = str(v).strip().strip('"').strip()
    return s


# ------------------------------------------------------------------ record types
@dataclass
class Device:
    name: str
    object_id: str = ""
    device_id: str = ""
    os: str = ""
    os_version: str = ""
    trust: str = "unknown"          # joined | registered | hybrid | unknown
    registered: datetime | None = None
    last_seen: datetime | None = None
    owners: list = field(default_factory=list)
    users: list = field(default_factory=list)
    managed: bool | None = None
    compliant: bool | None = None
    mdm: str = ""
    manufacturer: str = ""
    model: str = ""
    physical_ids: list | None = None
    has_make_model_cols: bool = False
    enabled: bool | None = None
    profile: str = ""
    tenant: str = ""
    source: str = ""
    from_audit_only: bool = False

    @property
    def has_hwid(self) -> bool | None:
        if self.physical_ids is None:
            return None
        return any(str(p).upper().startswith("[HWID]") for p in self.physical_ids)

    @property
    def people(self) -> list:
        return sorted({u.lower() for u in self.owners + self.users if u and "@" in u})

    @property
    def key(self) -> str:
        return (self.device_id or self.object_id or self.name).lower()


@dataclass
class Audit:
    time: datetime | None
    activity: str
    result: str = ""
    actor: str = ""
    ip: str = ""
    device_name: str = ""
    device_id: str = ""
    os_version: str = ""
    trust: str = ""
    user_agent: str = ""
    users: list = field(default_factory=list)
    tenant: str = ""
    source: str = ""


@dataclass
class SignIn:
    time: datetime | None
    upn: str = ""
    app: str = ""
    app_id: str = ""
    resource: str = ""
    resource_id: str = ""
    ip: str = ""
    protocol: str = ""
    transfer: str = ""
    error: str = ""
    user_agent: str = ""
    device_id: str = ""
    device_name: str = ""
    os: str = ""
    client_app: str = ""
    interactive: bool | None = None
    session: str = ""
    correlation: str = ""
    location: str = ""
    tenant: str = ""
    source: str = ""

    @property
    def ok(self) -> bool:
        return self.error in ("", "0", "Success", "success")

    @property
    def device_code(self) -> bool:
        return "devicecode" in self.protocol.lower().replace(" ", "") or "devicecode" in self.transfer.lower().replace(" ", "")


def _trust(v: str) -> str:
    s = (v or "").lower().replace(" ", "")
    if not s:
        return "unknown"
    if "hybrid" in s or s == "serverad":
        return "hybrid"
    if "registered" in s or s == "workplace":
        return "registered"
    if "joined" in s or s == "azuread":
        return "joined"
    return "unknown"


def _users_from(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        out = []
        for x in v:
            out += _users_from(x)
        return out
    return [p.strip() for p in re.split(r"[;,\s]+", str(v)) if "@" in p]


# ------------------------------------------------------------------ kind detection
def kind_of(keys: set) -> str:
    k = {x.split(".")[0] for x in keys} | keys
    if k & {"activitydisplayname", "activity", "operationname"} and (
            any(x.startswith("targetresources") or x.startswith("target1") for x in keys) or "category" in k):
        return "audit"
    if k & {"authenticationprotocol", "originaltransfermethod", "appdisplayname", "applicationid", "appid",
            "resourcedisplayname", "signinerrorcode", "clientappused", "requestid", "incomingtokentype"} and \
            k & {"createddatetime", "dateutc", "date", "timegenerated", "timegeneratedutc"}:
        return "signins"
    if k & {"operatingsystemversion", "trusttype", "jointypetrusttype", "jointype", "registrationdatetime",
            "registrationtime", "physicalids"}:
        return "devices"
    return "unknown"


# ------------------------------------------------------------------ builders
def to_device(r: dict, src: str, tenant: str) -> Device:
    phys = None
    if "physicalids" in r:
        v = r.get("physicalids")
        if isinstance(v, list):
            phys = [str(x) for x in v]
        elif v in (None, ""):
            phys = []
        else:
            phys = [p for p in re.split(r"[;,]\s*(?=\[)|\s*\|\s*", str(v)) if p]
    owners = _users_from(pick(r, "registeredowners", "owners", "owner", "registeredowner"))
    owners += [str(r[k]) for k in r if re.match(r"registeredowners\.\d+\.(userprincipalname|mail)$", k) and r[k]]
    users = _users_from(pick(r, "usernames", "registeredusers", "users", "userprincipalname", "upn"))
    users += [str(r[k]) for k in r if re.match(r"registeredusers\.\d+\.(userprincipalname|mail)$", k) and r[k]]
    return Device(
        name=str(pick(r, "displayname", "devicename", "name", default="(no name)")).strip(),
        object_id=str(pick(r, "id", "objectid", default="")),
        device_id=str(pick(r, "deviceid", default="")),
        os=str(pick(r, "operatingsystem", "os", default="")),
        os_version=str(pick(r, "operatingsystemversion", "osversion", default="")).strip(),
        trust=_trust(str(pick(r, "trusttype", "jointypetrusttype", "jointype", default=""))),
        registered=parse_ts(pick(r, "registrationdatetime", "registrationtime", "registered", "createddatetime")),
        last_seen=parse_ts(pick(r, "approximatelastsignindatetime", "approximatelastsignin", "lastsignin", "lastactivity")),
        owners=owners, users=users,
        managed=as_bool(pick(r, "ismanaged", "managed")), compliant=as_bool(pick(r, "iscompliant", "compliant")),
        mdm=str(pick(r, "mdmdisplayname", "mdm", "mdmappid", default="")),
        manufacturer=str(pick(r, "manufacturer", default="")), model=str(pick(r, "model", default="")),
        physical_ids=phys, has_make_model_cols=("manufacturer" in r or "model" in r),
        enabled=as_bool(pick(r, "accountenabled", "enabled")), profile=str(pick(r, "profiletype", default="")),
        tenant=tenant or str(pick(r, "tenantid", default="")), source=src)


def to_audit(r: dict, src: str, tenant: str) -> Audit:
    kv: dict[str, str] = {}
    targets: list[dict] = []
    for i in range(24):  # Graph / Sentinel shape
        base = f"targetresources.{i}."
        if not any(k.startswith(base) for k in r):
            break
        t = {"type": str(r.get(base + "type", "")), "name": str(r.get(base + "displayname", "") or ""),
             "id": str(r.get(base + "id", "") or ""), "upn": str(r.get(base + "userprincipalname", "") or "")}
        targets.append(t)
        for j in range(40):
            mb = f"{base}modifiedproperties.{j}."
            if mb + "displayname" not in r:
                break
            kv[norm_key(r[mb + "displayname"])] = _strip_val(r.get(mb + "newvalue"))
    for i in range(1, 25):  # portal CSV shape
        base = f"target{i}"
        if base + "type" not in r and base + "displayname" not in r:
            break
        targets.append({"type": str(r.get(base + "type", "")), "name": str(r.get(base + "displayname", "") or ""),
                        "id": str(r.get(base + "objectid", "") or ""), "upn": str(r.get(base + "userprincipalname", "") or "")})
        for j in range(1, 40):
            n = r.get(f"{base}modifiedproperty{j}name")
            if n is None:
                break
            kv[norm_key(n)] = _strip_val(r.get(f"{base}modifiedproperty{j}newvalue"))
    for i in range(40):
        k = r.get(f"additionaldetails.{i}.key")
        if k is None:
            break
        kv[norm_key(k)] = _strip_val(r.get(f"additionaldetails.{i}.value"))
    for i in range(1, 40):
        k = r.get(f"additionaldetail{i}key")
        if k is None:
            break
        kv[norm_key(k)] = _strip_val(r.get(f"additionaldetail{i}value"))
    dev = next((t for t in targets if t["type"].lower() == "device"), {})
    users = [t["upn"] for t in targets if t["upn"] and "@" in t["upn"]]
    actor = str(pick(r, "initiatedby.user.userprincipalname", "actoruserprincipalname", "actorupn", default=""))
    if "@" in actor:
        users.append(actor)
    return Audit(
        time=parse_ts(pick(r, "activitydatetime", "dateutc", "date", "timegenerated", "timegeneratedutc", "createddatetime")),
        activity=str(pick(r, "activitydisplayname", "activity", "operationname", default="")),
        result=str(pick(r, "result", default="")),
        actor=actor or str(pick(r, "initiatedby.user.displayname", "actordisplayname",
                                "initiatedby.app.displayname", default="")),
        ip=str(pick(r, "initiatedby.user.ipaddress", "ipaddress", "actoripaddress", default="")),
        device_name=dev.get("name", "") or kv.get("devicename", "") or kv.get("displayname", ""),
        device_id=kv.get("deviceid", "") or dev.get("id", ""),
        os_version=kv.get("deviceosversion", "") or kv.get("operatingsystemversion", "") or kv.get("osversion", ""),
        trust=kv.get("devicetrusttype", "") or kv.get("trusttype", ""),
        user_agent=kv.get("useragent", ""),
        users=sorted({u.lower() for u in users}), tenant=tenant or str(pick(r, "tenantid", default="")), source=src)


def to_signin(r: dict, src: str, tenant: str) -> SignIn:
    upn = str(pick(r, "userprincipalname", "username", "upn", default=""))
    if "@" not in upn:
        alt = str(pick(r, "user", default=""))
        upn = alt if "@" in alt else upn
    err = pick(r, "status.errorcode", "signinerrorcode", "resulttype", "errorcode", default="")
    loc = pick(r, "location.city", "location", default="")
    if isinstance(loc, dict):
        loc = loc.get("city", "")
    return SignIn(
        time=parse_ts(pick(r, "createddatetime", "dateutc", "date", "timegenerated", "timegeneratedutc")),
        upn=upn.lower(), app=str(pick(r, "appdisplayname", "application", default="")),
        app_id=str(pick(r, "appid", "applicationid", default="")).lower(),
        resource=str(pick(r, "resourcedisplayname", "resource", default="")),
        resource_id=str(pick(r, "resourceid", "resourceidentity", default="")).lower(),
        ip=str(pick(r, "ipaddress", default="")).strip(),
        protocol=str(pick(r, "authenticationprotocol", default="")),
        transfer=str(pick(r, "originaltransfermethod", default="")),
        error=str(err).strip(), user_agent=str(pick(r, "useragent", default="")),
        device_id=str(pick(r, "devicedetail.deviceid", "deviceid", default="")).lower(),
        device_name=str(pick(r, "devicedetail.displayname", "devicename", default="")),
        os=str(pick(r, "devicedetail.operatingsystem", "operatingsystem", default="")),
        client_app=str(pick(r, "clientappused", "clientapp", default="")),
        interactive=as_bool(pick(r, "isinteractive")),
        session=str(pick(r, "sessionid", "uniquetokenidentifier", default="")),
        correlation=str(pick(r, "correlationid", default="")), location=str(loc or ""),
        tenant=tenant or str(pick(r, "tenantid", "hometenantid", "resourcetenantid", default="")), source=src)


# ------------------------------------------------------------------ files
def _sniff_encoding(head: bytes) -> str:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    sample = head[:2000]
    if sample and sample.count(b"\x00") > len(sample) // 4:
        return "utf-16-le" if sample[1:2] == b"\x00" else "utf-16-be"
    return "utf-8"


def _records(path: Path) -> tuple[list[dict], str]:
    size = path.stat().st_size
    if size > MAX_FILE:
        raise IngestError(f"{path.name} is over {MAX_FILE // 1024 ** 2} MB; split it or filter the export")
    raw = path.read_bytes()
    text = raw.decode(_sniff_encoding(raw[:4096]), errors="replace").lstrip("﻿")
    if not text.strip():
        return [], "empty"
    head = text.lstrip()[:1]
    if head in ("{", "["):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                data = data.get("value", data.get("Tables", [data]))
            if isinstance(data, list):
                return [d for d in data if isinstance(d, dict)][:MAX_RECORDS], "json"
        except ValueError:
            recs = []
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        recs.append(json.loads(line))
                    except ValueError:
                        continue
                if len(recs) >= MAX_RECORDS:
                    break
            if recs:
                return recs, "jsonl"
            raise IngestError(f"{path.name} looks like JSON but couldn't be read")
    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        delim = dialect.delimiter
    except csv.Error:
        delim = ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delim)
    if not reader.fieldnames or len(reader.fieldnames) < 2:
        raise IngestError(f"{path.name}: not a CSV/JSON export UNPLUG can read")
    out = []
    for row in reader:
        out.append({k: v for k, v in row.items() if k is not None})
        if len(out) >= MAX_RECORDS:
            break
    return out, "csv"


@dataclass
class Dataset:
    devices: list[Device] = field(default_factory=list)
    audits: list[Audit] = field(default_factory=list)
    signins: list[SignIn] = field(default_factory=list)
    files: list[dict] = field(default_factory=list)
    tenants: list[str] = field(default_factory=list)

    def extend(self, other: "Dataset"):
        self.devices += other.devices
        self.audits += other.audits
        self.signins += other.signins
        self.files += other.files
        for t in other.tenants:
            if t not in self.tenants:
                self.tenants.append(t)


def read_file(path: Path, tenant: str = "", display: str | None = None) -> Dataset:
    ds = Dataset(tenants=[tenant] if tenant else [])
    name = display or path.name
    try:
        recs, fmt = _records(path)
    except IngestError as exc:
        ds.files.append({"file": name, "kind": "error", "rows": 0, "error": str(exc), "tenant": tenant})
        return ds
    if not recs:
        ds.files.append({"file": name, "kind": "empty", "rows": 0, "format": fmt, "tenant": tenant})
        return ds
    flat = [flatten(r) for r in recs]
    keys: set = set()
    for r in flat[:50]:
        keys |= set(r)
    kind = kind_of(keys)
    if kind == "devices":
        ds.devices = [to_device(r, name, tenant) for r in flat]
    elif kind == "audit":
        ds.audits = [to_audit(r, name, tenant) for r in flat]
    elif kind == "signins":
        ds.signins = [to_signin(r, name, tenant) for r in flat]
    times = [t for t in ([d.registered for d in ds.devices] + [a.time for a in ds.audits] + [s.time for s in ds.signins]) if t]
    ds.files.append({"file": name, "kind": kind, "rows": len(flat), "format": fmt, "tenant": tenant,
                     "from": min(times).isoformat() if times else None, "to": max(times).isoformat() if times else None,
                     "note": "" if kind != "unknown" else "Didn't recognise the columns. Expected an Entra device list, audit log or sign-in log export."})
    return ds


EXTS = {".csv", ".json", ".jsonl", ".txt", ".tsv"}


MAX_ZIP_TOTAL = 4 * 1024 ** 3
MAX_ZIP_FILES = 2000


def unzip_safe(zpath: Path, dest: Path) -> list[str]:
    """Extract only data files, flattening nothing outside dest (no zip-slip), with size and count caps
    (no zip bombs). Returns notes about anything skipped."""
    import zipfile
    notes, total, count = [], 0, 0
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            parts = [x for x in re.split(r"[\\/]+", info.filename) if x not in ("", ".", "..")]
            if not parts or Path(parts[-1]).suffix.lower() not in EXTS or parts[0] == "__MACOSX":
                continue
            count += 1
            total += info.file_size
            if count > MAX_ZIP_FILES or total > MAX_ZIP_TOTAL or info.file_size > MAX_FILE:
                notes.append(f"stopped extracting {zpath.name} at {info.filename}: archive too large")
                break
            if info.compress_size and info.file_size / info.compress_size > 400:
                notes.append(f"skipped {info.filename}: suspicious compression ratio")
                continue
            target = dest.joinpath(*[re.sub(r'[<>:"|?*\x00-\x1f]', "_", x)[:120] for x in parts])
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                left = MAX_FILE
                while chunk := src.read(1 << 20):
                    left -= len(chunk)
                    if left < 0:
                        break
                    out.write(chunk)
    return notes


def _read_zip(ds: Dataset, p: Path, label: str, display: str) -> None:
    import tempfile
    with tempfile.TemporaryDirectory(prefix="unplug-zip-") as tmp:
        try:
            notes = unzip_safe(p, Path(tmp))
        except Exception as exc:  # noqa: BLE001 - bad archive: report and move on
            ds.files.append({"file": display, "kind": "error", "rows": 0, "error": f"could not open zip: {exc}", "tenant": label})
            return
        for f in sorted(Path(tmp).rglob("*")):
            if f.is_file():
                ds.extend(read_file(f, label, display=display + "/" + str(f.relative_to(tmp)).replace("\\", "/")))
        for n in notes:
            ds.files.append({"file": display, "kind": "error", "rows": 0, "error": n, "tenant": label})


def read_paths(paths: list[Path], tenant: str = "", strip_prefix: bool = False) -> Dataset:
    """Folders (and .zip files, also inside folders) are read recursively. When several folders are
    given and no tenant label is, each top-level folder or zip is treated as its own tenant (MSP mode).
    strip_prefix shows names relative to the folder itself (used for the web UI's temp folder)."""
    ds = Dataset()
    paths = [Path(p) for p in paths]
    containers = [p for p in paths if p.is_dir() or p.suffix.lower() == ".zip"]
    multi = len(containers) > 1 and not tenant
    for p in paths:
        label = tenant or (p.stem if multi and p in containers else "")
        if p.is_file() and p.suffix.lower() == ".zip":
            _read_zip(ds, p, label, p.name)
        elif p.is_dir():
            base = p if strip_prefix else p.parent
            for f in sorted(p.rglob("*")):
                if not f.is_file():
                    continue
                shown = str(f.relative_to(base)).replace("\\", "/")
                if strip_prefix:
                    shown = re.sub(r"^\d{3}-", "", shown)
                if f.suffix.lower() == ".zip":
                    _read_zip(ds, f, label, shown)
                elif f.suffix.lower() in EXTS:
                    ds.extend(read_file(f, label, display=shown))
        elif p.is_file():
            ds.extend(read_file(p, label))
        else:
            ds.files.append({"file": str(p), "kind": "error", "rows": 0, "error": "not found", "tenant": label})
    return ds


def window(ds: Dataset) -> dict:
    def rng(ts):
        ts = [t for t in ts if t]
        return (min(ts), max(ts)) if ts else (None, None)
    return {"devices": rng([d.registered for d in ds.devices]), "audits": rng([a.time for a in ds.audits]),
            "signins": rng([s.time for s in ds.signins])}


def near(a: datetime | None, b: datetime | None, before: timedelta, after: timedelta) -> bool:
    return bool(a and b and (b - before) <= a <= (b + after))
