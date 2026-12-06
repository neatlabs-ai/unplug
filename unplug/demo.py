"""A synthetic Entra tenant ('Northwind', northwind.example) exported in the same shapes the real
admin center and Microsoft Graph produce. Everything is invented: example domains, documentation
IP ranges (RFC 5737), random IDs. The rogue devices use the device names and builds published for
the November 2026 campaign, so you can see exactly what UNPLUG flags and why."""
from __future__ import annotations

import csv
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

DOMAIN = "northwind.example"
OFFICE = "198.51.100.23"
VPN = "198.51.100.77"
ATTACKER_DC = "203.0.113.50"
ATTACKER_PROXY = "192.0.2.144"
BROKER = "29d9ed98-a469-4536-ade2-f981bc1d605e"
DRS = "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"
EXO = "00000002-0000-0ff1-ce00-000000000000"
SPO = "00000003-0000-0ff1-ce00-000000000000"
OFFICE_APP = "d3590ed6-52b3-4102-aeff-aad2292ab01c"
TEAMS_APP = "1fec8e78-bce4-4aaf-ab1b-5451cc387264"
AZCLI = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _portal(t: datetime) -> str:
    """The admin center's 'M/D/YYYY, h:mm:ss AM' format (built by hand: %-m isn't portable to Windows)."""
    h = t.hour % 12 or 12
    return f"{t.month}/{t.day}/{t.year}, {h}:{t.minute:02d}:{t.second:02d} {'AM' if t.hour < 12 else 'PM'}"


def generate(out: Path, seed: int = 7, now: datetime | None = None) -> dict:
    rnd = random.Random(seed)
    now = now or datetime(2026, 12, 4, 15, 0, tzinfo=timezone.utc)
    out.mkdir(parents=True, exist_ok=True)
    users = ["alice.ng", "bob.ortiz", "carol.diaz", "dan.kim", "erin.shaw", "frank.li", "greg.hall", "rooms.boardroom"] + \
            [f"user{i:02d}" for i in range(1, 31)]
    upn = {u: f"{u}@{DOMAIN}" for u in users}
    devices, audits, signins = [], [], []

    def gid():
        return str(uuid.UUID(int=rnd.getrandbits(128)))

    def device(name, os_, ver, trust, reg, owner, hwid=True, managed=True, compliant=True, make="Dell Inc.", model="Latitude 7450"):
        d = {"id": gid(), "deviceId": gid(), "displayName": name, "operatingSystem": os_, "operatingSystemVersion": ver,
             "trustType": trust, "registrationDateTime": _iso(reg),
             "approximateLastSignInDateTime": _iso(min(now, reg + timedelta(days=rnd.randint(0, 20)))),
             "isManaged": managed, "isCompliant": compliant, "accountEnabled": True,
             "manufacturer": make if hwid else None, "model": model if hwid else None,
             "physicalIds": ([f"[HWID]:h:{rnd.getrandbits(64)}", f"[USER-HWID]:{gid()}:{rnd.getrandbits(64)}", f"[GID]:g:{rnd.getrandbits(60)}"]
                             if hwid else [f"[USER-GID]:{gid()}:{rnd.getrandbits(60)}", f"[GID]:g:{rnd.getrandbits(60)}"]),
             "profileType": "RegisteredDevice", "mdmAppId": "0000000a-0000-0000-c000-000000000000" if managed else None,
             "registeredOwners": [{"userPrincipalName": upn[owner]}]}
        devices.append(d)
        return d

    def signin(t, u, app, app_id, ip, resource="", resource_id="", protocol="none", err=0, ua=CHROME_UA,
               interactive=True, device_id="", transfer="none"):
        signins.append({"createdDateTime": _iso(t), "userPrincipalName": upn[u], "appDisplayName": app, "appId": app_id,
                        "resourceDisplayName": resource, "resourceId": resource_id, "ipAddress": ip,
                        "authenticationProtocol": protocol, "originalTransferMethod": transfer,
                        "status": {"errorCode": err}, "userAgent": ua, "isInteractive": interactive,
                        "deviceDetail": {"deviceId": device_id, "operatingSystem": "Windows10"},
                        "correlationId": gid(), "location": {"city": "Columbus" if ip.startswith("198.51") else "Unknown"}})

    def audit(t, activity, actor, ip, dev_name, dev_id, ver, trust="AzureAd", ua=""):
        audits.append({"Date (UTC)": _portal(t), "CorrelationId": gid(), "Service": "Device Registration Service",
                       "Category": "Device", "Activity": activity, "Result": "success",
                       "ActorType": "User", "ActorUserPrincipalName": upn[actor], "IPAddress": ip,
                       "Target1Type": "Device", "Target1DisplayName": dev_name, "Target1ObjectId": dev_id,
                       "Target1ModifiedProperty1Name": "DeviceOSVersion", "Target1ModifiedProperty1NewValue": f'"{ver}"',
                       "Target1ModifiedProperty2Name": "DeviceTrustType", "Target1ModifiedProperty2NewValue": f'"{trust}"',
                       "AdditionalDetail1Key": "Device Id", "AdditionalDetail1Value": dev_id,
                       "AdditionalDetail2Key": "User-Agent", "AdditionalDetail2Value": ua})

    # ---------------- normal estate
    for i, u in enumerate(users[8:]):
        reg = now - timedelta(days=rnd.randint(40, 700))
        if i % 5 == 4:
            device(f"{u.upper()}-IPHONE", "iOS", "19.1", "Workplace", reg, u, hwid=False, make=None, model=None)
        elif i % 7 == 6:
            device(f"{u.upper()}-MBP", "MacMDM", "16.1", "Workplace", reg, u, hwid=False, managed=True)
        else:
            device(f"NW-{rnd.randint(10000, 99999)}", "Windows", f"10.0.26100.{rnd.choice([2314, 2605, 3194])}", "AzureAd", reg, u)
        for _ in range(rnd.randint(6, 14)):
            t = now - timedelta(days=rnd.randint(0, 28), minutes=rnd.randint(0, 900))
            signin(t, u, rnd.choice(["Microsoft Teams", "Office 365 Exchange Online", "OfficeHome"]), OFFICE_APP,
                   rnd.choice([OFFICE, VPN]), resource="Office 365 Exchange Online", resource_id=EXO)
    for u in ("alice.ng", "bob.ortiz", "carol.diaz", "dan.kim", "frank.li", "greg.hall"):
        reg = now - timedelta(days=rnd.randint(200, 600))
        device(f"NW-{rnd.randint(10000, 99999)}", "Windows", "10.0.26100.2605", "AzureAd", reg, u)
        for _ in range(8):
            t = now - timedelta(days=rnd.randint(0, 28), minutes=rnd.randint(0, 900))
            signin(t, u, "Microsoft Teams", TEAMS_APP, OFFICE, resource="Microsoft Teams Services")

    # ---------------- 1. alice: the full playbook
    t0 = datetime(2026, 11, 3, 14, 2, tzinfo=timezone.utc)
    signin(t0, "alice.ng", "Microsoft Authentication Broker", BROKER, OFFICE, resource="Microsoft Graph",
           protocol="deviceCode", transfer="deviceCodeFlow")
    signin(t0 + timedelta(minutes=1), "alice.ng", "Microsoft Authentication Broker", BROKER, ATTACKER_DC,
           resource="Microsoft Graph", err=50199, ua="python-requests/2.32.5", interactive=False)
    rogue1 = device("MH-51FB898341CEA47A", "Windows", "10.0.19041.928", "AzureAd", t0 + timedelta(minutes=4), "alice.ng",
                    hwid=False, managed=False, compliant=False)
    signin(t0 + timedelta(minutes=3), "alice.ng", "Microsoft Authentication Broker", BROKER, ATTACKER_DC,
           resource="Device Registration Service", resource_id=DRS, ua="python-requests/2.32.5", interactive=False)
    audit(t0 + timedelta(minutes=4), "Register device", "alice.ng", ATTACKER_DC, rogue1["displayName"], rogue1["deviceId"],
          "10.0.19041.928", ua="python-requests/2.32.5")
    audit(t0 + timedelta(minutes=4, seconds=2), "Add registered owner to device", "alice.ng", ATTACKER_DC,
          rogue1["displayName"], rogue1["deviceId"], "10.0.19041.928")
    for k, (res, rid) in enumerate([("Office 365 Exchange Online", EXO), ("Office 365 SharePoint Online", SPO),
                                    ("Office 365 SharePoint Online", SPO), ("Microsoft Graph", "")] * 3):
        signin(t0 + timedelta(hours=1 + k * 7), "alice.ng", "Microsoft Authentication Broker", BROKER,
               rnd.choice([ATTACKER_DC, ATTACKER_PROXY]), resource=res, resource_id=rid, ua="python-requests/2.32.5",
               interactive=False, device_id=rogue1["deviceId"])
    # alice reset her password on Nov 5 - the device kept working (that's the point)

    # ---------------- 2. bob: device-code + rogue device, no DRS logs exported
    t1 = datetime(2026, 11, 9, 9, 41, tzinfo=timezone.utc)
    signin(t1, "bob.ortiz", "Microsoft Office", OFFICE_APP, VPN, resource="Microsoft Graph", protocol="deviceCode",
           transfer="deviceCodeFlow")
    device("MH-3C0FFEE0BADC0DE1", "Windows", "10.0.19041.928", "AzureAd", t1 + timedelta(minutes=6), "bob.ortiz",
           hwid=False, managed=False, compliant=False)

    # ---------------- 3. carol: GraphSpy device, only in the audit log
    t2 = datetime(2026, 11, 17, 22, 15, tzinfo=timezone.utc)
    signin(t2 - timedelta(minutes=9), "carol.diaz", "Microsoft Authentication Broker", BROKER, OFFICE,
           resource="Microsoft Graph", protocol="deviceCode", transfer="deviceCodeFlow")
    audit(t2, "Register device", "carol.diaz", ATTACKER_PROXY, "GraphSpy-Device", gid(), "10.0.19045.0", ua="node")
    signin(t2 + timedelta(minutes=20), "carol.diaz", "Microsoft Authentication Broker", BROKER, ATTACKER_PROXY,
           resource="Office 365 Exchange Online", resource_id=EXO, ua="node", interactive=False)

    # ---------------- 4. dan: device-code -> DRS from a new IP, but no device record anywhere
    t3 = datetime(2026, 11, 24, 16, 30, tzinfo=timezone.utc)
    signin(t3, "dan.kim", "Microsoft Authentication Broker", BROKER, OFFICE, resource="Microsoft Graph",
           protocol="deviceCode", transfer="deviceCodeFlow")
    signin(t3 + timedelta(minutes=2), "dan.kim", "Microsoft Authentication Broker", BROKER, ATTACKER_DC,
           resource="Device Registration Service", resource_id=DRS, ua="python-requests/2.32.5", interactive=False)

    # ---------------- 5-8. look-alikes that should NOT be called rogue
    old = device("NW-LEGACY-0417", "Windows", "10.0.19041.928", "AzureAd", now - timedelta(days=900), "erin.shaw")
    for _ in range(6):
        signin(now - timedelta(days=rnd.randint(0, 20)), "erin.shaw", "Microsoft Teams", TEAMS_APP, OFFICE,
               device_id=old["deviceId"])
    for d in range(0, 28, 2):  # Teams Room console signs in with device code all the time
        signin(now - timedelta(days=d, hours=3), "rooms.boardroom", "Microsoft Teams Rooms", TEAMS_APP, OFFICE,
               protocol="deviceCode", transfer="deviceCodeFlow")
    signin(now - timedelta(days=6), "frank.li", "Microsoft Azure CLI", AZCLI, VPN, resource="Windows Azure Service Management API",
           protocol="deviceCode", transfer="deviceCodeFlow", ua="python-requests/2.31.0 azsdk-python")
    device("GREG-HOME-PC", "Windows", "10.0.26100.1742", "Workplace", now - timedelta(days=30), "greg.hall",
           hwid=False, managed=False, compliant=None, make=None, model=None)

    rnd.shuffle(signins)
    files = {"devices": out / "devices.json", "audit": out / "AuditLogs_2026-12-04.csv",
             "signins_interactive": out / "InteractiveSignIns_2026-12-04.json",
             "signins_noninteractive": out / "NonInteractiveSignIns_2026-12-04.json"}
    files["devices"].write_text(json.dumps({"value": devices}, indent=1), encoding="utf-8")
    with files["audit"].open("w", newline="", encoding="utf-8-sig") as fh:
        cols = sorted({k for a in audits for k in a}, key=lambda k: list(audits[0]).index(k) if k in audits[0] else 99)
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(audits)
    inter = [s for s in signins if s["isInteractive"]]
    non = [s for s in signins if not s["isInteractive"]]
    files["signins_interactive"].write_text(json.dumps({"value": inter}), encoding="utf-8")
    files["signins_noninteractive"].write_text(json.dumps({"value": non}), encoding="utf-8")
    return files
