import json

from unplug import ingest


def _write(p, text, enc="utf-8"):
    p.write_bytes(text.encode(enc))
    return p


def test_portal_devices_csv(tmp_path):
    f = _write(tmp_path / "exportDevice_2026-12-4.csv",
               "deviceId,displayName,accountEnabled,operatingSystem,operatingSystemVersion,joinType (trustType),"
               "registeredOwners,userNames,mdmDisplayName,isCompliant,isManaged,registrationTime,approximateLastSignInDateTime\n"
               "11111111-2222-3333-4444-555555555555,MH-0123456789ABCDEF,True,Windows,10.0.19041.928,"
               "Microsoft Entra joined,a@x.example,a@x.example,,False,False,11/3/2026 2:06:00 PM,11/4/2026 9:00:00 AM\n",
               "utf-8-sig")
    ds = ingest.read_file(f)
    assert ds.files[0]["kind"] == "devices"
    d = ds.devices[0]
    assert d.name == "MH-0123456789ABCDEF" and d.os_version == "10.0.19041.928"
    assert d.trust == "joined" and d.managed is False and d.registered.day == 3
    assert "a@x.example" in d.people
    assert d.physical_ids is None  # portal CSV has no hardware IDs: unknown, not "missing"


def test_graph_devices_json_with_hwid(tmp_path):
    rows = {"value": [{"id": "aaaaaaaa-0000-0000-0000-000000000001", "deviceId": "bbbbbbbb-0000-0000-0000-000000000001",
                       "displayName": "LAPTOP-1", "operatingSystem": "Windows", "operatingSystemVersion": "10.0.26100.2314",
                       "trustType": "AzureAd", "physicalIds": ["[HWID]:h:600001234", "[USER-GID]:x"],
                       "registrationDateTime": "2026-01-02T03:04:05Z", "isManaged": True, "isCompliant": True}]}
    ds = ingest.read_file(_write(tmp_path / "d.json", json.dumps(rows)))
    d = ds.devices[0]
    assert d.has_hwid and d.trust == "joined" and d.compliant is True


def test_sentinel_signins_nested_json_strings(tmp_path):
    f = _write(tmp_path / "signins.csv",
               "TimeGenerated [UTC],UserPrincipalName,AppDisplayName,AppId,ResourceDisplayName,ResourceIdentity,IPAddress,"
               "AuthenticationProtocol,UserAgent,DeviceDetail,Status\n"
               '"12/1/2026, 4:30:00.000 PM",dan@x.example,Microsoft Authentication Broker,29d9ed98-a469-4536-ade2-f981bc1d605e,'
               'Device Registration Service,01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9,203.0.113.9,none,python-requests/2.32.5,'
               '"{""deviceId"":"""",""operatingSystem"":""Windows10""}","{""errorCode"":0}"\n')
    ds = ingest.read_file(f)
    assert ds.files[0]["kind"] == "signins", ds.files
    s = ds.signins[0]
    assert s.upn == "dan@x.example" and s.ip == "203.0.113.9" and s.time.hour == 16
    assert s.resource_id == "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"


def test_portal_signin_csv_and_device_code(tmp_path):
    f = _write(tmp_path / "InteractiveSignIns.csv",
               "Date (UTC),Request ID,User agent,Username,Application,Application ID,Resource,IP address,Status,"
               "Sign-in error code,Authentication Protocol\n"
               "2026-11-03T14:02:00Z,r1,Mozilla/5.0,a@x.example,Microsoft Office,d3590ed6-52b3-4102-aeff-aad2292ab01c,"
               "Microsoft Graph,198.51.100.1,Success,0,Device Code\n")
    s = ingest.read_file(f).signins[0]
    assert s.device_code and s.ok


def test_utf16_csv(tmp_path):
    f = _write(tmp_path / "devices.csv",
               "\ufeffdisplayName\toperatingSystemVersion\ttrustType\nPC1\t10.0.19041.928\tAzureAd\n", "utf-16")
    ds = ingest.read_file(f)
    assert ds.devices and ds.devices[0].name == "PC1"


def test_jsonl_and_junk(tmp_path):
    _write(tmp_path / "a.jsonl", '{"displayName":"X","operatingSystemVersion":"10.0.1","trustType":"Workplace"}\n')
    _write(tmp_path / "b.csv", "foo,bar\n1,2\n")
    (tmp_path / "c.json").write_bytes(b"\x00\x01\x02 not json")
    _write(tmp_path / "d.json", "")
    ds = ingest.read_paths([tmp_path])
    assert len(ds.devices) == 1 and ds.devices[0].trust == "registered"
    kinds = {f["file"].split("/")[-1]: f["kind"] for f in ds.files}
    assert kinds["b.csv"] == "unknown" and kinds["d.json"] == "empty"
    assert kinds["c.json"] in ("error", "unknown")


def test_deeply_nested_and_huge_cell(tmp_path):
    deep = {"a": 1}
    for _ in range(300):
        deep = {"x": deep}
    big = "A" * (ingest.MAX_CELL + 10)
    _write(tmp_path / "x.json", json.dumps({"value": [{"displayName": big, "operatingSystemVersion": "1", "trustType": "AzureAd",
                                                      "extra": deep}]}))
    ds = ingest.read_paths([tmp_path])
    assert len(ds.devices) <= 1  # no crash, no recursion error


def test_zip_slip_blocked(tmp_path, demo_dir):
    import zipfile
    z = tmp_path / "x.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.write(demo_dir / "devices.json", "devices.json")
        zf.writestr("../../../escape.csv", "a,b\n1,2\n")
        zf.writestr("/abs/escape2.csv", "a,b\n1,2\n")
    ds = ingest.read_paths([z])
    assert ds.devices
    assert not (tmp_path.parent / "escape.csv").exists()


def test_multi_folder_is_multi_tenant(tmp_path, demo_dir):
    import shutil
    for t in ("acme", "globex"):
        shutil.copytree(demo_dir, tmp_path / t)
    ds = ingest.read_paths([tmp_path / "acme", tmp_path / "globex"])
    assert sorted(ds.tenants) == ["acme", "globex"]
    assert {d.tenant for d in ds.devices} == {"acme", "globex"}
