import copy
import re

from unplug import remediate


def test_order_and_dry_run_default(demo_report):
    ps = demo_report["remediation"]["powershell"]
    assert "param([switch]$Execute" in ps
    assert "if (-not $Execute)" in ps and "return $false" in ps
    first_dev = ps.index("Unplug-Device 'https://graph.microsoft.com/v1.0/devices/")
    first_user = ps.index("Reset-User '")
    assert first_dev < first_user
    assert "dan.kim@northwind.example" in ps  # orphan account gets sessions revoked
    assert "NW-LEGACY-0417" not in ps.split("#>", 1)[1]  # 'worth a look' isn't remediated
    assert ps.count("\r\n") > 20 and "\n" not in ps.replace("\r\n", "")


def test_read_only_scopes_in_dry_run(demo_report):
    ps = demo_report["remediation"]["powershell"]
    assert "if ($Execute) { $scopes += @('Device.ReadWrite.All','User.RevokeSessions.All') }" in ps
    assert "Is that the tenant these findings came from?" in ps


def _hostile_findings(demo_report):
    f = {"devices": copy.deepcopy(demo_report["devices"]), "orphans": []}
    d = next(x for x in f["devices"] if x["verdict"] == "likely")
    d["name"] = "evil'; Remove-Item C:\\ -Recurse; '$(Stop-Computer)`n\u2019x\r\n#> boom"
    d["people"] = ["ok@x.example", "bad'user$(calc)@x.example", "x@y.z;rm -rf"]
    d["object_id"] = "not-a-guid'); Remove-Item"
    d["device_id"] = "11111111-2222-3333-4444-555555555555"
    return f


def test_hostile_names_are_inert(demo_report):
    ps = remediate.powershell(_hostile_findings(demo_report))
    body = ps.split("#>", 1)[1]
    for line in body.split("\r\n"):
        if "evil" in line and not line.lstrip().startswith("#"):
            # every string carrying the name is a single-quoted literal with quotes doubled
            lits = re.findall(r"'(?:[^']|'')*'", line)
            assert any("evil" in x for x in lits), line
            assert "\u2019" not in line
            outside = re.sub(r"'(?:[^']|'')*'", "", line)
            assert "Remove-Item" not in outside and "$(" not in outside, line
    assert "devices(deviceId=''11111111-2222-3333-4444-555555555555'')" in ps  # bad object id -> falls back to deviceId
    assert "calc" not in body.replace("#", "") or "Reset-User 'bad" not in body
    assert "Reset-User 'x@y.z;rm" not in body


def test_kql_has_core_queries():
    k = remediate.kql()
    assert "10.0.19041.928" in k and "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9" in k and "AADNonInteractiveUserSignInLogs" in k


def test_prevent_steps():
    assert remediate.PREVENT[0]["title"].startswith("Block device code flow")
