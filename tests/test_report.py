import json

from unplug import report


def test_summary(demo_report):
    s = demo_report["summary"]
    assert s["likely"] == 3 and s["orphans"] == 1 and s["users_affected"] == 4
    assert demo_report["next_steps"][0]["title"].startswith("Pull the rogue devices")


def test_share_safe_removes_victim_data(demo_report):
    safe = report.share_safe(demo_report)
    blob = json.dumps(safe)
    for bad in ("northwind", "alice", "198.51.100.23", "198.51.100.77", "NW-LEGACY-0417",
                "d7d0912a-6f82-4b44-b72c-e12955c7f81d"):
        assert bad not in blob, bad
    assert "203.0.113.50" in blob  # attacker address kept
    assert "MH-51FB898341CEA47A" in blob and "10.0.19041.928" in blob and "python-requests/2.32.5" in blob
    assert safe["meta"]["classification"] == "TLP:GREEN" and safe["meta"]["redacted"]
    assert "Invoke-MgGraphRequest" not in safe["remediation"]["powershell"]
    assert safe["summary"] == demo_report["summary"]


def test_share_safe_does_not_mutate(demo_report):
    before = json.dumps(demo_report, sort_keys=True, default=str)
    report.share_safe(demo_report)
    assert json.dumps(demo_report, sort_keys=True, default=str) == before


def test_multi_tenant_share_safe(tmp_path, demo_dir):
    import shutil

    from unplug import detect, ingest
    for t in ("acme-corp", "globex"):
        shutil.copytree(demo_dir, tmp_path / t)
    ds = ingest.read_paths([tmp_path / "acme-corp", tmp_path / "globex"])
    rep = report.build(ds, detect.Analyzer(ds).run())
    assert set(rep["remediation"]["powershell_by_tenant"]) == {"acme-corp", "globex"}
    multi = [d for d in rep["devices"] if any(i["id"] == "NAME-MULTI-TENANT" for i in d["indicators"])]
    assert multi
    blob = json.dumps(report.share_safe(rep))
    assert "acme-corp" not in blob and "globex" not in blob
