from conftest import by_name

from unplug import detect, ingest


def test_demo_verdicts(demo_report):
    assert by_name(demo_report, "MH-51FB898341CEA47A")["verdict"] == "likely"
    assert by_name(demo_report, "MH-3C0FFEE0BADC0DE1")["verdict"] == "likely"
    assert by_name(demo_report, "GraphSpy-Device")["verdict"] == "likely"
    assert by_name(demo_report, "GraphSpy-Device")["from_audit_only"]


def test_lookalikes_not_flagged_high(demo_report):
    legacy = by_name(demo_report, "NW-LEGACY-0417")  # old build but managed, compliant, has HWID
    assert legacy["verdict"] in ("review", "clean")
    assert any(i["id"] == "CORPORATE" for i in legacy["indicators"])
    for d in demo_report["devices"]:
        if d["name"].startswith(("NW-", "GREG", "ROOM")) and d["name"] != "NW-LEGACY-0417":
            assert d["verdict"] in ("clean", "review"), d["name"]


def test_orphan_found(demo_report):
    assert [o["user"] for o in demo_report["orphans"]] == ["dan.kim@northwind.example"]


def test_device_code_users_without_registration_not_flagged(demo_report):
    flagged_people = {u for d in demo_report["devices"] if d["verdict"] in ("likely", "suspicious") for u in d["people"]}
    assert "frank.li@northwind.example" not in flagged_people
    assert not any("rooms" in u for u in flagged_people)


def test_activity_after_registration(demo_report):
    a = by_name(demo_report, "MH-51FB898341CEA47A")["activity"]
    assert a["signins"] > 0 and any("Exchange" in t for t in a["touched"])


def test_coverage_all_ran(demo_report):
    assert all(c["ran"] for c in demo_report["coverage"])


def test_coverage_devices_only(demo_dir):
    ds = ingest.read_paths([demo_dir / "devices.json"])
    cov = detect.Analyzer(ds).run()["coverage"]
    assert any(not c["ran"] for c in cov)


def test_allowlist_by_id_wins(demo_dir):
    ds = ingest.read_paths([demo_dir])
    rogue = next(d for d in ds.devices if d.name == "MH-3C0FFEE0BADC0DE1")
    r = detect.Analyzer(ds, allow={"devices": {rogue.device_id.lower(): "lab test"}}).run()
    d = next(x for x in r["devices"] if x["name"] == "MH-3C0FFEE0BADC0DE1")
    assert d["verdict"] == "allowed" and d["allowed_reason"] == "lab test"


def test_allowlisted_name_never_hides_rogue(demo_dir):
    ds = ingest.read_paths([demo_dir])
    r = detect.Analyzer(ds, allow={"devices": {"mh-3c0ffee0badc0de1": "trust me"}}).run()
    d = next(x for x in r["devices"] if x["name"] == "MH-3C0FFEE0BADC0DE1")
    assert d["verdict"] == "likely" and "check it" in d["allowed_reason"]


def test_scores_bounded(demo_report):
    for d in demo_report["devices"]:
        assert 0 <= d["score"] <= 100
        assert d["verdict"] == "allowed" or d["verdict"] == detect.verdict(d["score"])


def test_empty_dataset():
    r = detect.Analyzer(ingest.Dataset()).run()
    assert r["devices"] == [] and r["orphans"] == []
