import json

from unplug import cli


def test_hunt_writes_reports_and_fail_on(tmp_path, demo_dir):
    out = tmp_path / "out"
    rc = cli.main(["hunt", str(demo_dir), "-o", str(out), "--formats", "html,json,ps1", "--share-safe", "--fail-on", "likely", "-q"])
    assert rc == 3
    names = sorted(p.name for p in out.iterdir())
    assert any(n.endswith("-full.html") for n in names) and any(n.endswith("-share-safe.json") for n in names)
    assert "unplug-remediate.ps1" in names
    safe = json.loads(next(out.glob("*-share-safe.json")).read_text())
    assert "alice" not in json.dumps(safe)


def test_bare_path_and_never(tmp_path, demo_dir):
    assert cli.main([str(demo_dir), "-o", str(tmp_path), "--formats", "json", "-q"]) == 0


def test_glob_and_per_tenant(tmp_path, demo_dir):
    import shutil
    for t in ("acme", "globex"):
        shutil.copytree(demo_dir, tmp_path / "customers" / t)
    out = tmp_path / "r"
    assert cli.main(["hunt", str(tmp_path / "customers" / "*"), "--per-tenant", "-o", str(out), "--formats", "json", "-q"]) == 0
    assert (out / "acme").is_dir() and (out / "globex").is_dir()


def test_allowlist_file(tmp_path, demo_dir):
    a = tmp_path / "allow.txt"
    a.write_text("NW-LEGACY-0417  # Erin's laptop\n\n# comment only\n")
    cli.main(["hunt", str(demo_dir), "--allow", str(a), "-o", str(tmp_path / "o"), "--formats", "json", "-q"])
    data = json.loads(next((tmp_path / "o").glob("*.json")).read_text())
    assert next(d for d in data["devices"] if d["name"] == "NW-LEGACY-0417")["verdict"] == "allowed"


def test_export_script_and_kql(tmp_path, capsys):
    assert cli.main(["export-script", "-o", str(tmp_path / "e.ps1")]) == 0
    text = (tmp_path / "e.ps1").read_text(encoding="utf-8-sig")
    assert "Connect-MgGraph" in text and "-Method DELETE" not in text and "Invoke-MgGraphRequest -Method POST" not in text
    assert cli.main(["kql"]) == 0
    assert "AuditLogs" in capsys.readouterr().out
