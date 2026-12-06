import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from unplug import demo, detect, ingest, report  # noqa: E402


@pytest.fixture(scope="session")
def demo_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    demo.generate(d)
    return d


@pytest.fixture(scope="session")
def demo_report(demo_dir):
    ds = ingest.read_paths([demo_dir])
    return report.build(ds, detect.Analyzer(ds).run(), title="Demo")


def by_name(rep, name):
    return next(d for d in rep["devices"] if d["name"] == name)
