import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "backend"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
os.environ["PLAB_NO_AUTOAPP"] = "1"      # do not build the module-level app on import

from make_sample_data import adult, bank   # noqa: E402


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    adult(str(d), n=6000)
    bank(str(d), n=4000)
    return str(d)


@pytest.fixture(scope="session")
def exp(data_dir):
    from core.engine import Experiment
    e = Experiment(data_dir)
    e.prepare("adult", seed=1)
    return e
