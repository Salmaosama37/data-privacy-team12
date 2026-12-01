"""Freeze test (Jomana) and rate limiting test (Jomana)."""
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ---------------------------------------------------------------- freeze
# Exact results of the attack on the synthetic test data (seed 1).
# If one of these changes, the attack or the pipeline changed. If that was
# on purpose, re-run, record the new numbers here and say why in the PR.
FROZEN_SYNTHETIC = {
    (1, 1): {"reid_rate": 47.0333, "expected_reid": 61.1673},
    (5, 1): {"reid_rate": 0.0, "expected_reid": 2.6734},
    (5, 2): {"reid_rate": 0.0, "expected_reid": 1.7163},
}


@pytest.mark.parametrize("k,l", list(FROZEN_SYNTHETIC))
def test_attack_is_frozen_synthetic(exp, k, l):
    r = exp.evaluate(k, l)
    for key, value in FROZEN_SYNTHETIC[(k, l)].items():
        assert r[key] == pytest.approx(value, abs=1e-4), key


# The same check on the REAL UCI Adult data, seed 42. It only runs on a
# laptop that has the dataset (CI has none, so there it is skipped).
FROZEN_REAL = {(1, 1): (12.64, 22.32), (5, 1): (0.0, 1.29), (5, 2): (0.0, 0.48)}


def _real_data_available():
    data = os.path.join(ROOT, "data")
    if os.path.exists(os.path.join(data, "adult.data")):
        return True
    return (os.path.exists(os.path.join(data, "adult.data.enc"))
            and os.path.exists(os.path.join(ROOT, "instance", "master.key")))


@pytest.mark.skipif(not _real_data_available(), reason="real UCI Adult data not on this machine")
def test_attack_is_frozen_real_data():
    from _common import experiment
    e = experiment("adult", 42)
    for (k, l), (exact, expected) in FROZEN_REAL.items():
        r = e.evaluate(k, l)
        assert r["reid_rate"] == pytest.approx(exact, abs=0.005)
        assert r["expected_reid"] == pytest.approx(expected, abs=0.005)


# ---------------------------------------------------------- rate limiting
def test_ip_rate_limit_blocks_password_spraying(data_dir, tmp_path):
    from app import create_app
    app = create_app(data_dir=data_dir, instance_dir=str(tmp_path), tls=False)
    c = app.test_client()
    spray = {"REMOTE_ADDR": "10.0.0.9"}            # the attacker's computer
    for i in range(10):                              # 10 usernames, 1 try each
        r = c.post("/auth/login", json={"username": "user%d" % i, "password": "Summer2026!"},
                   environ_base=spray)
        assert r.status_code == 401
    # now even the right password is refused from that IP ...
    good = {"username": "analyst", "password": app.config["BOOTSTRAP_CREDS"]["analyst"]}
    r = c.post("/auth/login", json=good, environ_base=spray)
    assert r.status_code == 429 and "Retry-After" in r.headers
    # ... but another computer can still sign in
    r = c.post("/auth/login", json=good, environ_base={"REMOTE_ADDR": "10.0.0.20"})
    assert r.status_code == 200
    actions = [e["action"] for e in app.extensions["plab"]["audit"].tail(50)]
    assert "security.rate_limited" in actions
