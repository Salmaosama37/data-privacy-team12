"""Security controls: TOTP, encryption, audit chain, login, MFA, RBAC,
CSRF, lockout, release policy and the incident workflow."""
import json
import os

import pytest

from security import totp
from security.audit import AuditLog
from security.crypto_store import CryptoError, CryptoStore


# ------------------------------------------------------------ primitives
def test_totp_rfc6238_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # "12345678901234567890"
    assert totp.code_at(secret, 1) == "287082"         # RFC 6238, T = 59 s
    assert totp.verify(secret, "287082", t=59) == 1
    assert totp.verify(secret, "287082", last_counter=1, t=59) is None   # replay


def test_encryption_roundtrip_and_tamper(tmp_path):
    c = CryptoStore(str(tmp_path))
    p = str(tmp_path / "x.csv.enc")
    c.write_encrypted(p, b"secret,data")
    assert b"secret" not in open(p, "rb").read()
    assert c.read_encrypted(p) == b"secret,data"
    blob = bytearray(open(p, "rb").read())
    blob[-1] ^= 1
    open(p, "wb").write(bytes(blob))
    with pytest.raises(CryptoError):
        c.read_encrypted(p)


def test_audit_chain_detects_tampering(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"), b"k" * 32)
    for i in range(5):
        log.log("test.event", user="u%d" % i)
    assert log.verify()["ok"]
    lines = open(log.path).read().splitlines()
    ev = json.loads(lines[2])
    ev["user"] = "attacker"
    lines[2] = json.dumps(ev, sort_keys=True)
    open(log.path, "w").write("\n".join(lines) + "\n")
    res = log.verify()
    assert not res["ok"] and res["first_bad_line"] == 3


# ------------------------------------------------------------ web app
@pytest.fixture(scope="module")
def app(data_dir, tmp_path_factory):
    from app import create_app
    a = create_app(data_dir=data_dir, instance_dir=str(tmp_path_factory.mktemp("inst")), tls=False)
    a.config["TESTING"] = True
    return a


def login(app, user):
    c = app.test_client()
    r = c.post("/auth/login", json={"username": user, "password": app.config["BOOTSTRAP_CREDS"][user]})
    assert r.status_code == 200
    j = r.get_json()
    secret = j.get("secret") or app.extensions["plab"]["users"].get(user)["totp"]
    # tests log in many times within one 30 s window; reset the replay guard
    app.extensions["plab"]["users"].update(user, last_counter=-1)
    code = totp.code_at(secret, totp.now_counter())
    r = c.post("/auth/mfa", json={"code": code})
    assert r.status_code == 200, r.get_json()
    return c, {"X-CSRF-Token": r.get_json()["csrf"]}


def test_secrets_encrypted_at_rest(app):
    inst = app.extensions["plab"]["crypto"].instance_dir
    raw = open(os.path.join(inst, "users.json.enc"), "rb").read()
    assert raw.startswith(b"PLAB1") and b"steward" not in raw


def test_api_requires_login(app):
    assert app.test_client().post("/api/evaluate", json={}).status_code in (401, 403)


def test_wrong_mfa_code_rejected(app):
    c = app.test_client()
    c.post("/auth/login", json={"username": "researcher",
                                "password": app.config["BOOTSTRAP_CREDS"]["researcher"]})
    assert c.post("/auth/mfa", json={"code": "000000"}).status_code == 401
    assert c.get("/auth/me").status_code == 401


def test_csrf_required(app):
    c, h = login(app, "analyst")
    assert c.post("/api/prepare", json={"dataset": "adult"}).status_code == 403
    assert c.post("/api/prepare", json={"dataset": "adult"}, headers=h).status_code == 200


def test_rbac_enforced_on_server(app):
    c, h = login(app, "researcher")
    assert c.post("/api/evaluate", json={"k": 5}, headers=h).status_code == 403
    assert c.get("/api/admin/audit").status_code == 403
    a, ah = login(app, "analyst")
    a.post("/api/prepare", json={"dataset": "adult"}, headers=ah)
    assert a.post("/api/releases", json={"k": 10, "l": 2}, headers=ah).status_code == 403
    assert a.get("/api/admin/users").status_code == 403


def test_lockout_after_failures(app):
    c = app.test_client()
    app.extensions["plab"]["users"].create("victim", "analyst")
    for _ in range(5):
        c.post("/auth/login", json={"username": "victim", "password": "wrong"})
    r = c.post("/auth/login", json={"username": "victim", "password": "wrong"})
    assert "locked" in r.get_json()["error"].lower()


def test_security_headers(app):
    r = app.test_client().get("/")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"


def test_release_policy_and_incident_flow(app):
    s, h = login(app, "steward")
    s.post("/api/prepare", json={"dataset": "adult", "seed": 1}, headers=h)
    weak = s.post("/api/releases", json={"k": 2, "l": 1}, headers=h)
    assert weak.status_code == 422
    rid = s.post("/api/releases", json={"k": 100, "l": 2}, headers=h).get_json()["id"]
    r, rh = login(app, "researcher")
    assert r.get("/api/releases/%s/download" % rid).status_code == 200

    inc = s.post("/api/incidents", json={"release_id": rid, "severity": "high",
                                         "description": "record linked by journalist"},
                 headers=h).get_json()
    assert inc["status"] == "contained" and "researcher" in inc["recipients"]
    assert r.get("/api/releases/%s/download" % rid).status_code == 410

    iid = inc["id"]
    a = s.post("/api/incidents/%s/assess" % iid, headers=h).get_json()
    assert "full_register" in a["assessment"]
    assert s.post("/api/incidents/%s/notify" % iid, json={"parties": ["dpo", "regulator"]},
                  headers=h).status_code == 200
    new = s.post("/api/incidents/%s/strengthen" % iid, json=a["suggestion"], headers=h).get_json()
    assert new["new_release_id"]
    again = s.post("/api/incidents/%s/strengthen" % iid, json=a["suggestion"], headers=h)
    assert again.status_code == 409          # drill lesson: no duplicate re-release
    assert s.post("/api/incidents/%s/close" % iid, json={"lessons": "default k=10"},
                  headers=h).get_json()["status"] == "closed"
    assert r.get("/api/releases/%s/download" % new["new_release_id"]).status_code == 200

    audit = s.get("/api/admin/audit?n=500").get_json()
    actions = {e["action"] for e in audit}
    assert {"incident.open", "release.withdraw", "access.denied", "auth.login"} <= actions
    assert s.get("/api/admin/audit/verify").get_json()["ok"]


def test_disable_user_revokes_session(app):
    s, h = login(app, "steward")
    a, ah = login(app, "analyst")
    assert a.get("/auth/me").status_code == 200
    s.post("/api/admin/users/analyst/disable", headers=h)
    assert a.get("/auth/me").status_code == 401
    s.post("/api/admin/users/analyst/enable", headers=h)
