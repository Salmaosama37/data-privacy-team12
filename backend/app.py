"""Flask app: security middleware + API routes.

Security controls in this file:
  * session login with password + TOTP MFA, idle timeout, session fixation
    protection (session cleared at login), server-side revocation
    (session_version), account lockout (in users.py)
  * RBAC on every API route (security/rbac.py)
  * CSRF token on every state-changing request
  * security headers (CSP, no framing, no sniffing, HSTS under TLS)
  * audit log of every security-relevant event (security/audit.py)
  * HTTPS when a certificate exists (tools/make_cert.py)
"""
import io
import mimetypes
import os
import secrets
import sys
import time

from flask import Flask, Response, g, jsonify, render_template, request, session

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Windows can map .js to text/plain; with our nosniff header the browser then
# refuses to run app.js (the sign-in button does nothing). Force the right types.
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("text/css", ".css")

import config                                                    # noqa: E402
from core.anonymize import T_OFF                                 # noqa: E402
from core.datasets import DATASETS                               # noqa: E402
from core.engine import Experiment                               # noqa: E402
from governance import (NOTIFY_PARTIES, POLICY, Governance,      # noqa: E402
                        now, policy_check, suggest_stronger)
from security import totp                                        # noqa: E402
from security.audit import AuditLog                              # noqa: E402
from security.crypto_store import CryptoStore                    # noqa: E402
from security.ratelimit import LoginRateLimiter                   # noqa: E402
from security.rbac import PERMISSIONS, ROLES, requires           # noqa: E402
from security.users import UserStore, password_problem           # noqa: E402

CSRF_EXEMPT = {"/auth/login", "/auth/mfa"}
SWEEP_KS = [1, 2, 5, 10, 20, 50]


def create_app(data_dir=None, instance_dir=None, tls=None):
    data_dir = data_dir or config.DATA_DIR
    instance_dir = instance_dir or config.INSTANCE_DIR
    os.makedirs(instance_dir, exist_ok=True)

    app = Flask(__name__,
                template_folder=os.path.join(config.ROOT_DIR, "frontend", "templates"),
                static_folder=os.path.join(config.ROOT_DIR, "frontend", "static"))
    tls = config.tls_enabled() if tls is None else tls
    app.config.update(
        SECRET_KEY=_secret_key(instance_dir),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=tls,
        SESSION_COOKIE_NAME="plab_session",
        MAX_CONTENT_LENGTH=64 * 1024,
        TLS=tls,
    )
    if os.environ.get("BEHIND_TLS_PROXY") == "1":
        # nginx handles HTTPS in front of us: trust ITS headers for the real
        # client IP (audit log, rate limiting) and the original https scheme.
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
        app.config.update(SESSION_COOKIE_SECURE=True, TLS=True)

    crypto = CryptoStore(instance_dir)
    audit = AuditLog(os.path.join(instance_dir, "audit.log"), crypto.subkey("audit-log"))
    users = UserStore(crypto, os.path.join(instance_dir, "users.json.enc"))
    gov = Governance(crypto, instance_dir)
    exp = Experiment(data_dir, read_encrypted=crypto.read_encrypted)
    limiter = LoginRateLimiter()
    app.extensions["plab"] = dict(crypto=crypto, audit=audit, users=users, gov=gov, exp=exp,
                                  limiter=limiter)
    creds = users.bootstrap()
    app.config["BOOTSTRAP_CREDS"] = creds
    if creds:
        audit.log("system.bootstrap", detail={"accounts": list(creds)})
        print("\n" + "=" * 64)
        print(" FIRST RUN - accounts created. Passwords are shown ONCE:")
        for u, pw in creds.items():
            print("   %-11s %s" % (u, pw))
        print(" Each account sets up MFA (authenticator app) at first login.")
        print("=" * 64 + "\n", flush=True)

    # ------------------------------------------------------------ middleware
    @app.before_request
    def load_user():
        g.user = None
        ip = request.remote_addr

        def _audit(action, outcome="ok", detail=None, user=None, role=None):
            u = g.user or {}
            return audit.log(action, user=user or u.get("username"),
                             role=role or u.get("role"), outcome=outcome,
                             detail=detail, ip=ip)
        g.audit = _audit

        name = session.get("user")
        if name:
            rec = users.get(name)
            idle = time.time() - session.get("last_seen", 0)
            if (rec is None or rec["disabled"] or rec["session_version"] != session.get("ver")
                    or idle > config.SESSION_IDLE_MINUTES * 60):
                reason = "idle timeout" if rec and idle > config.SESSION_IDLE_MINUTES * 60 \
                    else "revoked"
                session.clear()
                audit.log("auth.session_end", user=name, outcome="expired",
                          detail={"reason": reason}, ip=ip)
            else:
                session["last_seen"] = time.time()
                g.user = {"username": name, "role": rec["role"],
                          "must_change_password": rec.get("must_change_password", False)}

        if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.path not in CSRF_EXEMPT:
            sent = request.headers.get("X-CSRF-Token", "")
            if not session.get("csrf") or not secrets.compare_digest(sent, session["csrf"]):
                g.audit("security.csrf_reject", outcome="denied", detail={"path": request.path})
                return jsonify(error="CSRF token missing or invalid."), 403

        if (g.user and g.user["must_change_password"] and request.path.startswith("/api/")):
            return jsonify(error="Change your password first."), 403

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.path.startswith(("/api/", "/auth/")):
            resp.headers["Cache-Control"] = "no-store"
        if app.config["TLS"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    def body():
        return request.get_json(silent=True) or {}

    def me_payload():
        u = g.user
        return {"username": u["username"], "role": u["role"],
                "permissions": sorted(PERMISSIONS[u["role"]]),
                "must_change_password": u["must_change_password"],
                "csrf": session.get("csrf"), "tls": app.config["TLS"],
                "idle_minutes": config.SESSION_IDLE_MINUTES}

    # ------------------------------------------------------------------ pages
    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/health")
    def health():
        return jsonify(status="ok", ready=exp.ready, tls=app.config["TLS"])

    # ------------------------------------------------------------------- auth
    @app.route("/auth/login", methods=["POST"])
    def login():
        b = body()
        username, pw = str(b.get("username", ""))[:64], str(b.get("password", ""))[:256]
        ip = request.remote_addr
        wait = limiter.seconds_blocked(ip)
        if wait:
            g.audit("security.rate_limited", outcome="blocked", user=username or "?",
                    detail={"retry_after": wait})
            return (jsonify(error="Too many failed sign-ins from this computer. "
                                  "Try again in %d seconds." % wait),
                    429, {"Retry-After": str(wait)})
        ok, reason = users.check_password(username, pw)
        if not ok:
            if limiter.record_failure(ip):
                g.audit("security.rate_limited", outcome="blocked_now", user=username or "?")
            g.audit("auth.login", outcome="fail", user=username or "?",
                    detail={"reason": reason})
            msg = {"locked": "Account locked for 5 minutes after repeated failures.",
                   "locked_now": "Too many failures: account locked for 5 minutes.",
                   "disabled": "Account disabled."}.get(reason, "Invalid username or password.")
            return jsonify(error=msg), 401
        limiter.record_success(ip)
        session.clear()                           # stop session fixation
        session["pending"] = username
        session["pending_ts"] = time.time()
        rec = users.get(username)
        g.audit("auth.password_ok", user=username, role=rec["role"])
        if rec["mfa_enrolled"]:
            return jsonify(next="mfa")
        return jsonify(next="mfa_setup", secret=rec["totp"],
                       otpauth_uri=totp.otpauth_uri(rec["totp"], username))

    @app.route("/auth/mfa", methods=["POST"])
    def mfa():
        name = session.get("pending")
        if not name or time.time() - session.get("pending_ts", 0) > config.MFA_PENDING_SECONDS:
            session.clear()
            return jsonify(error="Login again (MFA step expired)."), 401
        rec = users.get(name)
        if rec is None or rec["disabled"] or rec["locked_until"] > time.time():
            session.clear()
            return jsonify(error="Account locked or disabled."), 401
        if not users.check_totp(name, str(body().get("code", ""))):
            limiter.record_failure(request.remote_addr)
            g.audit("auth.mfa", outcome="fail", user=name, role=rec["role"])
            return jsonify(error="Wrong or already-used code."), 401
        session.clear()
        rec = users.get(name)
        session.update(user=name, ver=rec["session_version"], csrf=secrets.token_urlsafe(32),
                       last_seen=time.time())
        g.user = {"username": name, "role": rec["role"],
                  "must_change_password": rec.get("must_change_password", False)}
        g.audit("auth.login", detail={"mfa": True})
        return jsonify(me_payload())

    @app.route("/auth/me")
    def me():
        if not g.user:
            return jsonify(error="Not logged in."), 401
        return jsonify(me_payload())

    @app.route("/auth/logout", methods=["POST"])
    def logout():
        if g.user:
            g.audit("auth.logout")
        session.clear()
        return jsonify(ok=True)

    @app.route("/auth/password", methods=["POST"])
    def change_password():
        if not g.user:
            return jsonify(error="Login required."), 401
        b = body()
        ok, _ = users.check_password(g.user["username"], str(b.get("old", "")))
        if not ok:
            g.audit("auth.password_change", outcome="fail")
            return jsonify(error="Current password is wrong."), 400
        new = str(b.get("new", ""))
        problem = password_problem(new)
        if problem:
            return jsonify(error=problem), 400
        users.set_password(g.user["username"], new)
        g.audit("auth.password_change")
        session.clear()                           # every session must log in again
        return jsonify(ok=True, relogin=True)

    # ------------------------------------------------------------------- lab
    def params(b):
        """Validate k, l, t, max_suppress from user input."""
        def num(name, default, lo, hi, cast=float):
            try:
                v = cast(b.get(name, default))
            except (TypeError, ValueError):
                v = default
            return max(lo, min(hi, v))
        k = num("k", 1, 1, 1000, int)
        l = num("l", 1, 1, 5, int)
        t = b.get("t")
        t = T_OFF if t in (None, "", "off") else num("t", T_OFF, 0.01, 1.0)
        s = num("max_suppress", 5, 0, 20) / 100
        if exp.ready:
            l = min(l, exp.lattice.n_s)
        return k, l, t, s

    def need_ready():
        if not exp.ready:
            return jsonify(error="Prepare the data first."), 400
        return None

    @app.route("/api/datasets")
    @requires("release.view")
    def datasets():
        out = []
        for d in DATASETS.values():
            files = {f: ("encrypted" if os.path.exists(os.path.join(data_dir, f + ".enc"))
                         else "plaintext" if os.path.exists(os.path.join(data_dir, f))
                         else "missing") for f in d.files}
            out.append({"key": d.key, "title": d.title, "url": d.source_url, "files": files,
                        "available": all(files[f] != "missing" for f in d.required),
                        "qis": d.qis, "sensitive": d.sensitive})
        return jsonify(out)

    @app.route("/api/prepare", methods=["POST"])
    @requires("data.prepare")
    def prepare():
        b = body()
        ds = b.get("dataset", "adult")
        if ds not in DATASETS:
            return jsonify(error="Unknown dataset."), 400
        try:
            seed = max(0, min(10**6, int(b.get("seed", 42))))
        except (TypeError, ValueError):
            seed = 42
        try:
            res = exp.prepare(ds, seed)
        except FileNotFoundError as e:
            return jsonify(error=str(e)), 404
        if not requires_perm("data.view_internal"):
            res.pop("internal_preview", None)
        g.audit("data.prepare", detail={"dataset": ds, "seed": seed,
                                        "released_rows": res["released_rows"]})
        return jsonify(res)

    def requires_perm(p):
        return p in PERMISSIONS[g.user["role"]]

    @app.route("/api/evaluate", methods=["POST"])
    @requires("attack.run")
    def evaluate():
        err = need_ready()
        if err:
            return err
        k, l, t, s = params(body())
        res = exp.evaluate(k, l, t, s)
        g.audit("attack.run", detail={"k": k, "l": l, "t": res["t"],
                                      "reid": round(res["reid_rate"], 2),
                                      "expected": round(res["expected_reid"], 3)})
        return jsonify(res)

    @app.route("/api/sweep", methods=["POST"])
    @requires("attack.run")
    def sweep():
        err = need_ready()
        if err:
            return err
        b = body()
        _, l, t, s = params(b)
        ks = b.get("ks") or SWEEP_KS
        try:
            ks = sorted({max(1, min(1000, int(x))) for x in ks})[:12]
        except (TypeError, ValueError):
            ks = SWEEP_KS
        g.audit("attack.sweep", detail={"ks": ks, "l": l})
        return jsonify(exp.sweep(ks, l, t, s))

    @app.route("/api/candidate.csv")
    @requires("release.candidate_download")
    def candidate_csv():
        err = need_ready()
        if err:
            return err
        k, l, t, s = params(request.args.to_dict())
        df, _ = exp.release_frame(k, l, t, s)
        g.audit("release.candidate_download", detail={"k": k, "l": l})
        return Response(df.to_csv(index=False), mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=candidate_%s_k%d_l%d.csv"
                                   % (exp.spec.key, k, l)})

    # -------------------------------------------------------------- releases
    @app.route("/api/policy")
    @requires("release.view")
    def policy():
        return jsonify(policy=POLICY, notify_parties=NOTIFY_PARTIES)

    @app.route("/api/releases")
    @requires("release.view")
    def list_releases():
        rels = gov.releases()
        if not requires_perm("release.publish"):
            for r in rels:
                r.pop("downloaded_by", None)
        return jsonify(rels[::-1])

    def publish_current(k, l, t, s, incident_id=None):
        metrics = exp.evaluate(k, l, t, s)
        problems = policy_check(metrics)
        if problems:
            return None, problems
        df, _ = exp.release_frame(k, l, t, s)
        keep = ["k", "l", "t", "reid_rate", "expected_reid", "max_risk", "attribute_exposure",
                "inference_accuracy", "accuracy", "query_error", "suppression_share",
                "info_loss", "released_rows", "node_names"]
        rid = gov.publish(df.to_csv(index=False).encode(),
                          {"k": k, "l": l, "t": metrics["t"], "max_suppress": s * 100},
                          {x: metrics[x] for x in keep}, g.user["username"],
                          exp.spec.key, exp.seed, incident_id)
        return rid, None

    @app.route("/api/releases", methods=["POST"])
    @requires("release.publish")
    def publish():
        err = need_ready()
        if err:
            return err
        k, l, t, s = params(body())
        rid, problems = publish_current(k, l, t, s)
        if problems:
            g.audit("release.publish", outcome="blocked_by_policy",
                    detail={"k": k, "l": l, "problems": problems})
            return jsonify(error="Blocked by release policy: " + "; ".join(problems)), 422
        g.audit("release.publish", detail={"id": rid, "k": k, "l": l})
        return jsonify(id=rid)

    @app.route("/api/releases/<rid>/download")
    @requires("release.download")
    def download_release(rid):
        try:
            rel, data = gov.read_release_file(rid, g.user["username"])
        except KeyError:
            return jsonify(error="No such release."), 404
        if data is None:
            g.audit("release.download", outcome="refused",
                    detail={"id": rid, "status": rel["status"]})
            return jsonify(error="Release %s is %s and can no longer be downloaded."
                           % (rid, rel["status"])), 410
        g.audit("release.download", detail={"id": rid})
        return Response(data, mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=%s.csv" % rid})

    @app.route("/api/releases/<rid>/withdraw", methods=["POST"])
    @requires("release.withdraw")
    def withdraw(rid):
        reason = str(body().get("reason", "manual withdrawal"))[:300]
        try:
            gov.withdraw(rid, g.user["username"], reason)
        except KeyError:
            return jsonify(error="No such release."), 404
        g.audit("release.withdraw", detail={"id": rid, "reason": reason})
        return jsonify(ok=True)

    # ------------------------------------------------------------- incidents
    @app.route("/api/incidents")
    @requires("incident.manage")
    def list_incidents():
        return jsonify(gov.incidents()[::-1])

    @app.route("/api/incidents", methods=["POST"])
    @requires("incident.manage")
    def open_incident():
        b = body()
        rid = str(b.get("release_id", ""))
        desc = str(b.get("description", "")).strip()[:1000]
        sev = b.get("severity", "high")
        if sev not in ("low", "medium", "high", "critical") or not desc:
            return jsonify(error="Description and a valid severity are required."), 400
        if gov.get_release(rid) is None:
            return jsonify(error="No such release."), 404
        inc = gov.open_incident(rid, desc, sev, g.user["username"])
        g.audit("incident.open", detail={"id": inc["id"], "release": rid, "severity": sev})
        g.audit("release.withdraw", detail={"id": rid, "reason": "incident " + inc["id"]})
        return jsonify(inc)

    @app.route("/api/incidents/<iid>/assess", methods=["POST"])
    @requires("incident.manage")
    def assess(iid):
        """Re-run the attack on the withdrawn release, with the original
        register AND with a stronger attacker whose register covers every
        released person (= auditing what new external data could do)."""
        inc = gov.get_incident(iid)
        if inc is None:
            return jsonify(error="No such incident."), 404
        rel = gov.get_release(inc["release_id"])
        p = rel["params"]
        t = T_OFF if p["t"] is None else p["t"]
        out = {}
        for label, overlap in (("original_register", 0.8), ("full_register", 1.0)):
            e = Experiment(data_dir, read_encrypted=crypto.read_encrypted)
            e.prepare(rel["dataset"], rel["seed"], aux_overlap=overlap)
            r = e.evaluate(p["k"], p["l"], t, p["max_suppress"] / 100)
            out[label] = {x: r[x] for x in ("reid_rate", "expected_reid", "max_risk",
                                            "attribute_exposure", "inference_accuracy",
                                            "inference_baseline")}
        sugg = suggest_stronger(p)
        inc = gov.add_step(iid, g.user["username"], "assessed",
                           "attack re-run on %s; suggested k=%d l=%d t=%s"
                           % (rel["id"], sugg["k"], sugg["l"], sugg["t"]),
                           assessment=out, suggestion=sugg, status="assessed")
        g.audit("incident.assess", detail={"id": iid})
        return jsonify(inc)

    @app.route("/api/incidents/<iid>/notify", methods=["POST"])
    @requires("incident.manage")
    def notify(iid):
        b = body()
        parties = [p for p in b.get("parties", []) if p in NOTIFY_PARTIES]
        note = str(b.get("note", ""))[:500]
        if not parties:
            return jsonify(error="Pick at least one party."), 400
        inc = gov.get_incident(iid)
        if inc is None:
            return jsonify(error="No such incident."), 404
        notes = dict(inc["notifications"])
        for p in parties:
            notes[p] = {"ts": now(), "by": g.user["username"], "note": note}
        inc = gov.add_step(iid, g.user["username"], "notified",
                           "notified: " + ", ".join(NOTIFY_PARTIES[p] for p in parties),
                           notifications=notes, status="notified")
        g.audit("incident.notify", detail={"id": iid, "parties": parties})
        return jsonify(inc)

    @app.route("/api/incidents/<iid>/strengthen", methods=["POST"])
    @requires("incident.manage")
    def strengthen(iid):
        inc = gov.get_incident(iid)
        if inc is None:
            return jsonify(error="No such incident."), 404
        if inc.get("new_release_id"):          # drill lesson: one re-release per incident
            return jsonify(error="Already re-released as %s." % inc["new_release_id"]), 409
        rel = gov.get_release(inc["release_id"])
        if not exp.ready or exp.spec.key != rel["dataset"] or exp.seed != rel["seed"]:
            exp.prepare(rel["dataset"], rel["seed"])
        k, l, t, s = params(body())
        rid, problems = publish_current(k, l, t, s, incident_id=iid)
        if problems:
            return jsonify(error="Blocked by release policy: " + "; ".join(problems)), 422
        inc = gov.add_step(iid, g.user["username"], "strengthened",
                           "re-released as %s with k=%d l=%d t=%s" % (rid, k, l,
                                                                       None if t >= T_OFF else t),
                           new_release_id=rid, status="strengthened")
        g.audit("incident.strengthen", detail={"id": iid, "new_release": rid})
        g.audit("release.publish", detail={"id": rid, "k": k, "l": l, "incident": iid})
        return jsonify(inc)

    @app.route("/api/incidents/<iid>/close", methods=["POST"])
    @requires("incident.manage")
    def close(iid):
        lessons = str(body().get("lessons", "")).strip()[:2000]
        if not lessons:
            return jsonify(error="Write the lessons learned before closing."), 400
        try:
            inc = gov.add_step(iid, g.user["username"], "closed", lessons,
                               lessons=lessons, status="closed")
        except KeyError:
            return jsonify(error="No such incident."), 404
        except ValueError as e:
            return jsonify(error=str(e)), 400
        g.audit("incident.close", detail={"id": iid})
        return jsonify(inc)

    # ----------------------------------------------------------------- admin
    @app.route("/api/admin/users")
    @requires("users.manage")
    def admin_users():
        return jsonify(users=users.list(), roles=ROLES)

    @app.route("/api/admin/users", methods=["POST"])
    @requires("users.manage")
    def admin_create_user():
        b = body()
        try:
            pw = users.create(str(b.get("username", "")), str(b.get("role", "")))
        except ValueError as e:
            return jsonify(error=str(e)), 400
        g.audit("users.create", detail={"username": b.get("username"), "role": b.get("role")})
        return jsonify(username=b.get("username"), temporary_password=pw)

    @app.route("/api/admin/users/<name>/<action>", methods=["POST"])
    @requires("users.manage")
    def admin_user_action(name, action):
        if users.get(name) is None:
            return jsonify(error="No such user."), 404
        if name == g.user["username"] and action in ("disable", "reset-mfa"):
            return jsonify(error="You cannot do that to your own account."), 400
        if action == "disable":
            users.set_disabled(name, True)
        elif action == "enable":
            users.set_disabled(name, False)
            users.update(name, locked_until=0, fails=0)
        elif action == "reset-mfa":
            users.reset_mfa(name)
        else:
            return jsonify(error="Unknown action."), 400
        g.audit("users." + action, detail={"username": name})
        return jsonify(ok=True)

    @app.route("/api/admin/audit")
    @requires("audit.view")
    def admin_audit():
        try:
            n = max(1, min(1000, int(request.args.get("n", 200))))
        except ValueError:
            n = 200
        return jsonify(audit.tail(n, request.args.get("prefix") or None))

    @app.route("/api/admin/audit/verify")
    @requires("audit.view")
    def admin_audit_verify():
        res = audit.verify()
        g.audit("audit.verify", outcome="ok" if res["ok"] else "TAMPERED", detail=res)
        return jsonify(res)

    @app.errorhandler(413)
    def too_big(_):
        return jsonify(error="Request too large."), 413

    return app


def _secret_key(instance_dir):
    path = os.path.join(instance_dir, "secret_key")
    if not os.path.exists(path):
        with open(path, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path) as fh:
        return fh.read().strip()


app = create_app() if os.environ.get("PLAB_NO_AUTOAPP") != "1" else None

if __name__ == "__main__":
    ssl = (config.TLS_CERT, config.TLS_KEY) if app.config["TLS"] else None
    print(" Open %s://localhost:%d" % ("https" if ssl else "http", config.PORT), flush=True)
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=config.PORT, debug=False, ssl_context=ssl)