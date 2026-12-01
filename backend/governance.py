"""Release management and incident response (the contingency plan, built
into the system instead of only written in the report).

Release lifecycle:   published -> superseded | withdrawn
Incident lifecycle:  open -> contained -> assessed -> notified -> strengthened -> closed
"""
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone

# Release policy: a release may only be published if ALL hold.
POLICY = {"min_k": 5, "min_l": 2, "max_exact_reid_pct": 0.0, "max_expected_reid_pct": 1.0}

NOTIFY_PARTIES = {
    "dpo": "Data Protection Officer",
    "data_owner": "Data owner / agency management",
    "regulator": "Regulator (e.g. Egypt Personal Data Protection Center)",
    "affected": "Affected individuals",
    "recipients": "Everyone who downloaded the release (request deletion)",
}
NOTIFY_HOURS = 72


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def policy_check(metrics):
    problems = []
    if metrics["k"] < POLICY["min_k"]:
        problems.append("k must be at least %d" % POLICY["min_k"])
    if metrics["l"] < POLICY["min_l"]:
        problems.append("l must be at least %d" % POLICY["min_l"])
    if metrics["reid_rate"] > POLICY["max_exact_reid_pct"]:
        problems.append("exact re-identification must be 0%")
    if metrics["expected_reid"] > POLICY["max_expected_reid_pct"]:
        problems.append("expected re-identification must be <= %.1f%%"
                        % POLICY["max_expected_reid_pct"])
    return problems


def suggest_stronger(params):
    """Contingency step 'strengthen': raise k, add l-diversity, add t-closeness."""
    t = params.get("t")
    return {"k": max(params["k"] * 2, 10), "l": max(params["l"], 2),
            "t": 0.3 if t is None else round(max(t - 0.1, 0.1), 2),
            "max_suppress": params.get("max_suppress", 5.0)}


class Governance:
    def __init__(self, crypto, instance_dir):
        self.crypto = crypto
        self.dir = os.path.join(instance_dir, "releases")
        os.makedirs(self.dir, exist_ok=True)
        self.rel_path = os.path.join(instance_dir, "releases.json.enc")
        self.inc_path = os.path.join(instance_dir, "incidents.json.enc")
        self.lock = threading.Lock()

    # ----------------------------------------------------------- releases
    def releases(self):
        return self.crypto.read_json(self.rel_path, [])

    def get_release(self, rid):
        return next((r for r in self.releases() if r["id"] == rid), None)

    def publish(self, csv_bytes, params, metrics, user, dataset, seed, incident_id=None):
        rid = "REL-" + uuid.uuid4().hex[:8]
        self.crypto.write_encrypted(os.path.join(self.dir, rid + ".csv.enc"), csv_bytes)
        with self.lock:
            rels = self.releases()
            for r in rels:
                if r["status"] == "published" and r["dataset"] == dataset:
                    r["status"] = "superseded"
                    r["history"].append({"ts": now(), "status": "superseded", "by": user,
                                         "reason": "replaced by " + rid})
            rels.append({"id": rid, "dataset": dataset, "seed": seed, "params": params,
                         "metrics": metrics, "status": "published", "created_by": user,
                         "created_at": now(), "incident_id": incident_id, "downloads": 0,
                         "history": [{"ts": now(), "status": "published", "by": user}]})
            self.crypto.write_json(self.rel_path, rels)
        return rid

    def withdraw(self, rid, user, reason):
        with self.lock:
            rels = self.releases()
            r = next((x for x in rels if x["id"] == rid), None)
            if r is None:
                raise KeyError(rid)
            if r["status"] != "withdrawn":
                r["status"] = "withdrawn"
                r["history"].append({"ts": now(), "status": "withdrawn", "by": user,
                                     "reason": reason})
                self.crypto.write_json(self.rel_path, rels)
            return r

    def read_release_file(self, rid, user):
        with self.lock:
            rels = self.releases()
            r = next((x for x in rels if x["id"] == rid), None)
            if r is None:
                raise KeyError(rid)
            if r["status"] != "published":
                return r, None
            r["downloads"] += 1
            r.setdefault("downloaded_by", [])
            if user not in r["downloaded_by"]:
                r["downloaded_by"].append(user)   # needed to ask recipients to delete copies
            self.crypto.write_json(self.rel_path, rels)
        return r, self.crypto.read_encrypted(os.path.join(self.dir, rid + ".csv.enc"))

    # ---------------------------------------------------------- incidents
    def incidents(self):
        return self.crypto.read_json(self.inc_path, [])

    def _save_incident(self, inc):
        incs = self.incidents()
        incs = [inc if i["id"] == inc["id"] else i for i in incs]
        if not any(i["id"] == inc["id"] for i in incs):
            incs.append(inc)
        self.crypto.write_json(self.inc_path, incs)

    def get_incident(self, iid):
        return next((i for i in self.incidents() if i["id"] == iid), None)

    def open_incident(self, release_id, description, severity, user):
        """Step 1 CONTAIN happens immediately: the release is withdrawn."""
        rel = self.withdraw(release_id, user, "incident: " + description[:80])
        opened = datetime.now(timezone.utc)
        iid = "INC-" + uuid.uuid4().hex[:6]
        inc = {"id": iid, "release_id": release_id, "description": description,
               "severity": severity, "status": "contained", "opened_by": user,
               "opened_at": opened.isoformat(timespec="seconds"),
               "notify_deadline": (opened + timedelta(hours=NOTIFY_HOURS)).isoformat(timespec="seconds"),
               "recipients": rel.get("downloaded_by", []),
               "assessment": None, "notifications": {}, "new_release_id": None,
               "lessons": None,
               "timeline": [{"ts": now(), "by": user, "step": "reported",
                             "detail": description},
                            {"ts": now(), "by": user, "step": "contained",
                             "detail": "release %s withdrawn; downloads now return 410" % release_id}]}
        with self.lock:
            self._save_incident(inc)
        return inc

    def add_step(self, iid, user, step, detail, **fields):
        with self.lock:
            inc = self.get_incident(iid)
            if inc is None:
                raise KeyError(iid)
            if inc["status"] == "closed":
                raise ValueError("incident is closed")
            inc.update(fields)
            inc["timeline"].append({"ts": now(), "by": user, "step": step, "detail": detail})
            self._save_incident(inc)
            return inc
