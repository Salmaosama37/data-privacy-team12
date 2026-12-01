"""Tamper-evident audit log.

Every event is one JSON line. Each line stores the HMAC of
(previous line's mac + this event), keyed with a key derived from the master
key. Editing, deleting or reordering any past line breaks every mac after it,
and without the key an attacker cannot recompute valid macs.
"""
import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path, key):
        self.path = path
        self.key = key
        self.lock = threading.Lock()
        self._last = self._read_last_mac()

    def _mac(self, prev, event):
        body = json.dumps(event, sort_keys=True, separators=(",", ":"))
        return hmac.new(self.key, (prev + body).encode(), hashlib.sha256).hexdigest()

    def _read_last_mac(self):
        if not os.path.exists(self.path):
            return GENESIS
        last = GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["mac"]
        return last

    def log(self, action, user=None, role=None, outcome="ok", detail=None, ip=None):
        event = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "user": user, "role": role, "action": action,
                 "outcome": outcome, "detail": detail or {}, "ip": ip}
        with self.lock:
            event["prev"] = self._last
            event["mac"] = self._mac(self._last, {k: v for k, v in event.items() if k != "mac"})
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
            self._last = event["mac"]
        return event

    def tail(self, n=200, action_prefix=None):
        if not os.path.exists(self.path):
            return []
        with open(self.path, encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh if x.strip()]
        if action_prefix:
            rows = [r for r in rows if r["action"].startswith(action_prefix)]
        return rows[-n:][::-1]

    def verify(self):
        """Recompute the chain. Returns (ok, number of lines, first bad line)."""
        if not os.path.exists(self.path):
            return {"ok": True, "lines": 0, "first_bad_line": None}
        prev, n = GENESIS, 0
        with open(self.path, encoding="utf-8") as fh:
            for n, line in enumerate((x for x in fh if x.strip()), start=1):
                try:
                    ev = json.loads(line)
                except ValueError:
                    return {"ok": False, "lines": n, "first_bad_line": n}
                mac = ev.pop("mac", "")
                if ev.get("prev") != prev or not hmac.compare_digest(self._mac(prev, ev), mac):
                    return {"ok": False, "lines": n, "first_bad_line": n}
                prev = mac
        return {"ok": True, "lines": n, "first_bad_line": None}
