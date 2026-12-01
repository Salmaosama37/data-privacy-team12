"""User store: password hashes (scrypt via Werkzeug), TOTP secrets, lockout
state. The whole file is encrypted at rest (instance/users.json.enc) because
TOTP secrets are shared secrets that must not leak."""
import os
import secrets
import string
import threading
import time

from werkzeug.security import check_password_hash, generate_password_hash

from . import totp
from .rbac import ROLES

MAX_FAILS = 5
LOCK_SECONDS = 300
MIN_PASSWORD = 12


def random_password(n=16):
    alphabet = string.ascii_letters + string.digits + "!@#$%*-_"
    return "".join(secrets.choice(alphabet) for _ in range(n))


def password_problem(pw):
    if len(pw) < MIN_PASSWORD:
        return "Password must be at least %d characters." % MIN_PASSWORD
    kinds = [any(c.islower() for c in pw), any(c.isupper() for c in pw),
             any(c.isdigit() for c in pw)]
    if not all(kinds):
        return "Password needs lower-case, upper-case and digits."
    return None


class UserStore:
    def __init__(self, crypto, path):
        self.crypto, self.path = crypto, path
        self.lock = threading.Lock()

    def _load(self):
        return self.crypto.read_json(self.path, {})

    def _save(self, users):
        self.crypto.write_json(self.path, users)

    def exists(self):
        return os.path.exists(self.path)

    # ------------------------------------------------------------ admin
    def bootstrap(self):
        """First run: one account per role with a random password that is
        printed ONCE. Returns {username: password} or {} if already set up."""
        if self.exists():
            return {}
        creds = {}
        users = {}
        for role in ROLES:
            pw = random_password()
            creds[role] = pw
            users[role] = self._new_record(role, pw)
        self._save(users)
        return creds

    @staticmethod
    def _new_record(role, pw):
        return {"role": role, "pw": generate_password_hash(pw),
                "totp": totp.new_secret(), "mfa_enrolled": False,
                "disabled": False, "fails": 0, "locked_until": 0,
                "last_counter": -1, "session_version": 1,
                "must_change_password": False, "created": int(time.time())}

    def create(self, username, role):
        if role not in ROLES:
            raise ValueError("unknown role")
        if not username.isidentifier() or len(username) > 32:
            raise ValueError("username must be letters/digits/_ (max 32)")
        with self.lock:
            users = self._load()
            if username in users:
                raise ValueError("user exists")
            pw = random_password()
            users[username] = self._new_record(role, pw)
            users[username]["must_change_password"] = True
            self._save(users)
        return pw

    def update(self, username, **changes):
        with self.lock:
            users = self._load()
            if username not in users:
                raise KeyError(username)
            users[username].update(changes)
            self._save(users)
            return users[username]

    def get(self, username):
        return self._load().get(username)

    def list(self):
        return [{"username": u, "role": r["role"], "mfa_enrolled": r["mfa_enrolled"],
                 "disabled": r["disabled"], "locked": r["locked_until"] > time.time(),
                 "must_change_password": r.get("must_change_password", False)}
                for u, r in sorted(self._load().items())]

    def set_password(self, username, new_pw):
        u = self.get(username)
        self.update(username, pw=generate_password_hash(new_pw),
                    must_change_password=False,
                    session_version=u["session_version"] + 1)

    def reset_mfa(self, username):
        u = self.get(username)
        self.update(username, totp=totp.new_secret(), mfa_enrolled=False,
                    last_counter=-1, session_version=u["session_version"] + 1)

    def set_disabled(self, username, disabled):
        u = self.get(username)
        self.update(username, disabled=disabled, session_version=u["session_version"] + 1)

    # ------------------------------------------------------------ login
    def check_password(self, username, pw):
        """Returns (ok, reason). Same message for unknown user and wrong
        password so usernames cannot be enumerated."""
        with self.lock:
            users = self._load()
            u = users.get(username)
            if u is None:
                check_password_hash(generate_password_hash("x"), pw or "")  # similar timing
                return False, "invalid"
            if u["disabled"]:
                return False, "disabled"
            if u["locked_until"] > time.time():
                return False, "locked"
            if check_password_hash(u["pw"], pw or ""):
                u["fails"] = 0
                self._save(users)
                return True, "ok"
            u["fails"] += 1
            reason = "invalid"
            if u["fails"] >= MAX_FAILS:
                u["locked_until"] = time.time() + LOCK_SECONDS
                u["fails"] = 0
                reason = "locked_now"
            self._save(users)
            return False, reason

    def check_totp(self, username, code):
        with self.lock:
            users = self._load()
            u = users[username]
            c = totp.verify(u["totp"], code, u["last_counter"])
            if c is None:
                u["fails"] += 1
                if u["fails"] >= MAX_FAILS:
                    u["locked_until"] = time.time() + LOCK_SECONDS
                    u["fails"] = 0
                self._save(users)
                return False
            u["last_counter"] = c
            u["mfa_enrolled"] = True
            u["fails"] = 0
            self._save(users)
            return True
