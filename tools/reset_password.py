"""Recovery: give a user a new random password (and optionally reset MFA).
Needs the master key, so only the server operator can run it.

    python tools/reset_password.py steward [--reset-mfa]
"""
import os
import sys

from _common import config, crypto
from security.audit import AuditLog
from security.users import UserStore, random_password


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python tools/reset_password.py <username> [--reset-mfa]")
    name = sys.argv[1]
    c = crypto()
    store = UserStore(c, os.path.join(config.INSTANCE_DIR, "users.json.enc"))
    if not store.get(name):
        sys.exit("no such user")
    pw = random_password()
    store.set_password(name, pw)
    store.update(name, locked_until=0, fails=0, disabled=False)
    if "--reset-mfa" in sys.argv:
        store.reset_mfa(name)
    AuditLog(os.path.join(config.INSTANCE_DIR, "audit.log"), c.subkey("audit-log")).log(
        "users.cli_reset", user="cli", role="operator", detail={"username": name,
                                                                "mfa_reset": "--reset-mfa" in sys.argv})
    print("New password for %s: %s" % (name, pw))


if __name__ == "__main__":
    main()
