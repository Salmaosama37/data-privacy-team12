"""DEMO BACKUP ONLY: print the current MFA code for a user, in case nobody's
phone works during the live demo. It needs the master key (anyone who has the
key can already read everything), so it does not weaken the design, but say
so honestly if asked, and do not ship this in production.

    python tools/totp_now.py analyst
"""
import os
import sys

from _common import config, crypto
from security import totp
from security.users import UserStore


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python tools/totp_now.py <username>")
    store = UserStore(crypto(), os.path.join(config.INSTANCE_DIR, "users.json.enc"))
    u = store.get(sys.argv[1])
    if not u:
        sys.exit("no such user")
    print("Setup key :", u["totp"])
    print("Code now  :", totp.code_at(u["totp"], totp.now_counter()))


if __name__ == "__main__":
    main()
