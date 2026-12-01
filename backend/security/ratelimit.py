"""IP-based rate limiting for sign-in.

Per-account lockout (users.py) stops guessing ONE account's password, but:
  * anyone can lock a real user out by typing 5 wrong passwords, and
  * "password spraying" (one common password on many usernames) never
    reaches 5 failures on any single account.
This counts failures per IP address instead: after MAX_FAILURES failures
within WINDOW seconds, that IP is blocked for BLOCK seconds, whatever
username it tries. Users on other computers are not affected.
"""
import threading
import time
from collections import defaultdict, deque

MAX_FAILURES = 10
WINDOW = 300
BLOCK = 300


class LoginRateLimiter:
    def __init__(self, max_failures=MAX_FAILURES, window=WINDOW, block=BLOCK):
        self.max_failures, self.window, self.block = max_failures, window, block
        self.failures = defaultdict(deque)      # ip -> times of recent failures
        self.blocked_until = {}                 # ip -> unix time the block ends
        self.lock = threading.Lock()

    def seconds_blocked(self, ip):
        """0 if the IP may try, else the seconds left on its block."""
        with self.lock:
            left = self.blocked_until.get(ip, 0) - time.time()
            if left > 0:
                return int(left) + 1
            self.blocked_until.pop(ip, None)
            return 0

    def record_failure(self, ip):
        """Count one failure. Returns True if this failure starts a block."""
        now = time.time()
        with self.lock:
            q = self.failures[ip]
            q.append(now)
            while q and q[0] < now - self.window:     # forget old failures
                q.popleft()
            if len(q) >= self.max_failures:
                self.blocked_until[ip] = now + self.block
                q.clear()
                return True
        return False

    def record_success(self, ip):
        with self.lock:
            self.failures.pop(ip, None)
