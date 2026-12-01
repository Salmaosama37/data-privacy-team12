"""Time-based one-time passwords (RFC 6238), compatible with Google
Authenticator / Microsoft Authenticator. Written with the standard library
only so every step can be explained:

  counter = floor(unix_time / 30)
  h       = HMAC-SHA1(secret, counter as 8-byte big-endian)
  offset  = last 4 bits of h
  code    = (31-bit number at h[offset:offset+4]) mod 10^6
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP, DIGITS = 30, 6


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret):
    pad = "=" * (-len(secret) % 8)
    return base64.b32decode(secret.upper() + pad)


def code_at(secret, counter):
    h = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    num = struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF
    return str(num % 10 ** DIGITS).zfill(DIGITS)


def now_counter(t=None):
    return int((time.time() if t is None else t) // STEP)


def verify(secret, code, last_counter=-1, window=1, t=None):
    """Return the matching counter, or None. Accepts one step of clock drift
    either way and rejects any counter already used (replay protection)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != DIGITS:
        return None
    c = now_counter(t)
    for cand in range(c - window, c + window + 1):
        if cand > last_counter and hmac.compare_digest(code_at(secret, cand), code):
            return cand
    return None


def otpauth_uri(secret, username, issuer="PrivacyLab"):
    label = quote("%s:%s" % (issuer, username))
    return "otpauth://totp/%s?secret=%s&issuer=%s&digits=%d&period=%d" % (
        label, secret, quote(issuer), DIGITS, STEP)
