"""Paths and settings. Every value can be overridden by an environment
variable so the same code runs locally, in Docker and in CI."""
import os

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BACKEND_DIR)

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(ROOT_DIR, "data"))
INSTANCE_DIR = os.environ.get("INSTANCE_DIR", os.path.join(ROOT_DIR, "instance"))
CERT_DIR = os.path.join(INSTANCE_DIR, "certs")
TLS_CERT = os.path.join(CERT_DIR, "cert.pem")
TLS_KEY = os.path.join(CERT_DIR, "key.pem")

SESSION_IDLE_MINUTES = int(os.environ.get("SESSION_IDLE_MINUTES", 30))
MFA_PENDING_SECONDS = 300
PORT = int(os.environ.get("PORT", 5000))


def tls_enabled():
    if os.environ.get("TLS", "auto") == "0":
        return False
    return os.path.exists(TLS_CERT) and os.path.exists(TLS_KEY)
