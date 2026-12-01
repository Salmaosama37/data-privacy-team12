"""Create a self-signed TLS certificate for localhost (instance/certs/).
After this, `python backend/app.py` serves HTTPS on https://localhost:<PORT>.
Browsers will warn because the certificate is self-signed: click
Advanced -> Proceed. In production you would use a certificate from a CA
(e.g. Let's Encrypt) behind a reverse proxy."""
import datetime
import ipaddress
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from _common import config


def main():
    os.makedirs(config.CERT_DIR, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Privacy Lab (dev)")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                critical=False)
            .sign(key, hashes.SHA256()))
    with open(config.TLS_KEY, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    with open(config.TLS_CERT, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    print("Wrote", config.TLS_CERT, "and", config.TLS_KEY)


if __name__ == "__main__":
    main()
