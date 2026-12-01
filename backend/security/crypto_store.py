"""Encryption at rest with AES-256-GCM (authenticated encryption).

File format:  b"PLAB1" | 12-byte random nonce | ciphertext + 16-byte GCM tag
The file name is bound in as associated data (AAD), so an encrypted file
cannot be swapped for another one without decryption failing.

Key management: a 256-bit master key is read from the MASTER_KEY environment
variable (base64) or from instance/master.key, which is created on first run.
The key file must never be committed (see .gitignore) and is the one thing to
back up separately from the data.
"""
import base64
import json
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PLAB1"


class CryptoError(Exception):
    pass


class CryptoStore:
    def __init__(self, instance_dir):
        self.instance_dir = instance_dir
        os.makedirs(instance_dir, exist_ok=True)
        self.key = self._load_or_create_key()
        self.aead = AESGCM(self.key)

    def _load_or_create_key(self):
        env = os.environ.get("MASTER_KEY")
        if env:
            key = base64.urlsafe_b64decode(env)
            if len(key) != 32:
                raise CryptoError("MASTER_KEY must be 32 bytes, base64 encoded")
            return key
        path = os.path.join(self.instance_dir, "master.key")
        if os.path.exists(path):
            with open(path, "rb") as fh:
                return base64.urlsafe_b64decode(fh.read().strip())
        key = AESGCM.generate_key(bit_length=256)
        with open(path, "wb") as fh:
            fh.write(base64.urlsafe_b64encode(key))
        try:
            os.chmod(path, 0o600)          # owner read/write only (no effect on Windows)
        except OSError:
            pass
        return key

    def subkey(self, purpose):
        """Separate keys for separate jobs (e.g. audit-log HMAC), derived with HKDF."""
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=purpose.encode()).derive(self.key)

    # -------------------------------------------------------------- bytes
    def encrypt(self, data, aad=b""):
        nonce = secrets.token_bytes(12)
        return MAGIC + nonce + self.aead.encrypt(nonce, data, aad)

    def decrypt(self, blob, aad=b""):
        if not blob.startswith(MAGIC):
            raise CryptoError("not an encrypted Privacy-Lab file")
        nonce, ct = blob[5:17], blob[17:]
        try:
            return self.aead.decrypt(nonce, ct, aad)
        except InvalidTag:
            raise CryptoError("decryption failed: wrong key or file was modified")

    # -------------------------------------------------------------- files
    @staticmethod
    def _aad(path):
        name = os.path.basename(path)
        return (name[:-4] if name.endswith(".enc") else name).encode()

    def encrypt_file(self, src, dst):
        with open(src, "rb") as fh:
            blob = self.encrypt(fh.read(), self._aad(dst))
        self._atomic_write(dst, blob)

    def read_encrypted(self, path):
        with open(path, "rb") as fh:
            return self.decrypt(fh.read(), self._aad(path))

    def write_encrypted(self, path, data):
        self._atomic_write(path, self.encrypt(data, self._aad(path)))

    def read_json(self, path, default):
        if not os.path.exists(path):
            return default
        return json.loads(self.read_encrypted(path).decode())

    def write_json(self, path, obj):
        self.write_encrypted(path, json.dumps(obj, indent=1).encode())

    @staticmethod
    def _atomic_write(path, blob):
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(blob)
        os.replace(tmp, path)
