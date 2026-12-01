"""Encrypt the raw dataset files at rest (AES-256-GCM).

    python tools/encrypt_dataset.py                       # writes data/<file>.enc
    python tools/encrypt_dataset.py --delete-plaintext    # ...and removes the plaintext

The app reads the .enc files automatically. Show that the encrypted file is
unreadable with:  type data\\adult.data.enc  (Windows)  /  head data/adult.data.enc
Keep instance/master.key safe: without it the .enc files cannot be read.
"""
import argparse
import os

from _common import config, crypto
from core.datasets import DATASETS


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--delete-plaintext", action="store_true")
    args = ap.parse_args()
    c = crypto()
    done = 0
    for spec in DATASETS.values():
        for name in spec.files:
            src = os.path.join(config.DATA_DIR, name)
            if not os.path.exists(src):
                continue
            dst = src + ".enc"
            c.encrypt_file(src, dst)
            assert c.read_encrypted(dst) == open(src, "rb").read()   # round-trip check
            print("encrypted %-15s -> %s (%d bytes)" % (name, os.path.basename(dst), os.path.getsize(dst)))
            if args.delete_plaintext:
                os.remove(src)
                print("   removed plaintext", name)
            done += 1
    if not done:
        print("No plaintext dataset files found in", config.DATA_DIR)


if __name__ == "__main__":
    main()
