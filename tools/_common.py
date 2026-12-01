"""Shared setup for the command-line tools: makes backend/ importable and
builds objects with the same paths and master key as the web app."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import config                                    # noqa: E402
from security.crypto_store import CryptoStore    # noqa: E402


def crypto():
    return CryptoStore(config.INSTANCE_DIR)


def experiment(dataset="adult", seed=42, aux_overlap=0.8):
    from core.engine import Experiment
    e = Experiment(config.DATA_DIR, read_encrypted=crypto().read_encrypted)
    e.prepare(dataset, seed, aux_overlap=aux_overlap)
    return e
