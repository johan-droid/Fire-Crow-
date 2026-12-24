"""Benign smoke fixture for the Firecrow pull-request GitHub Action."""
import hashlib


def legacy_digest(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()
