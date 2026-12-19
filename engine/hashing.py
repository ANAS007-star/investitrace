"""SHA-256 chain-of-custody hashing utilities."""

from __future__ import annotations

import hashlib


def compute_sha256(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of raw evidence bytes."""
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def verify_integrity(data: bytes, expected_sha256: str) -> bool:
    """Verify raw evidence bytes still match the recorded SHA-256 digest."""
    if not expected_sha256:
        return False
    return compute_sha256(data).lower() == expected_sha256.strip().lower()
