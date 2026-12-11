"""Recompute core's pinned derivation vectors with independent implementations.

Run: pip install argon2-cffi cryptography && python3 core/tests/crosscheck_vectors.py
Expected output matches AUTH_VECTOR / KEK_VECTOR in core/src/account.rs.
"""
import base64
import hashlib
import hmac

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

master = hash_secret_raw(b"correct horse battery staple", bytes([7] * 16), time_cost=1,
                         memory_cost=256, parallelism=1, hash_len=32, type=Type.ID, version=19)
prk = hmac.new(b"\0" * 32, master, hashlib.sha256).digest()  # HKDF-Extract with no salt
for info in (b"pity/v1/auth", b"pity/v1/kek"):
    print(info.decode(), base64.b64encode(HKDFExpand(hashes.SHA256(), 32, info).derive(prk)).decode())
