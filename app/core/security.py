from hashlib import sha256

from argon2 import PasswordHasher

hasher = PasswordHasher()


def digest(value: str) -> bytes:
    return sha256(value.encode()).digest()
