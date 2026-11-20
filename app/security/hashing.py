"""
Password hashing with Argon2.

Why hash? If the database is ever stolen, the attacker sees only hashes, not passwords.
Why Argon2? It is deliberately slow and memory-hungry, which makes guessing billions
of passwords with a graphics card very expensive. It won the Password Hashing Competition
and is the algorithm the FastAPI documentation recommends.

A hash looks like:  $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
The random "salt" inside it means two users with the same password get different hashes.
"""

from pwdlib import PasswordHash

_hasher = PasswordHash.recommended()  # Argon2id with safe default settings

# A hash of a random string, used when a username does not exist (see verify_or_dummy).
_DUMMY_HASH = _hasher.hash("cyberguard-dummy-password-for-timing")


def hash_password(password: str) -> str:
    """Turn a plain password into an Argon2 hash for storage."""
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Check a typed password against a stored hash."""
    try:
        return _hasher.verify(password, password_hash)
    except Exception:  # a corrupted hash should never crash the login page
        return False


def verify_or_dummy(password: str, password_hash: str | None) -> bool:
    """
    Verify a password, spending the same time even when the user does not exist.

    Without this, "unknown username" would answer instantly while "wrong password" takes
    ~50 ms to hash. An attacker could measure that difference to discover valid usernames.
    This is called a *timing attack*.
    """
    if password_hash is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False
    return verify_password(password, password_hash)
