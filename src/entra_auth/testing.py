"""Reusable RSA-keypair JWT harness for consuming apps' auth tests.

Generates one keypair per process; never writes to disk. Register `public_jwk()`
with the StaticKeysVerifier (via register_test_jwk), then sign tokens with
`make_jwt_token`. Mirrors controlling-app's conftest signer so apps can drop the
hand-rolled version.
"""

from __future__ import annotations

import base64

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

TEST_ISSUER = "test-issuer"
TEST_AUDIENCE = "test-audience"
TEST_KID = "test-kid-1"
DEFAULT_TEST_EMAIL = "test@example.com"

_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PRIVATE_PEM = _PRIVATE_KEY.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode("ascii")


def _b64uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def public_jwk(kid: str = TEST_KID) -> dict:
    nums = _PRIVATE_KEY.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64uint(nums.n),
        "e": _b64uint(nums.e),
    }


def make_jwt_token(
    sub: str = "test-user",
    email: str = DEFAULT_TEST_EMAIL,
    *,
    issuer: str = TEST_ISSUER,
    audience: str = TEST_AUDIENCE,
    kid: str = TEST_KID,
    private_key_pem: str | None = None,
    roles: list[str] | None = None,
    tid: str | None = None,
    oid: str | None = None,
) -> str:
    payload = {"sub": sub, "email": email, "iss": issuer, "aud": audience}
    if roles is not None:
        payload["roles"] = roles
    if tid is not None:
        payload["tid"] = tid
    if oid is not None:
        payload["oid"] = oid
    key = private_key_pem if private_key_pem is not None else _PRIVATE_PEM
    return jwt.encode(payload, key, algorithm="RS256", headers={"kid": kid})


def make_unregistered_keypair_token(email: str = DEFAULT_TEST_EMAIL) -> str:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = other.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return make_jwt_token(email=email, private_key_pem=other_pem)
