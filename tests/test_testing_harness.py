import pytest
from fastapi import HTTPException

from entra_auth.testing import (
    TEST_AUDIENCE,
    TEST_ISSUER,
    make_jwt_token,
    make_unregistered_keypair_token,
    public_jwk,
)
from entra_auth.verifiers import StaticKeysVerifier, register_test_jwk, reset_test_jwks


@pytest.fixture(autouse=True)
def _registry():
    reset_test_jwks()
    register_test_jwk(public_jwk())
    yield
    reset_test_jwks()


def test_make_jwt_token_is_accepted_by_static_verifier():
    v = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    payload = v.verify(make_jwt_token(email="a@b.c"))
    assert payload["email"] == "a@b.c"


def test_roles_claim_is_emitted_when_provided():
    v = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    assert v.verify(make_jwt_token(email="a@b.c", roles=["User"]))["roles"] == ["User"]


def test_unregistered_keypair_token_is_rejected():
    v = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    with pytest.raises(HTTPException):
        v.verify(make_unregistered_keypair_token())
