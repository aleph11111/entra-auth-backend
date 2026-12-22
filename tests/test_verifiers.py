import base64

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from entra_auth.verifiers import (
    DevHS256Verifier,
    MultiTenantVerifier,
    StaticKeysVerifier,
    VerifierConfig,
    build_verifier,
    derive_jwks_url,
    entra_issuer,
    register_test_jwk,
    reset_test_jwks,
)

TEST_ISSUER = "test-issuer"
TEST_AUDIENCE = "test-audience"
TEST_KID = "test-kid-1"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PEM = _KEY.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode("ascii")


def _b64uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _public_jwk(kid=TEST_KID):
    nums = _KEY.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": _b64uint(nums.n), "e": _b64uint(nums.e)}


def _rs256_token(**claims):
    payload = {"iss": TEST_ISSUER, "aud": TEST_AUDIENCE, **claims}
    return jwt.encode(payload, _PEM, algorithm="RS256", headers={"kid": TEST_KID})


@pytest.fixture(autouse=True)
def _clean_registry():
    reset_test_jwks()
    yield
    reset_test_jwks()


def test_derive_jwks_url_strips_trailing_v2():
    issuer = "https://login.microsoftonline.com/tenant-x/v2.0"
    assert derive_jwks_url(issuer) == "https://login.microsoftonline.com/tenant-x/discovery/v2.0/keys"


def test_static_verifier_accepts_registered_key():
    register_test_jwk(_public_jwk())
    v = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    payload = v.verify(_rs256_token(sub="abc", email="a@b.c"))
    assert payload["email"] == "a@b.c"


def test_static_verifier_rejects_unknown_kid():
    register_test_jwk(_public_jwk(kid="other-kid"))
    v = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    with pytest.raises(HTTPException) as exc:
        v.verify(_rs256_token(sub="abc"))
    assert exc.value.status_code == 401


def test_static_verifier_rejects_malformed_token():
    v = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    with pytest.raises(HTTPException) as exc:
        v.verify("not.a.jwt")
    assert exc.value.status_code == 401


def test_dev_hs256_verifier_roundtrip():
    token = jwt.encode({"email": "dev@localhost"}, "shared-secret", algorithm="HS256")
    v = DevHS256Verifier(secret="shared-secret")
    assert v.verify(token)["email"] == "dev@localhost"


def test_dev_hs256_verifier_rejects_wrong_secret():
    token = jwt.encode({"email": "dev@localhost"}, "shared-secret", algorithm="HS256")
    v = DevHS256Verifier(secret="different-secret")
    with pytest.raises(HTTPException) as exc:
        v.verify(token)
    assert exc.value.status_code == 401


def test_build_verifier_test_mode():
    v = build_verifier(VerifierConfig(oidc_test_mode=True, oidc_issuer=TEST_ISSUER, oidc_audience=TEST_AUDIENCE))
    assert isinstance(v, StaticKeysVerifier)


def test_build_verifier_dev_bypass_requires_secret():
    with pytest.raises(HTTPException) as exc:
        build_verifier(VerifierConfig(dev_auth_bypass=True, dev_auth_secret=""))
    assert exc.value.status_code == 503


def test_build_verifier_dev_bypass_with_secret():
    v = build_verifier(VerifierConfig(dev_auth_bypass=True, dev_auth_secret="s"))
    assert isinstance(v, DevHS256Verifier)


def test_build_verifier_unconfigured_prod_fails_closed():
    with pytest.raises(HTTPException) as exc:
        build_verifier(VerifierConfig())  # no issuer/audience, not test/dev
    assert exc.value.status_code == 503


# --- multi-tenant (oidc_allowed_tenant_ids) ---------------------------------

TID_A = "11111111-1111-1111-1111-111111111111"
TID_B = "22222222-2222-2222-2222-222222222222"


def _multi(**overrides):
    register_test_jwk(_public_jwk())
    return build_verifier(
        VerifierConfig(oidc_test_mode=True, oidc_audience=TEST_AUDIENCE,
                       oidc_allowed_tenant_ids=[TID_A, TID_B.upper()], **overrides)
    )


@pytest.mark.parametrize("tid", [TID_A, TID_B])
def test_multi_tenant_accepts_each_listed_tenant(tid):
    claims = _multi().verify(_rs256_token(tid=tid, iss=entra_issuer(tid)))
    assert claims["tid"] == tid


@pytest.mark.parametrize(
    "claims",
    [
        {"tid": "33333333-3333-3333-3333-333333333333",
         "iss": entra_issuer("33333333-3333-3333-3333-333333333333")},  # unlisted
        {"tid": TID_A, "iss": entra_issuer(TID_B)},  # iss of another listed tenant
        {"iss": entra_issuer(TID_A)},  # no tid
        {"tid": 7, "iss": entra_issuer(TID_A)},
        {"tid": TID_A, "iss": entra_issuer(TID_A), "aud": "other-app"},
    ],
)
def test_multi_tenant_rejects(claims):
    with pytest.raises(HTTPException) as e:
        _multi().verify(_rs256_token(**claims))
    assert e.value.status_code == 401


def test_multi_tenant_rejects_garbage():
    with pytest.raises(HTTPException) as e:
        _multi().verify("not.a.token")
    assert e.value.status_code == 401


def test_multi_tenant_production_uses_each_tenants_jwks_and_needs_no_issuer():
    v = build_verifier(VerifierConfig(oidc_audience="c", oidc_allowed_tenant_ids=[TID_A, TID_B]))
    assert isinstance(v, MultiTenantVerifier)
    assert {x._jwks_url for x in v._verifiers.values()} == {
        f"https://login.microsoftonline.com/{t}/discovery/v2.0/keys" for t in (TID_A, TID_B)
    }


def test_multi_tenant_without_audience_is_503():
    with pytest.raises(HTTPException) as e:
        build_verifier(VerifierConfig(oidc_allowed_tenant_ids=[TID_A]))
    assert e.value.status_code == 503
