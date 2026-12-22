import base64

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.security import HTTPAuthorizationCredentials
from httpx import ASGITransport, AsyncClient

from entra_auth.dependencies import UserContext, create_get_current_user
from entra_auth.verifiers import StaticKeysVerifier, register_test_jwk, reset_test_jwks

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


def _register():
    nums = _KEY.public_key().public_numbers()
    register_test_jwk(
        {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": TEST_KID, "n": _b64uint(nums.n), "e": _b64uint(nums.e)}
    )


def _token(email="a@b.c", roles=None, sub="sub-1"):
    payload = {"iss": TEST_ISSUER, "aud": TEST_AUDIENCE, "sub": sub, "email": email}
    if roles is not None:
        payload["roles"] = roles
    return jwt.encode(payload, _PEM, algorithm="RS256", headers={"kid": TEST_KID})


# Fake "session" + resolve_user that records calls and returns a context unless
# the email is on a denylist (simulates inactive/None).
class FakeSession:
    pass


async def fake_get_session():
    yield FakeSession()


def build_app(*, require_app_role=False, app_role="User", denylist=()):
    verifier = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)
    provisioned: list[str] = []

    async def resolve_user(session, email, claims):
        if email in denylist:
            return None
        provisioned.append(email)
        return UserContext(
            sub=claims.get("sub"), email=email, tenant_id="t-1", role="admin", user_id="u-1"
        )

    deps = create_get_current_user(
        get_verifier=lambda: verifier,
        get_session=fake_get_session,
        resolve_user=resolve_user,
        require_app_role=require_app_role,
        app_role=app_role,
    )

    app = FastAPI()

    @app.get("/me")
    async def me(user: UserContext = Depends(deps.get_current_user)):
        return {"email": user.email, "role": user.role, "sub": user.sub}

    @app.get("/admin-only")
    async def admin_only(user: UserContext = Depends(deps.require_role("admin"))):
        return {"ok": True}

    @app.get("/editor-only")
    async def editor_only(user: UserContext = Depends(deps.require_role("editor"))):
        return {"ok": True}

    app.state.provisioned = provisioned
    return app


@pytest.fixture(autouse=True)
def _registry():
    reset_test_jwks()
    _register()
    yield
    reset_test_jwks()


async def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


@pytest.mark.asyncio
async def test_valid_token_returns_context():
    async with await _client(build_app()) as c:
        resp = await c.get("/me", headers={"Authorization": f"Bearer {_token(email='a@b.c')}"})
    assert resp.status_code == 200
    assert resp.json() == {"email": "a@b.c", "role": "admin", "sub": "sub-1"}


@pytest.mark.asyncio
async def test_missing_token_401():
    async with await _client(build_app()) as c:
        resp = await c.get("/me")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_malformed_token_401():
    async with await _client(build_app()) as c:
        resp = await c.get("/me", headers={"Authorization": "Bearer not.a.jwt"})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_missing_email_claim_401():
    bad = jwt.encode({"iss": TEST_ISSUER, "aud": TEST_AUDIENCE, "sub": "x"}, _PEM, algorithm="RS256", headers={"kid": TEST_KID})
    async with await _client(build_app()) as c:
        resp = await c.get("/me", headers={"Authorization": f"Bearer {bad}"})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_resolve_user_none_is_403_not_authorized():
    app = build_app(denylist=("blocked@b.c",))
    async with await _client(app) as c:
        resp = await c.get("/me", headers={"Authorization": f"Bearer {_token(email='blocked@b.c')}"})
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "not_authorized"


@pytest.mark.asyncio
async def test_app_role_required_without_role_403_and_not_resolved():
    app = build_app(require_app_role=True, app_role="User")
    async with await _client(app) as c:
        resp = await c.get("/me", headers={"Authorization": f"Bearer {_token(email='norole@b.c')}"})
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "not_authorized"
    assert app.state.provisioned == []  # resolve_user never called


@pytest.mark.asyncio
async def test_app_role_required_with_role_resolves():
    app = build_app(require_app_role=True, app_role="User")
    async with await _client(app) as c:
        resp = await c.get("/me", headers={"Authorization": f"Bearer {_token(email='ok@b.c', roles=['User'])}"})
    assert resp.status_code == 200
    assert app.state.provisioned == ["ok@b.c"]


@pytest.mark.asyncio
async def test_require_role_allows_and_forbids():
    app = build_app()  # resolver returns role="admin"
    async with await _client(app) as c:
        ok = await c.get("/admin-only", headers={"Authorization": f"Bearer {_token()}"})
        forbidden = await c.get("/editor-only", headers={"Authorization": f"Bearer {_token()}"})
    assert ok.status_code == 200
    assert forbidden.status_code == 403
    assert forbidden.json()["detail"]["code"] == "not_authorized"


@pytest.mark.asyncio
async def test_callable_require_app_role_is_re_evaluated_per_request():
    """Callable require_app_role is read each request — mutating the closure flips the gate."""
    flag = [False]

    verifier = StaticKeysVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE)

    async def resolve_user(session, email, claims):
        return UserContext(sub=claims.get("sub"), email=email, tenant_id="t-1", role="admin", user_id="u-1")

    deps = create_get_current_user(
        get_verifier=lambda: verifier,
        get_session=fake_get_session,
        resolve_user=resolve_user,
        require_app_role=lambda: flag[0],
        app_role="User",
    )

    app = FastAPI()

    @app.get("/me")
    async def me(user: UserContext = Depends(deps.get_current_user)):
        return {"email": user.email}

    no_role_token = _token(email="norole@b.c")  # token has no roles claim

    async with await _client(app) as c:
        # Gate off: flag[0]=False → callable returns False → allowed
        resp1 = await c.get("/me", headers={"Authorization": f"Bearer {no_role_token}"})
        assert resp1.status_code == 200, f"Expected 200 with gate off, got {resp1.status_code}"

        # Flip gate on at runtime
        flag[0] = True

        # Gate on: flag[0]=True → callable returns True → token lacks role → 403
        resp2 = await c.get("/me", headers={"Authorization": f"Bearer {no_role_token}"})
        assert resp2.status_code == 403, f"Expected 403 with gate on, got {resp2.status_code}"
