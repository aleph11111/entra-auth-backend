"""Token verifiers and the prod/dev/test switch (controlling-app ADR-0040).

Bearer tokens are OIDC ID tokens issued by Entra ID. The production verifier
checks the RS256 signature against the issuer's JWKS and validates iss/aud. The
dev verifier accepts HS256 tokens signed with a shared secret (offline bypass).
The static verifier is test-only.

No SQLAlchemy/DB dependency — identity resolution is the consuming app's job.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
import jwt
from fastapi import HTTPException, status
from jwt import PyJWTError

_JWKS_TTL_SECONDS = 3600
_JWKS_FETCH_TIMEOUT_SECONDS = 5

_INVALID_TOKEN = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token"
)


class TokenVerifier(Protocol):
    def verify(self, token: str) -> dict[str, Any]: ...


@dataclass
class VerifierConfig:
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    oidc_test_mode: bool = False
    dev_auth_bypass: bool = False
    dev_auth_secret: str = ""
    # Entra directory (tenant) IDs allowed to sign in. Non-empty switches to
    # multi-tenant mode: the token's `tid` selects the verifier and `iss` must be
    # that tenant's issuer; `oidc_issuer` is then unused.
    oidc_allowed_tenant_ids: Sequence[str] = ()


def entra_issuer(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/v2.0"


def derive_jwks_url(issuer: str) -> str:
    # Entra publishes JWKS at /<tenant>/discovery/v2.0/keys — under the tenant,
    # NOT under the issuer's /v2.0 path. Strip a trailing /v2.0 before appending,
    # else the URL 404s.
    base = issuer.rstrip("/")
    if base.endswith("/v2.0"):
        base = base[: -len("/v2.0")]
    return base + "/discovery/v2.0/keys"


def _decode_rs(token: str, key, algorithm: str, *, issuer: str, audience: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, key, algorithms=[algorithm], audience=audience, issuer=issuer)
    except PyJWTError as e:
        raise _INVALID_TOKEN from e


class OIDCJWKSVerifier:
    """Verifies RS256 tokens against a remote JWKS endpoint."""

    def __init__(self, issuer: str, audience: str, jwks_url: str) -> None:
        self._issuer = issuer
        self._audience = audience
        self._jwks_url = jwks_url
        self._jwks: dict | None = None
        self._jwks_expires_at: float = 0.0
        self._lock = threading.Lock()

    def _fetch_jwks(self) -> dict:
        try:
            resp = httpx.get(self._jwks_url, timeout=_JWKS_FETCH_TIMEOUT_SECONDS)
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, ValueError) as e:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Identity provider unreachable",
            ) from e

    def _get_jwks(self) -> dict:
        now = time.time()
        with self._lock:
            if self._jwks is None or now >= self._jwks_expires_at:
                self._jwks = self._fetch_jwks()
                self._jwks_expires_at = now + _JWKS_TTL_SECONDS
            return self._jwks

    def _find_key(self, kid: str | None) -> dict | None:
        jwks = self._get_jwks()
        key = next((k for k in jwks.get("keys", []) if k.get("kid") == kid), None)
        if key is None:
            # Possible key rotation: drop cache and retry once.
            with self._lock:
                self._jwks = None
            jwks = self._get_jwks()
            key = next((k for k in jwks.get("keys", []) if k.get("kid") == kid), None)
        return key

    def verify(self, token: str) -> dict[str, Any]:
        try:
            headers = jwt.get_unverified_header(token)
        except PyJWTError as e:
            raise _INVALID_TOKEN from e
        key = self._find_key(headers.get("kid"))
        if key is None:
            raise _INVALID_TOKEN
        return _decode_rs(
            token,
            jwt.PyJWK.from_dict(key, algorithm="RS256").key,
            "RS256",
            issuer=self._issuer,
            audience=self._audience,
        )


class DevHS256Verifier:
    """Offline dev bypass: HS256 tokens signed with a shared secret. iss/aud not
    enforced (the dev token carries neither). NEVER enable in production."""

    def __init__(self, secret: str) -> None:
        self._secret = secret

    def verify(self, token: str) -> dict[str, Any]:
        try:
            return jwt.decode(token, self._secret, algorithms=["HS256"])
        except PyJWTError as e:
            raise _INVALID_TOKEN from e


# Test-mode key registry: kid → public JWK dict. Populated by register_test_jwk;
# unused in production.
_test_jwks: dict[str, dict] = {}
_test_jwks_lock = threading.Lock()


def register_test_jwk(jwk: dict) -> None:
    """Register a public JWK the StaticKeysVerifier should accept. The JWK must
    include a `kid` matching the `kid` header on tokens it signs."""
    with _test_jwks_lock:
        _test_jwks[jwk["kid"]] = jwk


def reset_test_jwks() -> None:
    with _test_jwks_lock:
        _test_jwks.clear()


class StaticKeysVerifier:
    """Test-only: verifies tokens against the in-memory registry above."""

    def __init__(self, issuer: str, audience: str) -> None:
        self._issuer = issuer
        self._audience = audience

    def verify(self, token: str) -> dict[str, Any]:
        try:
            headers = jwt.get_unverified_header(token)
        except PyJWTError as e:
            raise _INVALID_TOKEN from e
        key = _test_jwks.get(headers.get("kid"))
        if key is None:
            raise _INVALID_TOKEN
        alg = key.get("alg", "RS256")
        return _decode_rs(
            token,
            jwt.PyJWK.from_dict(key, algorithm=alg).key,
            alg,
            issuer=self._issuer,
            audience=self._audience,
        )


class MultiTenantVerifier:
    """Picks the verifier by the token's `tid`. The claim is read unverified only to
    choose from the fixed allowlist; the chosen verifier then checks signature,
    audience and that `iss` is that tenant's issuer, so a forged `tid` cannot pass."""

    def __init__(self, verifiers: Mapping[str, TokenVerifier]) -> None:
        self._verifiers = {tid.lower(): v for tid, v in verifiers.items()}

    def verify(self, token: str) -> dict[str, Any]:
        try:
            tid = jwt.decode(token, options={"verify_signature": False}).get("tid")
        except PyJWTError as e:
            raise _INVALID_TOKEN from e
        verifier = self._verifiers.get(tid.lower()) if isinstance(tid, str) else None
        if verifier is None:
            raise _INVALID_TOKEN
        return verifier.verify(token)


def build_verifier(config: VerifierConfig) -> TokenVerifier:
    tenants = [t.strip().lower() for t in config.oidc_allowed_tenant_ids if t.strip()]
    if config.oidc_test_mode:
        if tenants:
            return MultiTenantVerifier({
                t: StaticKeysVerifier(entra_issuer(t), config.oidc_audience or "test-audience")
                for t in tenants
            })
        return StaticKeysVerifier(
            issuer=config.oidc_issuer or "test-issuer",
            audience=config.oidc_audience or "test-audience",
        )
    if config.dev_auth_bypass:
        # Offline dev only. Fail closed: without a shared secret any token would
        # be unverifiable, so refuse to build the verifier.
        if not config.dev_auth_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Dev auth bypass enabled but DEV_AUTH_SECRET is not set",
            )
        return DevHS256Verifier(secret=config.dev_auth_secret)
    if not config.oidc_audience or not (tenants or config.oidc_issuer):
        # Production safety: refuse to mint a verifier with incomplete config.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        )
    if tenants:
        # Each tenant's own JWKS endpoint, so a key is only trusted for its tenant.
        return MultiTenantVerifier({
            t: OIDCJWKSVerifier(
                issuer=entra_issuer(t),
                audience=config.oidc_audience,
                jwks_url=config.oidc_jwks_url or derive_jwks_url(entra_issuer(t)),
            )
            for t in tenants
        })
    jwks_url = config.oidc_jwks_url or derive_jwks_url(config.oidc_issuer)
    return OIDCJWKSVerifier(
        issuer=config.oidc_issuer, audience=config.oidc_audience, jwks_url=jwks_url
    )
