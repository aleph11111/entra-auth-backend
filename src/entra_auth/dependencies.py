"""FastAPI auth dependency factory (controlling-app ADR-0040/0043/0046).

create_get_current_user wires the generic token→identity pipeline; the app
supplies a `resolve_user(session, email, claims)` callback that does the DB
lookup + JIT provisioning + is_active kill switch (returning None to deny).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .claims import extract_email, has_app_role
from .verifiers import TokenVerifier

bearer_scheme = HTTPBearer(auto_error=False)


def _resolve(x):
    """Evaluate x if callable, otherwise return as-is (supports per-request dynamic params)."""
    return x() if callable(x) else x


@dataclass
class UserContext:
    sub: str | None
    email: str
    tenant_id: str
    role: str
    user_id: str


ResolveUser = Callable[[Any, str, dict[str, Any]], Awaitable["UserContext | None"]]

_NOT_AUTHORIZED_DETAIL = {
    "code": "not_authorized",
    "message": "Your identity is authenticated but no active user record exists for this email.",
}
_ROLE_FORBIDDEN_DETAIL = {
    "code": "not_authorized",
    "message": "Your role does not have permission to perform this action.",
}
_APP_ROLE_FORBIDDEN_DETAIL = {
    "code": "not_authorized",
    "message": "Your identity is authenticated but is not assigned the application role required to access this app.",
}


@dataclass
class AuthDependencies:
    get_current_user: Callable[..., Any]
    require_role: Callable[..., Any]


def create_get_current_user(
    *,
    get_verifier: Callable[[], TokenVerifier],
    get_session: Callable[..., Any],
    resolve_user: ResolveUser,
    require_app_role: bool | Callable[[], bool] = False,
    app_role: str | Callable[[], str] = "User",
) -> AuthDependencies:
    async def get_current_user(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
        session: Any = Depends(get_session),
    ) -> UserContext:
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated"
            )

        payload = get_verifier().verify(credentials.credentials)

        email = extract_email(payload)
        if email is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Token missing email/upn claim"
            )

        # Defense-in-depth: checked BEFORE resolve_user so a wrongly-admitted
        # identity is rejected and never JIT-provisioned (ADR-0046).
        if _resolve(require_app_role) and not has_app_role(payload, _resolve(app_role)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=_APP_ROLE_FORBIDDEN_DETAIL
            )

        context = await resolve_user(session, email, payload)
        if context is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=_NOT_AUTHORIZED_DETAIL
            )
        return context

    def require_role(*roles: str):
        allowed = set(roles)

        async def dependency(user: UserContext = Depends(get_current_user)) -> UserContext:
            if user.role not in allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN, detail=_ROLE_FORBIDDEN_DETAIL
                )
            return user

        return dependency

    return AuthDependencies(get_current_user=get_current_user, require_role=require_role)
