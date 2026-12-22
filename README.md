# cb-entra-auth-backend (`import entra_auth`)

Microsoft Entra ID OIDC token validation for FastAPI apps. Part of the `@cb/*`
baseline toolkit. Install by git tag — there is no registry. No DB dependency:
identity resolution is your app's job.

```bash
uv add "git+ssh://git@github.com/aleph11111/entra-auth-backend@v0.2.0"
```

## Wiring (once)

```python
# app/core/auth.py
from entra_auth import VerifierConfig, build_verifier, create_get_current_user, UserContext
from app.config import settings
from app.core.database import get_db

_verifier = None
def get_verifier():
    global _verifier
    if _verifier is None:
        _verifier = build_verifier(VerifierConfig(
            oidc_issuer=settings.oidc_issuer,
            oidc_audience=settings.oidc_audience,
            oidc_jwks_url=settings.oidc_jwks_url,
            oidc_test_mode=settings.oidc_test_mode,
            dev_auth_bypass=settings.dev_auth_bypass,
            dev_auth_secret=settings.dev_auth_secret,
        ))
    return _verifier

async def resolve_user(session, email, claims) -> UserContext | None:
    # Your model-touching logic: lookup by email, JIT-provision a viewer on
    # first sight, return None for a deactivated row (→ 403). See snippet below.
    ...

_deps = create_get_current_user(
    get_verifier=get_verifier,
    get_session=get_db,
    resolve_user=resolve_user,
    require_app_role=settings.oidc_require_app_role,
    app_role=settings.oidc_app_role,
)
get_current_user = _deps.get_current_user
require_role = _deps.require_role
```

Then per route: `user: UserContext = Depends(require_role("admin", "editor"))`.

## Several Entra tenants (since v0.2.0)

Pass `oidc_allowed_tenant_ids=[...]` (directory IDs) in `VerifierConfig`. The token's
`tid` must be listed and its `iss` must be `https://login.microsoftonline.com/<tid>/v2.0`;
anything else is a 401. `oidc_issuer` is then unused, `oidc_audience` stays required.
Empty keeps the single-issuer behaviour.

With more than one tenant, never match users by email: another tenant's admin can set
any address. Match on (`tid`, `oid`) in `resolve_user`, and require the app role.

## The app-owned `resolve_user` + `INITIAL_ADMIN_EMAIL` bootstrap

This touches your ORM, so it stays in your app (reference snippet):

```python
async def resolve_user(session, email, claims) -> UserContext | None:
    user = await get_user_by_email(session, email)
    if user is None:
        user = await _jit_provision_viewer(session, email, extract_display_name(claims, email))
    if not user.is_active:
        return None  # deactivated → 403 not_authorized
    return UserContext(
        sub=claims.get("sub"),
        email=user.email,
        tenant_id=str(user.tenant_id),
        role=user.role,
        user_id=str(user.id),
    )
```

`_jit_provision_viewer` must handle the concurrent-insert `IntegrityError`
(roll back, re-read the row the winner committed). The `INITIAL_ADMIN_EMAIL`
bootstrap (seed an admin row on startup if none exists) is likewise app-owned —
see your app's startup hook.

## Testing

`entra_auth.testing` ships an RSA-keypair signer so your tests sign tokens the
real verifier accepts:

```python
from entra_auth.testing import make_jwt_token, public_jwk
from entra_auth import register_test_jwk, reset_test_jwks
# In conftest: reset_test_jwks(); register_test_jwk(public_jwk())
# Then: headers = {"Authorization": f"Bearer {make_jwt_token(email='a@b.c')}"}
```

Set `oidc_test_mode=True` so `build_verifier` returns the `StaticKeysVerifier`.

## Env vars

`OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL` (auto-derived if blank),
`OIDC_REQUIRE_APP_ROLE`, `OIDC_APP_ROLE`, `DEV_AUTH_BYPASS`, `DEV_AUTH_SECRET`.

## Release checklist (no CI — manual)

1. `uv run pytest` — all green.
2. Note any breaking changes here.
3. `git tag vX.Y.Z && git push --tags`.
4. Consuming apps bump their install ref to opt in.
