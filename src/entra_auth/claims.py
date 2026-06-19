"""Entra ID claim extraction (controlling-app ADR-0040/0046)."""

from __future__ import annotations

from typing import Any


def extract_email(payload: dict[str, Any]) -> str | None:
    # Entra puts email in `email` for users with a verified mailbox, and in
    # `preferred_username` (UPN) otherwise.
    for claim in ("email", "preferred_username", "upn"):
        value = payload.get(claim)
        if isinstance(value, str) and value.strip():
            return value
    return None


def extract_display_name(payload: dict[str, Any], email: str) -> str:
    # Entra carries the human-readable name in `name`. Fall back to email so a
    # JIT-provisioned row always has a non-empty display_name.
    name = payload.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return email


def has_app_role(payload: dict[str, Any], app_role: str) -> bool:
    # Entra emits assigned app roles as a JSON array of strings in `roles`. A
    # token from an identity with no role assignment omits the claim entirely, so
    # a missing or non-list claim counts as "no role."
    roles = payload.get("roles")
    if not isinstance(roles, list):
        return False
    return app_role in roles
