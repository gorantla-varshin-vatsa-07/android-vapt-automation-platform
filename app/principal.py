"""The authenticated principal for the current request.

Local mode has no sign-in: every request acts as the single local owner ``LOCAL_OWNER`` and
``current_principal()`` returns None, so behaviour is exactly as before.

Cloud mode: the authentication middleware verifies the Firebase session cookie *on the server*
and sets the principal before any route runs. ``require_project`` (used by every project-scoped
route) then refuses access to projects owned by anyone else, answering 404 so the existence of
other users' projects is not disclosed. Files, inspections, evidence, findings and reports are
only ever reached through their owning project, so the one ownership check covers them all.
"""
from __future__ import annotations

import hashlib
import re
from contextvars import ContextVar
from dataclasses import dataclass

LOCAL_OWNER = "local"


@dataclass(frozen=True)
class Principal:
    uid: str
    email: str


_current: ContextVar[Principal | None] = ContextVar("assess_principal", default=None)


def set_principal(principal: Principal | None):
    return _current.set(principal)


def reset_principal(token) -> None:
    _current.reset(token)


def current_principal() -> Principal | None:
    return _current.get()


def current_owner() -> str:
    """Owner id for new records and list filters: the signed-in uid, or the local owner."""
    p = _current.get()
    return p.uid if p else LOCAL_OWNER


def owner_filter() -> str | None:
    """Owner to filter lists by. None in local mode (single user, everything visible as before)."""
    p = _current.get()
    return p.uid if p else None


def may_access(project: dict) -> bool:
    p = _current.get()
    if p is None:  # local mode
        return True
    return project.get("owner_id") == p.uid


_SAFE_UID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def owner_segment(owner_id: str) -> str:
    """Path segment for an owner in Firestore document paths and Cloud Storage object names.

    Firebase uids are normally 28 URL-safe characters and are used as-is; anything else is
    replaced by a stable hash so a uid can never inject path separators.
    """
    if _SAFE_UID.match(owner_id):
        return owner_id
    return "h_" + hashlib.sha256(owner_id.encode()).hexdigest()[:40]


class NotAuthenticated(PermissionError):
    """Raised by the cloud data layer when no verified principal is present (fails closed)."""


def require_owner() -> str:
    """Owner id for the cloud data layer. There is no anonymous or 'all users' access path."""
    p = _current.get()
    if p is None:
        raise NotAuthenticated("No authenticated user for this request.")
    return p.uid
