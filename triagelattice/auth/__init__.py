"""Authentication and authorisation for TriageLattice.

Layout (and its mapping onto the capstone specification's proposed file names)::

    spec                          here
    --------------------------    ------------------------------------------
    backend/models/user.py        triagelattice/auth/models.py
    backend/database.py           triagelattice/auth/store.py   (+ storage.py)
    backend/routes/auth.py        triagelattice/auth/routes.py
    (dependencies)                triagelattice/auth/deps.py
    (middleware)                  triagelattice/auth/middleware.py
    (rate limiting)               triagelattice/auth/limiter.py

The package keeps three properties that the rest of the system depends on:

* **One credential check.** Passwords are verified only in
  :mod:`triagelattice.auth.service`; routes translate errors, they never compare
  hashes.
* **Deterministic authorisation.** Role checks are static declarations attached
  to routes, evaluated from the token — never from anything the request body
  says about itself.
* **Everything is auditable.** Logins, failures, lockouts, refreshes, reuse
  detection, RBAC denials and administrative changes all land in the same
  hash-chained log as the governance decisions.
"""

from triagelattice.auth.models import (
    Permission,
    Role,
    RoleEnum,
    Token,
    TokenData,
    User,
    UserCreate,
    UserInDB,
)
from triagelattice.auth.service import AuthError, AuthService, AuthSettings, permissions_for

__all__ = [
    "AuthError",
    "AuthService",
    "AuthSettings",
    "Permission",
    "Role",
    "RoleEnum",
    "Token",
    "TokenData",
    "User",
    "UserCreate",
    "UserInDB",
    "permissions_for",
]
