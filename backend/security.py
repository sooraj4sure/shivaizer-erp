"""Authentication primitives.

Deliberately dependency-free and inspectable:
- Passwords: PBKDF2-HMAC-SHA256 with a per-user random salt.
  (Production Spring Boot equivalent: Spring Security BCrypt/Argon2.)
- Tokens: HS256 JWT signed with a server-only secret.
  (Production: RS256/OIDC via the identity provider; the claims and
  the verification points in this prototype stay the same.)

Security invariants enforced here:
- A token is accepted only if its signature verifies AND it is unexpired
  AND its tenant_id is in the server-side tenant allowlist AND its role
  is a known role. Editing tenant_id/role in the payload breaks the
  signature, so a tampered token is rejected before any data access.
- Tenant identity comes only from these verified claims. Nothing in a
  request body, query string, URL, or AI prompt can select a tenant.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass

KNOWN_ROLES = {"admin", "sales", "purchase", "viewer"}
TOKEN_TTL_SECONDS = 60 * 60  # 1 hour


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


# ---------------------------------------------------------------- passwords
def hash_password(password: str, *, iterations: int = 200_000) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${_b64url(salt)}${_b64url(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), _b64url_decode(salt_b64), int(iterations)
        )
        return hmac.compare_digest(candidate, _b64url_decode(digest_b64))
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------- JWT
@dataclass(frozen=True)
class Principal:
    """The authenticated identity, built only from verified JWT claims."""

    user_id: int
    email: str
    display_name: str
    tenant_id: str
    tenant_name: str
    role: str


class AuthError(Exception):
    """Raised for any authentication failure. Message is safe to return."""


def _secret() -> bytes:
    # Server-only secret. The default exists so the demo runs out of the
    # box; README instructs setting JWT_SECRET for any real deployment.
    return os.environ.get("JWT_SECRET", "dev-only-change-me-in-production").encode()


def issue_token(principal: Principal) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(principal.user_id),
        "email": principal.email,
        "name": principal.display_name,
        "tenant_id": principal.tenant_id,
        "tenant_name": principal.tenant_name,
        "role": principal.role,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = hmac.new(_secret(), signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + _b64url(signature)


def verify_token(token: str, allowed_tenants: set[str]) -> Principal:
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
    except (ValueError, AttributeError):
        raise AuthError("Invalid token") from None

    signing_input = f"{header_b64}.{payload_b64}"
    expected = hmac.new(_secret(), signing_input.encode(), hashlib.sha256).digest()
    try:
        presented = _b64url_decode(signature_b64)
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except (ValueError, TypeError):
        raise AuthError("Invalid token") from None

    # Constant-time signature comparison; algorithm is pinned to HS256 so
    # an attacker cannot downgrade to alg=none or confuse key types.
    if header.get("alg") != "HS256" or not hmac.compare_digest(expected, presented):
        raise AuthError("Invalid token")
    if int(payload.get("exp", 0)) < int(time.time()):
        raise AuthError("Token expired")
    if payload.get("tenant_id") not in allowed_tenants:
        raise AuthError("Invalid token")
    if payload.get("role") not in KNOWN_ROLES:
        raise AuthError("Invalid token")

    return Principal(
        user_id=int(payload["sub"]),
        email=str(payload["email"]),
        display_name=str(payload.get("name", "")),
        tenant_id=str(payload["tenant_id"]),
        tenant_name=str(payload.get("tenant_name", "")),
        role=str(payload["role"]),
    )
