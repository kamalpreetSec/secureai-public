import os
import time

import jwt


ISSUER = "secureai-app"
SUBJECT = "secureai-app-user"
AUDIENCE = "secureai-orchestrator"

MAX_TOKEN_LIFETIME = 120


def verify_service_jwt(token: str) -> dict:

    public_key_path = os.environ[
        "SERVICE_JWT_PUBLIC_KEY_PATH"
    ]

    allowed_kid = os.environ[
        "SERVICE_JWT_KEY_VERSION_OCID"
    ]

    with open(public_key_path, "rb") as file:
        public_key = file.read()

    # Inspect header only to select an approved key.
    # Unverified header values are never trusted as authority.
    header = jwt.get_unverified_header(token)

    if header.get("alg") != "RS256":
        raise jwt.InvalidAlgorithmError(
            "Unsupported JWT algorithm"
        )

    if header.get("kid") != allowed_kid:
        raise jwt.InvalidTokenError(
            "Unapproved signing key"
        )

    claims = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        issuer=ISSUER,
        audience=AUDIENCE,
        options={
            "require": [
                "iss",
                "sub",
                "aud",
                "iat",
                "nbf",
                "exp",
                "jti",
                "tenant_id",
                "role"
            ]
        },
        leeway=5
    )

    if claims["sub"] != SUBJECT:
        raise jwt.InvalidTokenError(
            "Unauthorized service identity"
        )

    issued_at = claims["iat"]
    expires_at = claims["exp"]
    not_before = claims["nbf"]

    if not all(
        isinstance(value, int) and not isinstance(value, bool)
        for value in (issued_at, expires_at, not_before)
    ):
        raise jwt.InvalidTokenError(
            "Invalid JWT timestamp claims"
        )

    if expires_at <= issued_at:
        raise jwt.InvalidTokenError(
            "Invalid token lifetime"
        )

    if expires_at - issued_at > MAX_TOKEN_LIFETIME:
        raise jwt.InvalidTokenError(
            "Token lifetime exceeds policy"
        )

    if not_before < issued_at:
        raise jwt.InvalidTokenError(
            "Invalid not-before timestamp"
        )

    if issued_at > int(time.time()) + 5:
        raise jwt.InvalidTokenError(
            "Token issued in the future"
        )

    if not isinstance(claims["jti"], str) or not claims["jti"]:
        raise jwt.InvalidTokenError(
            "Invalid token identifier"
        )

    ALLOWED_TENANTS = {
        "tenant-a",
        "tenant-b"
    }

    ALLOWED_ROLES = {
        "reader"
    }

    tenant_id = claims.get("tenant_id")
    role = claims.get("role")

    if (
        not isinstance(tenant_id, str)
        or tenant_id not in ALLOWED_TENANTS
    ):
        raise jwt.InvalidTokenError(
            "Invalid tenant identity"
        )

    if claims.get("purpose", "chat") not in {
        "chat", "send_email"
    }:
        raise jwt.InvalidTokenError("Invalid purpose")

    if (
        not isinstance(role, str)
        or role not in ALLOWED_ROLES
    ):
        raise jwt.InvalidTokenError(
            "Invalid tenant role"
        )

    return claims
