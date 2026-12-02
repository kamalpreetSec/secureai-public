import os
import time

from pathlib import Path

import jwt

from fastapi import Header, HTTPException


# ============================================================
# 1. Configuration
# ============================================================

ALLOWED_TENANTS = {
    "tenant-a",
    "tenant-b"
}

ALLOWED_SOURCES = {
    "explicit_user_action",
    "llm_proposal"
}

JWT_ISSUER = "secureai-orchestrator"

JWT_SUBJECT = "secureai-orchestrator-user"

JWT_AUDIENCE = "secureai-tools"


# ============================================================
# 2. Verify Tool Service JWT
# ============================================================

def verify_tools_jwt(
    authorization: str | None = Header(default=None)
) -> dict:
    """
    Authenticate incoming requests to the Tool Service.

    Verify:
      - Bearer token format
      - JWT signature
      - Issuer
      - Audience
      - Service identity
      - Tenant
      - Role
      - Action
      - Workflow source
      - Authorization context
      - Token lifetime

    Return verified claims for PEP authorization.
    """

    # --------------------------------------------------------
    # Validate authorization header
    # --------------------------------------------------------

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Missing authentication"
        )

    scheme, separator, token = authorization.partition(" ")

    if (
        not separator
        or scheme.lower() != "bearer"
        or not token
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid authorization header"
        )

    # --------------------------------------------------------
    # Load verification key
    # --------------------------------------------------------

    credentials_dir = Path(
        os.environ["CREDENTIALS_DIRECTORY"]
    )

    public_key = (
        credentials_dir / "tools-jwt-public"
    ).read_bytes()

    # --------------------------------------------------------
    # Verify JWT
    # --------------------------------------------------------

    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["EdDSA"],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            leeway=5,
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
                    "role",
                    "action",
                    "source",
                    "user_authorized"
                ]
            }
        )

        # ----------------------------------------------------
        # Validate service identity
        # ----------------------------------------------------

        if claims["sub"] != JWT_SUBJECT:
            raise jwt.InvalidTokenError(
                "Invalid service subject"
            )

        # ----------------------------------------------------
        # Validate tenant
        # ----------------------------------------------------

        if claims["tenant_id"] not in ALLOWED_TENANTS:
            raise jwt.InvalidTokenError(
                "Invalid tenant"
            )

        # ----------------------------------------------------
        # Validate role
        # ----------------------------------------------------

        if claims["role"] != "reader":
            raise jwt.InvalidTokenError(
                "Invalid role"
            )

        # ----------------------------------------------------
        # Validate action
        # ----------------------------------------------------

        if claims["action"] != "send_email":
            raise jwt.InvalidTokenError(
                "Invalid action"
            )

        # ----------------------------------------------------
        # Validate workflow source
        # ----------------------------------------------------

        source = claims["source"]

        if source not in ALLOWED_SOURCES:
            raise jwt.InvalidTokenError(
                "Invalid workflow source"
            )

        # ----------------------------------------------------
        # Validate user authorization context
        # ----------------------------------------------------

        user_authorized = claims["user_authorized"]

        if type(user_authorized) is not bool:
            raise jwt.InvalidTokenError(
                "Invalid authorization state"
            )

        if (
            source == "llm_proposal"
            and user_authorized
        ):
            raise jwt.InvalidTokenError(
                "Invalid agent authorization"
            )

        if (
            source == "explicit_user_action"
            and not user_authorized
        ):
            raise jwt.InvalidTokenError(
                "Invalid explicit authorization"
            )

        # ----------------------------------------------------
        # Validate timestamps
        # ----------------------------------------------------

        now = int(time.time())

        iat = claims["iat"]
        nbf = claims["nbf"]
        exp = claims["exp"]

        if not all(
            type(value) is int
            for value in (iat, nbf, exp)
        ):
            raise jwt.InvalidTokenError(
                "Invalid timestamps"
            )

        if (
            nbf < iat
            or exp <= iat
            or exp - iat > 60
            or iat > now + 5
        ):
            raise jwt.InvalidTokenError(
                "Invalid token lifetime"
            )

        # ----------------------------------------------------
        # Validate token identifier
        # ----------------------------------------------------

        if (
            not isinstance(claims["jti"], str)
            or not claims["jti"]
        ):
            raise jwt.InvalidTokenError(
                "Invalid token ID"
            )

        return claims

    except (
        jwt.InvalidTokenError,
        TypeError,
        ValueError,
        KeyError
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid service JWT"
        )
