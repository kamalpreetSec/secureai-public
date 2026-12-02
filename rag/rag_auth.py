import os
import time
from pathlib import Path

import jwt

from fastapi import Header, HTTPException


ISSUER = "secureai-orchestrator"
SUBJECT = "secureai-orchestrator-user"
AUDIENCE = "secureai-rag"

ALLOWED_TENANTS = {"tenant-a", "tenant-b"}


def verify_rag_jwt(
    authorization: str | None = Header(default=None)
) -> dict:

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

    credentials_dir = os.environ[
        "CREDENTIALS_DIRECTORY"
    ]

    public_key = (
        Path(credentials_dir) / "rag-jwt-public"
    ).read_bytes()

    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["EdDSA"],
            issuer=ISSUER,
            audience=AUDIENCE,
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
                    "role"
                ]
            }
        )

        if claims["sub"] != SUBJECT:
            raise jwt.InvalidTokenError("Invalid subject")

        now = int(time.time())

        iat = claims["iat"]
        nbf = claims["nbf"]
        exp = claims["exp"]

        if not all(
            type(value) is int
            for value in (iat, nbf, exp)
        ):
            raise jwt.InvalidTokenError("Invalid timestamps")

        if (
            nbf < iat
            or exp <= iat
            or exp - iat > 60
            or iat > now + 5
        ):
            raise jwt.InvalidTokenError("Invalid token lifetime")

        if (
            not isinstance(claims["jti"], str)
            or not claims["jti"]
        ):
            raise jwt.InvalidTokenError("Invalid token ID")

        if claims["tenant_id"] not in ALLOWED_TENANTS:
            raise jwt.InvalidTokenError("Unknown tenant")

        if claims["role"] != "reader":
            raise jwt.InvalidTokenError("Unauthorized role")

        return {
            "tenant_id": claims["tenant_id"],
            "role": claims["role"],
            "subject": claims["sub"]
        }

    except (jwt.InvalidTokenError, TypeError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Invalid service JWT"
        )
