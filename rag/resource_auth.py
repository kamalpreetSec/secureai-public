import os
import time
from pathlib import Path

import jwt

from fastapi import Header, HTTPException


def verify_resource_jwt(
    authorization: str | None = Header(default=None)
) -> dict:

    if not authorization:
        raise HTTPException(401, "Missing authentication")

    scheme, separator, token = authorization.partition(" ")

    if (
        not separator
        or scheme.lower() != "bearer"
        or not token
    ):
        raise HTTPException(401, "Invalid authorization header")

    public_key = (
        Path(os.environ["CREDENTIALS_DIRECTORY"])
        / "tools-rag-public"
    ).read_bytes()

    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["EdDSA"],
            issuer="secureai-tools",
            audience="secureai-rag-resource",
            leeway=5,
            options={
                "require": [
                    "iss", "sub", "aud",
                    "tenant_id", "action",
                    "iat", "nbf", "exp", "jti"
                ]
            }
        )

        if claims["sub"] != "secureai-tools-user":
            raise jwt.InvalidTokenError("Invalid subject")

        if claims["action"] != "resource.resolve":
            raise jwt.InvalidTokenError("Invalid action")

        if claims["tenant_id"] not in {
            "tenant-a",
            "tenant-b"
        }:
            raise jwt.InvalidTokenError("Invalid tenant")

        now = int(time.time())

        iat, nbf, exp = (
            claims["iat"],
            claims["nbf"],
            claims["exp"]
        )

        if not all(type(v) is int for v in (iat, nbf, exp)):
            raise jwt.InvalidTokenError("Invalid timestamps")

        if (
            nbf < iat
            or exp <= iat
            or exp - iat > 60
            or iat > now + 5
        ):
            raise jwt.InvalidTokenError("Invalid lifetime")

        if (
            not isinstance(claims["jti"], str)
            or not claims["jti"]
        ):
            raise jwt.InvalidTokenError("Invalid token ID")

        return claims

    except (jwt.InvalidTokenError, TypeError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Invalid resource JWT"
        )
