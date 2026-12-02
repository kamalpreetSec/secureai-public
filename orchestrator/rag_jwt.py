import os
import time
import uuid
from pathlib import Path

import jwt


ISSUER = "secureai-orchestrator"
SUBJECT = "secureai-orchestrator-user"
AUDIENCE = "secureai-rag"

TOKEN_LIFETIME = 60

ALLOWED_TENANTS = {"tenant-a", "tenant-b"}


def create_rag_jwt(
    tenant_id: str,
    role: str
) -> str:

    if tenant_id not in ALLOWED_TENANTS:
        raise ValueError("Unknown tenant")

    if role != "reader":
        raise ValueError("Unauthorized role")

    credentials_dir = os.environ[
        "CREDENTIALS_DIRECTORY"
    ]

    private_key_path = (
        Path(credentials_dir) / "rag-jwt-private"
    )

    private_key = private_key_path.read_bytes()

    now = int(time.time())

    payload = {
        "iss": ISSUER,
        "sub": SUBJECT,
        "aud": AUDIENCE,
        "tenant_id": tenant_id,
        "role": role,
        "iat": now,
        "nbf": now,
        "exp": now + TOKEN_LIFETIME,
        "jti": str(uuid.uuid4())
    }

    return jwt.encode(
        payload,
        private_key,
        algorithm="EdDSA"
    )
