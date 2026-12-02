import os
import time
import uuid

from pathlib import Path

import jwt


def create_resource_jwt(tenant_id: str) -> str:

    if tenant_id not in {"tenant-a", "tenant-b"}:
        raise ValueError("Invalid tenant")

    private_key = (
        Path(os.environ["CREDENTIALS_DIRECTORY"])
        / "tools-rag-private"
    ).read_bytes()

    now = int(time.time())

    claims = {
        "iss": "secureai-tools",
        "sub": "secureai-tools-user",
        "aud": "secureai-rag-resource",
        "tenant_id": tenant_id,
        "action": "resource.resolve",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "jti": str(uuid.uuid4())
    }

    return jwt.encode(
        claims,
        private_key,
        algorithm="EdDSA"
    )
