import os
import time
import uuid

from pathlib import Path

import jwt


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

JWT_LIFETIME_SECONDS = 60


# ============================================================
# 2. Generate Tool Service JWT
# ============================================================

def create_tools_jwt(
    tenant_id: str,
    role: str,
    action: str = "send_email",
    source: str = "llm_proposal",
    user_authorized: bool = False
) -> str:
    """
    Generate a signed JWT for the Tool Service.

    Authorization attributes are established by the
    orchestrator and must never come directly from
    LLM-generated content.

    Supported workflows:

    1. Explicit user action:
       source = explicit_user_action
       user_authorized = True

    2. LLM-generated proposal:
       source = llm_proposal
       user_authorized = False
    """

    # --------------------------------------------------------
    # Validate tenant
    # --------------------------------------------------------

    if tenant_id not in ALLOWED_TENANTS:
        raise ValueError("Invalid tenant")

    # --------------------------------------------------------
    # Validate role
    # --------------------------------------------------------

    if role != "reader":
        raise ValueError("Invalid role")

    # --------------------------------------------------------
    # Validate action
    # --------------------------------------------------------

    if action != "send_email":
        raise ValueError("Invalid action")

    # --------------------------------------------------------
    # Validate workflow source
    # --------------------------------------------------------

    if source not in ALLOWED_SOURCES:
        raise ValueError("Invalid workflow source")

    if type(user_authorized) is not bool:
        raise ValueError("Invalid authorization state")

    # --------------------------------------------------------
    # Enforce trusted workflow context
    # --------------------------------------------------------

    if source == "llm_proposal" and user_authorized:
        raise ValueError(
            "LLM proposal cannot self-authorize"
        )

    if (
        source == "explicit_user_action"
        and not user_authorized
    ):
        raise ValueError(
            "Explicit action requires authorization"
        )

    # --------------------------------------------------------
    # Load Ed25519 private signing key
    # --------------------------------------------------------

    credentials_dir = Path(
        os.environ["CREDENTIALS_DIRECTORY"]
    )

    private_key = (
        credentials_dir / "tools-jwt-private"
    ).read_bytes()

    # --------------------------------------------------------
    # Construct JWT claims
    # --------------------------------------------------------

    now = int(time.time())

    claims = {
        "iss": JWT_ISSUER,
        "sub": JWT_SUBJECT,
        "aud": JWT_AUDIENCE,

        "tenant_id": tenant_id,
        "role": role,
        "action": action,

        "source": source,
        "user_authorized": user_authorized,

        "iat": now,
        "nbf": now,
        "exp": now + JWT_LIFETIME_SECONDS,
        "jti": str(uuid.uuid4())
    }

    # --------------------------------------------------------
    # Sign JWT using Ed25519
    # --------------------------------------------------------

    return jwt.encode(
        claims,
        private_key,
        algorithm="EdDSA"
    )
