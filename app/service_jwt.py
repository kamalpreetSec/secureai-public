import os
import json
import time
import uuid
import base64
import hashlib

import oci

from oci.key_management.models import SignDataDetails


ISSUER = "secureai-app"
SUBJECT = "secureai-app-user"
AUDIENCE = "secureai-orchestrator"

TOKEN_LIFETIME = 120

SIGNING_ALGORITHM = "SHA_256_RSA_PKCS1_V1_5"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(
        data
    ).rstrip(b"=").decode("ascii")


def encode_json(data: dict) -> str:
    return b64url(
        json.dumps(
            data,
            separators=(",", ":"),
            sort_keys=True
        ).encode("utf-8")
    )


def create_service_jwt(
    tenant_id: str,
    role: str,
    purpose: str = "chat"
) -> str:

    if purpose not in {"chat", "send_email"}:
        raise ValueError("Invalid purpose")

    key_ocid = os.environ["OCI_SIGNING_KEY_OCID"]

    key_version_ocid = os.environ[
        "OCI_SIGNING_KEY_VERSION_OCID"
    ]

    crypto_endpoint = os.environ[
        "OCI_CRYPTO_ENDPOINT"
    ]

    now = int(time.time())

    # JWT header
    header = {
        "alg": "RS256",
        "typ": "JWT",
        "kid": key_version_ocid
    }

    # JWT claims
    payload = {
        "iss": ISSUER,
        "sub": SUBJECT,
        "aud": AUDIENCE,
        "tenant_id": tenant_id,
        "role": role,
        "iat": now,
        "nbf": now,
        "exp": now + TOKEN_LIFETIME,
        "jti": str(uuid.uuid4()),
        "purpose": purpose
    }

    encoded_header = encode_json(header)
    encoded_payload = encode_json(payload)

    signing_input = (
        f"{encoded_header}.{encoded_payload}"
    ).encode("ascii")

    # Compute SHA-256 digest
    digest = hashlib.sha256(
        signing_input
    ).digest()

    # Authenticate to OCI Vault
    signer = (
        oci.auth.signers
        .InstancePrincipalsSecurityTokenSigner()
    )

    crypto_client = oci.key_management.KmsCryptoClient(
        config={},
        signer=signer,
        service_endpoint=crypto_endpoint
    )

    # Sign digest using OCI Vault HSM key
    response = crypto_client.sign(
        SignDataDetails(
            key_id=key_ocid,
            key_version_id=key_version_ocid,
            message=base64.b64encode(
                digest
            ).decode("ascii"),
            message_type="DIGEST",
            signing_algorithm=SIGNING_ALGORITHM
        )
    ).data

    # Ensure Vault used the requested key version
    if response.key_version_id != key_version_ocid:
        raise RuntimeError(
            "Unexpected OCI Vault signing key version"
        )

    signature = base64.b64decode(
        response.signature,
        validate=True
    )

    # Construct the complete JWT
    token = (
        f"{encoded_header}."
        f"{encoded_payload}."
        f"{b64url(signature)}"
    )

    return token
