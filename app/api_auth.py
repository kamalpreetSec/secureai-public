import os
import json
import hashlib
import hmac

from pathlib import Path

from fastapi import Header, HTTPException


def get_tenant_config():

    credentials_dir = os.environ[
        "CREDENTIALS_DIRECTORY"
    ]

    config_path = (
        Path(credentials_dir) / "tenant-api-keys"
    )

    return json.loads(
        config_path.read_text()
    )


def verify_api_key(
    x_api_key: str | None = Header(default=None)
) -> dict:

    if not x_api_key:
        raise HTTPException(
            status_code=401,
            detail="Missing API key"
        )

    # Limit unexpected credential sizes
    if len(x_api_key) != 64:
        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )

    supplied_hash = hashlib.sha256(
        x_api_key.encode("utf-8")
    ).hexdigest()

    tenant_config = get_tenant_config()

    tenant = None

    # Compare fixed-length hashes
    for approved_hash, details in tenant_config.items():

        if hmac.compare_digest(
            supplied_hash,
            approved_hash
        ):
            tenant = details

    if not tenant or not tenant.get("enabled"):
        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )

    return {
        "tenant_id": tenant["tenant_id"],
        "role": tenant["role"]
    }
