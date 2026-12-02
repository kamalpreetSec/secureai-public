from fastapi import HTTPException

EMAIL_POLICY = {
    "tenant-a": {
        "allowed_recipients": {
            "support@tenant-a.example"
        }
    },
    "tenant-b": {
        "allowed_recipients": {
            "support@tenant-b.example"
        }
    }
}


def authorize_email(
    tenant_id: str,
    role: str,
    recipient: str
):
    # Role-based authorization
    if role != "reader":
        raise HTTPException(
            status_code=403,
            detail="Role not authorized"
        )

    # Tenant validation
    policy = EMAIL_POLICY.get(tenant_id)

    if policy is None:
        raise HTTPException(
            status_code=403,
            detail="Unknown tenant"
        )

    # Recipient authorization
    recipient = recipient.strip().lower()

    if recipient not in policy["allowed_recipients"]:
        raise HTTPException(
            status_code=403,
            detail="Email recipient not authorized"
        )

    return True
