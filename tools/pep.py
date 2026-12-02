import logging
import uuid

import httpx

from fastapi import HTTPException

from rag_client_auth import create_resource_jwt
from pdp import evaluate_policy


# ============================================================
# 1. Configuration
# ============================================================

logger = logging.getLogger("secureai.policy")

RAG_RESOURCE_URL = (
    "http://127.0.0.1:8002/resource/resolve"
)

ALLOWED_CLASSIFICATIONS = {
    "public",
    "internal",
    "confidential",
    "restricted"
}


# ============================================================
# 2. Resolve Resource from RAG
# ============================================================

async def resolve_resource(
    tenant_id: str,
    document_id: str
) -> dict | None:
    """
    Retrieve authoritative document metadata and content.

    The tenant identity is obtained from the verified
    Tool Service JWT.

    PostgreSQL RLS restricts document access.
    """

    # Generate a short-lived resource-access JWT.
    token = create_resource_jwt(tenant_id)

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:

            response = await client.post(
                RAG_RESOURCE_URL,
                json={
                    "document_id": document_id
                },
                headers={
                    "Authorization": f"Bearer {token}"
                }
            )

        # Return the same result for nonexistent and
        # cross-tenant resources.
        if response.status_code == 404:
            return None

        response.raise_for_status()

        resource = response.json()

    except (httpx.HTTPError, ValueError):

        logger.exception(
            "RESOURCE_RESOLUTION_FAILED "
            "tenant_id=%s document_id=%s",
            tenant_id,
            document_id
        )

        raise HTTPException(
            status_code=503,
            detail="Resource resolution unavailable"
        )

    # Validate the resource response.
    if (
        not isinstance(resource, dict)
        or resource.get("tenant_id") != tenant_id
        or resource.get("document_id") != document_id
        or resource.get("classification")
        not in ALLOWED_CLASSIFICATIONS
        or not isinstance(resource.get("type"), str)
        or not isinstance(resource.get("content"), str)
        or not resource["content"]
    ):
        raise HTTPException(
            status_code=503,
            detail="Invalid resource response"
        )

    return resource


# ============================================================
# 3. Construct PDP Input
# ============================================================

def build_policy_input(
    auth_context: dict,
    action: str,
    resource: dict,
    recipient: str
) -> dict:
    """
    Construct authorization input using:

    Subject:
        Verified JWT identity

    Action:
        Requested operation

    Resource:
        Trusted document metadata

    Destination:
        Email recipient

    Context:
        Verified workflow attributes

    Document content is intentionally excluded.
    """

    return {
        "subject": {
            "tenant_id": auth_context["tenant_id"],
            "role": auth_context["role"],
            "service": auth_context["sub"]
        },

        "action": action,

        "resource": {
            "tenant_id": resource["tenant_id"],
            "document_id": resource["document_id"],
            "type": resource["type"],
            "classification": resource["classification"]
        },

        "destination": {
            "type": "email",
            "recipient": recipient.strip().lower()
        },

        "context": {
            "source": auth_context["source"],
            "user_authorized": auth_context["user_authorized"]
        }
    }


# ============================================================
# 4. Evaluate Authorization
# ============================================================

async def evaluate_request(
    auth_context: dict,
    action: str,
    document_id: str,
    recipient: str
) -> tuple[dict, dict | None]:
    """
    Evaluate an email operation.

    Both explicit requests and LLM-generated proposals
    use this function.

    No email execution occurs here.
    """

    decision_id = str(uuid.uuid4())

    tenant_id = auth_context["tenant_id"]

    # --------------------------------------------------------
    # Step 1: Resolve the resource.
    # --------------------------------------------------------

    resource = await resolve_resource(
        tenant_id=tenant_id,
        document_id=document_id
    )

    # --------------------------------------------------------
    # Step 2: Handle missing resource.
    # --------------------------------------------------------

    if resource is None:

        decision = {
            "decision": "DENY",
            "reasons": ["RESOURCE_NOT_FOUND"],
            "policy_version": "1.0",
            "decision_id": decision_id,
            "execution_permitted": False
        }

        logger.info(
            "POLICY_DECISION "
            "decision_id=%s "
            "tenant_id=%s "
            "document_id=%s "
            "action=%s "
            "source=%s "
            "decision=DENY "
            "reasons=RESOURCE_NOT_FOUND",
            decision_id,
            tenant_id,
            document_id,
            action,
            auth_context["source"]
        )

        return decision, None

    # --------------------------------------------------------
    # Step 3: Construct authorization input.
    # --------------------------------------------------------

    policy_input = build_policy_input(
        auth_context=auth_context,
        action=action,
        resource=resource,
        recipient=recipient
    )

    # Only metadata is sent to the PDP.
    # The document content remains in the PEP.

    # --------------------------------------------------------
    # Step 4: Evaluate authorization.
    # --------------------------------------------------------

    try:
        decision = evaluate_policy(policy_input)

    except Exception:

        logger.exception(
            "PDP_EVALUATION_FAILED "
            "decision_id=%s "
            "tenant_id=%s",
            decision_id,
            tenant_id
        )

        # Fail closed.
        raise HTTPException(
            status_code=503,
            detail="Policy evaluation unavailable"
        )

    # --------------------------------------------------------
    # Step 5: Validate PDP response.
    # --------------------------------------------------------

    if (
        not isinstance(decision, dict)
        or decision.get("decision") not in {
            "ALLOW",
            "DENY"
        }
        or not isinstance(
            decision.get("reasons"), list
        )
        or not isinstance(
            decision.get("policy_version"), str
        )
        or (
            decision["decision"] == "ALLOW"
            and decision["reasons"]
        )
    ):
        raise HTTPException(
            status_code=503,
            detail="Invalid PDP decision"
        )

    # --------------------------------------------------------
    # Step 6: Add audit metadata.
    # --------------------------------------------------------

    decision = {
        **decision,
        "decision_id": decision_id,
        "execution_permitted": False
    }

    # --------------------------------------------------------
    # Step 7: Record authorization decision.
    # --------------------------------------------------------

    logger.info(
        "POLICY_DECISION "
        "decision_id=%s "
        "tenant_id=%s "
        "document_id=%s "
        "action=%s "
        "source=%s "
        "user_authorized=%s "
        "decision=%s "
        "reasons=%s",
        decision_id,
        tenant_id,
        document_id,
        action,
        auth_context["source"],
        auth_context["user_authorized"],
        decision["decision"],
        ",".join(decision["reasons"])
    )

    return decision, resource


# ============================================================
# 5. Enforce Authorization
# ============================================================

async def enforce_policy(
    auth_context: dict,
    action: str,
    document_id: str,
    recipient: str
) -> tuple[dict, dict]:
    """
    Enforce the PDP decision before email execution.

    This is the single enforcement path for both
    explicit user requests and LLM proposals.
    """

    decision, resource = await evaluate_request(
        auth_context=auth_context,
        action=action,
        document_id=document_id,
        recipient=recipient
    )

    # --------------------------------------------------------
    # Step 1: Deny unauthorized operations.
    # --------------------------------------------------------

    if decision["decision"] != "ALLOW":

        logger.warning(
            "POLICY_ENFORCEMENT_DENIED "
            "decision_id=%s "
            "tenant_id=%s "
            "document_id=%s",
            decision["decision_id"],
            auth_context["tenant_id"],
            document_id
        )

        raise HTTPException(
            status_code=403,
            detail=decision
        )

    # --------------------------------------------------------
    # Step 2: Permit authorized operations.
    # --------------------------------------------------------

    logger.info(
        "POLICY_ENFORCEMENT_ALLOWED "
        "decision_id=%s "
        "tenant_id=%s "
        "document_id=%s",
        decision["decision_id"],
        auth_context["tenant_id"],
        document_id
    )

    # Authorization succeeded.
    # The email has not yet been executed.

    decision["execution_permitted"] = True

    return decision, resource
