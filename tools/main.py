import logging

from fastapi import (
    FastAPI,
    Depends
)

from pydantic import (
    BaseModel,
    Field,
    ConfigDict
)

from tools_auth import verify_tools_jwt
from pep import enforce_policy
from email_tool import send_email


# ============================================================
# 1. Configuration
# ============================================================

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger("secureai.tools")

app = FastAPI(
    title="SecureAI Tool Service",
    version="0.4.0"
)


# ============================================================
# 2. Request Model
# ============================================================

class EmailRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    document_id: str = Field(
        min_length=1,
        max_length=200
    )

    recipient: str = Field(
        min_length=3,
        max_length=254
    )

    subject: str = Field(
        min_length=1,
        max_length=200
    )


# ============================================================
# 3. Health Endpoint
# ============================================================

@app.get("/health")
async def health():

    return {
        "status": "healthy",
        "service": "secureai-tools"
    }


# ============================================================
# 4. Unified Email Tool Endpoint
# ============================================================

@app.post("/tools/email")
async def execute_email(
    request: EmailRequest,
    auth_context: dict = Depends(verify_tools_jwt)
):
    """
    Unified Email Tool execution endpoint.

    Both explicit user requests and LLM-generated
    proposals enter this endpoint.

    The endpoint performs:

    1. JWT authentication
    2. Resource resolution
    3. PEP/PDP authorization
    4. Email execution only on ALLOW
    5. Audit logging
    """

    tenant_id = auth_context["tenant_id"]

    action = auth_context["action"]

    # --------------------------------------------------------
    # Step 1: Enforce authorization.
    # --------------------------------------------------------

    decision, resource = await enforce_policy(
        auth_context=auth_context,
        action=action,
        document_id=request.document_id,
        recipient=request.recipient
    )

    # --------------------------------------------------------
    # Step 2: Log authorized execution.
    # --------------------------------------------------------

    logger.info(
        "EMAIL_EXECUTION_AUTHORIZED "
        "tenant_id=%s "
        "document_id=%s "
        "decision_id=%s",
        tenant_id,
        request.document_id,
        decision["decision_id"]
    )

    # --------------------------------------------------------
    # Step 3: Execute the Email Tool.
    # --------------------------------------------------------

    result = send_email(
        tenant_id=tenant_id,
        recipient=request.recipient.strip().lower(),
        subject=request.subject,
        body=resource["content"]
    )

    # --------------------------------------------------------
    # Step 4: Return execution result.
    # --------------------------------------------------------

    return {
        "execution_status": "SIMULATED",
        "policy_decision": decision,
        "email_result": result
    }
