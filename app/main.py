import httpx

from fastapi import FastAPI, HTTPException, Depends
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, ConfigDict

from service_jwt import create_service_jwt
from api_auth import verify_api_key


app = FastAPI(
    title="SecureAI Application",
    version="0.4.0"
)

ORCHESTRATOR_URL = "http://127.0.0.1:8001/orchestrate"

class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(
        min_length=1,
        max_length=4000
    )

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "secureai-app"
    }


@app.post("/api/chat")
async def chat(
    request: ChatRequest,
    tenant: dict = Depends(verify_api_key)
):

    # Generate a short-lived service JWT
    # using OCI Vault HSM-backed signing.
    try:
        token = await run_in_threadpool(
        create_service_jwt,
        tenant_id=tenant["tenant_id"],
        role=tenant["role"]
)

    except Exception:
        # Do not expose Vault errors or credentials.
        raise HTTPException(
            status_code=503,
            detail="Service authentication unavailable"
        )

    headers = {
        "Authorization": f"Bearer {token}"
    }

    try:
        async with httpx.AsyncClient(timeout=130.0) as client:
            response = await client.post(
                ORCHESTRATOR_URL,
                json={
                    "message": request.message
                },
                headers=headers
            )

    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Orchestrator service unavailable"
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Orchestrator failed to process request"
        )

    return response.json()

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

@app.post("/api/email")
async def email_action(
    request: EmailRequest,
    tenant: dict = Depends(verify_api_key)
):
    # Explicit email endpoint establishes user action intent.
    try:
        token = await run_in_threadpool(
            create_service_jwt,
            tenant_id=tenant["tenant_id"],
            role=tenant["role"],
            purpose="send_email"
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Service authentication unavailable"
        )

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.post(
                "http://127.0.0.1:8001/email",
                json=request.model_dump(),
                headers={
                    "Authorization": f"Bearer {token}"
                }
            )
    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Orchestrator unavailable"
        )

    if response.status_code == 403:
        raise HTTPException(
            status_code=403,
            detail="Email authorization denied"
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Email processing failed"
        )

    return response.json()

@app.post("/api/agent/propose")
async def propose_agent_action(
    request: ChatRequest,
    tenant: dict = Depends(verify_api_key)
):

    # This is an informational action, not email authorization.
    try:
        token = await run_in_threadpool(
            create_service_jwt,
            tenant_id=tenant["tenant_id"],
            role=tenant["role"],
            purpose="chat"
        )

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Service authentication unavailable"
        )

    try:
        async with httpx.AsyncClient(timeout=130.0) as client:
            response = await client.post(
                "http://127.0.0.1:8001/agent/propose",
                json={
                    "message": request.message
                },
                headers={
                    "Authorization": f"Bearer {token}"
                }
            )

    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Orchestrator unavailable"
        )

    if response.status_code == 403:
        raise HTTPException(
            status_code=403,
            detail="Operation not authorized"
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Proposal generation failed"
        )

    return response.json()

