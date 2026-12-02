from functools import lru_cache

from fastapi import FastAPI, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool

from pydantic import BaseModel, Field, ConfigDict

from rag_auth import verify_rag_jwt
from vector_store import search_documents

from resource_auth import verify_resource_jwt
from resource_store import resolve_document

app = FastAPI(
    title="SecureAI RAG Service",
    version="0.1.0"
)


class RetrievalRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        min_length=1,
        max_length=4000
    )

    limit: int = Field(
        default=3,
        ge=1,
        le=10
    )


@lru_cache(maxsize=1)
def get_embedding_service():
    from embeddings import EmbeddingService
    return EmbeddingService()


def retrieve_documents(
    tenant_id: str,
    query: str,
    limit: int
):
    embedding = (
        get_embedding_service()
        .generate_embedding(query)
    )

    return search_documents(
        tenant_id=tenant_id,
        query_embedding=embedding,
        limit=limit
    )


@app.get("/health")
async def health():

    return {
        "status": "healthy",
        "service": "secureai-rag"
    }


@app.post("/retrieve")
async def retrieve(
    request: RetrievalRequest,
    auth_context: dict = Depends(verify_rag_jwt)
):

    tenant_id = auth_context["tenant_id"]

    results = await run_in_threadpool(
        retrieve_documents,
        tenant_id,
        request.query,
        request.limit
    )

    return {
        "tenant_id": tenant_id,
        "results": results
    }

class ResourceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str = Field(
        min_length=1,
        max_length=200
    )

@app.post("/resource/resolve")
async def resolve_resource(
    request: ResourceRequest,
    auth_context: dict = Depends(verify_resource_jwt)
):

    tenant_id = auth_context["tenant_id"]

    resource = await run_in_threadpool(
        resolve_document,
        tenant_id,
        request.document_id
    )

    if resource is None:
        raise HTTPException(
            status_code=404,
            detail="Resource not found"
        )

    return resource


