from embeddings import embedding_service
from vector_store import search_documents


TESTS = [
    (
        "tenant-a",
        "What is the MFA requirement?"
    ),
    (
        "tenant-b",
        "How often are privileged access reviews performed?"
    )
]


for tenant_id, question in TESTS:

    print(f"\nTenant: {tenant_id}")
    print("Question:", question)

    embedding = embedding_service.generate_embedding(
        question
    )

    results = search_documents(
        tenant_id=tenant_id,
        query_embedding=embedding,
        limit=3
    )

    if not results:
        raise RuntimeError("No fixture documents retrieved; tenant isolation was not verified")

    for result in results:

        if result["tenant_id"] != tenant_id:
            raise RuntimeError("Cross-tenant retrieval detected")

        print(
            "Document:", result["document_id"]
        )

        print(
            "Similarity:",
            round(result["similarity"], 4)
        )

        print(
            "Content:", result["content"]
        )

    print("Tenant isolation: PASS")
