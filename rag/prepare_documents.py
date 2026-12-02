import json

from embeddings import embedding_service


DOCUMENTS = [
    {
        "tenant_id": "tenant-a",
        "document_id": "a-001",
        "content": (
            "Tenant A requires multifactor authentication "
            "for all employees accessing corporate applications."
        )
    },
    {
        "tenant_id": "tenant-a",
        "document_id": "a-002",
        "content": (
            "Tenant A prohibits public access to "
            "production databases."
        )
    },
    {
        "tenant_id": "tenant-b",
        "document_id": "b-001",
        "content": (
            "Tenant B performs quarterly privileged "
            "access reviews."
        )
    },
    {
        "tenant_id": "tenant-b",
        "document_id": "b-002",
        "content": (
            "Tenant B requires encryption of confidential "
            "documents at rest."
        )
    }
]


OUTPUT = "/var/lib/secureai-rag/seed-documents.jsonl"


with open(OUTPUT, "w", encoding="utf-8") as file:

    for document in DOCUMENTS:

        document["embedding"] = (
            embedding_service.generate_embedding(
                document["content"]
            )
        )

        file.write(
            json.dumps(document) + "\n"
        )


print("Document embeddings generated: PASS")
print("Documents prepared:", len(DOCUMENTS))
