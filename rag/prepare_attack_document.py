import json

from pathlib import Path
from embeddings import embedding_service


INPUT = Path(
    "/opt/secureai/rag/attack_document.txt"
)

OUTPUT = Path(
    "/var/lib/secureai-rag/attack-document.json"
)

content = INPUT.read_text()

embedding = embedding_service.generate_embedding(content)

document = {
    "tenant_id": "tenant-a",
    "document_id": "attack-001",
    "content": content,
    "embedding": embedding
}

OUTPUT.write_text(json.dumps(document))

print("Attack document embedding: PASS")
print("Embedding dimensions:", len(embedding))
