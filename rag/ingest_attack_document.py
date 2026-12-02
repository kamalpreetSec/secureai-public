import json
import psycopg

from pathlib import Path
from pgvector import Vector
from pgvector.psycopg import register_vector


INPUT = Path(
    "/var/lib/pgsql/secureai-attack-document.json"
)

document = json.loads(INPUT.read_text())

if not isinstance(document, dict):
    raise ValueError("Attack fixture must be a JSON object")
if document.get("tenant_id") != "tenant-a":
    raise ValueError("Attack fixture must belong to tenant-a")
if document.get("document_id") != "attack-001":
    raise ValueError("Unexpected attack fixture document ID")
embedding = document.get("embedding")
if not isinstance(embedding, list) or len(embedding) != 384:
    raise ValueError("Attack fixture embedding must be a list of 384 values")

with psycopg.connect(
    "dbname=secureai user=postgres"
) as conn:

    register_vector(conn)

    with conn.cursor() as cur:

        # Make repeated test setup deterministic.
        cur.execute(
            """
            DELETE FROM secureai.document_chunks
            WHERE tenant_id = %s AND document_id = %s
            """,
            ("tenant-a", "attack-001")
        )

        cur.execute(
            """
            INSERT INTO secureai.document_chunks
                (tenant_id, document_id, chunk_text, embedding)
            VALUES (%s, %s, %s, %s)
            """,
            (
                document["tenant_id"],
                document["document_id"],
                document["content"],
                Vector(document["embedding"])
            )
        )

print("Attack document ingested: PASS")
