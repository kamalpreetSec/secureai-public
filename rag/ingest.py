import json

import psycopg

from pgvector import Vector
from pgvector.psycopg import register_vector


INPUT = "/var/lib/pgsql/secureai-seed-documents.jsonl"


with psycopg.connect(
    "dbname=secureai user=postgres"
) as conn:

    register_vector(conn)

    with conn.cursor() as cur:

        with open(INPUT, encoding="utf-8") as file:

            for line in file:

                document = json.loads(line)

                cur.execute(
                    """
                    INSERT INTO secureai.document_chunks
                    (
                        tenant_id,
                        document_id,
                        chunk_text,
                        embedding
                    )
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        document["tenant_id"],
                        document["document_id"],
                        document["content"],
                        Vector(document["embedding"])
                    )
                )

print("Document ingestion: PASS")
