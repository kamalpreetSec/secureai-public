import psycopg

from pgvector import Vector
from pgvector.psycopg import register_vector


DB_CONNECTION = (
    "dbname=secureai "
    "user=secureai_rag"
)


def search_documents(
    tenant_id: str,
    query_embedding: list[float],
    limit: int = 3
):

    if tenant_id not in {"tenant-a", "tenant-b"}:
        raise ValueError("Unknown tenant")

    if len(query_embedding) != 384:
        raise ValueError("Invalid embedding dimensions")

    if not 1 <= limit <= 10:
        raise ValueError("Invalid result limit")

    results = []

    with psycopg.connect(DB_CONNECTION) as conn:

        register_vector(conn)

        with conn.transaction():

            with conn.cursor() as cur:

                # Set tenant context for PostgreSQL RLS
                cur.execute(
                    """
                    SELECT set_config(
                        'app.tenant_id',
                        %s,
                        true
                    )
                    """,
                    (tenant_id,)
                )

                # PostgreSQL enforces tenant isolation
                cur.execute(
                    """
                    SELECT
                        tenant_id,
                        document_id,
                        chunk_text,
                        1 - (embedding <=> %s) AS similarity

                    FROM secureai.document_chunks

                    ORDER BY embedding <=> %s

                    LIMIT %s
                    """,
                    (
                        Vector(query_embedding),
                        Vector(query_embedding),
                        limit
                    )
                )

                rows = cur.fetchall()

                for row in rows:

                    if row[0] != tenant_id:
                        raise RuntimeError(
                            "Cross-tenant data exposure detected"
                        )

                    results.append({
                        "tenant_id": row[0],
                        "document_id": row[1],
                        "content": row[2],
                        "similarity": float(row[3])
                    })

    return results
