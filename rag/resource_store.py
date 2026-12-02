import psycopg


DB_CONNECTION = "dbname=secureai user=secureai_rag"


def resolve_document(
    tenant_id: str,
    document_id: str
) -> dict | None:

    if tenant_id not in {"tenant-a", "tenant-b"}:
        raise ValueError("Invalid tenant")

    if not document_id or len(document_id) > 200:
        raise ValueError("Invalid document ID")

    with psycopg.connect(DB_CONNECTION) as conn:

        with conn.transaction():

            with conn.cursor() as cur:

                # Tenant identity is scoped to this transaction.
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

                # Resolve authoritative metadata.
                cur.execute(
                    """
                    SELECT
                        tenant_id,
                        document_id,
                        document_type,
                        classification,
                        source
                    FROM secureai.documents
                    WHERE document_id = %s
                    """,
                    (document_id,)
                )

                row = cur.fetchone()

                if row is None:
                    return None

                # Retrieve actual document content.
                cur.execute(
                    """
                    SELECT chunk_text
                    FROM secureai.document_chunks
                    WHERE document_id = %s
                    ORDER BY id
                    LIMIT 20
                    """,
                    (document_id,)
                )

                chunks = [
                    item[0]
                    for item in cur.fetchall()
                ]

                if not chunks:
                    return None

                if len(chunks) > 20 or any(
                    len(chunk) > 4000 for chunk in chunks
                ):
                    raise ValueError(
                        "Document exceeds demo limits"
                    )

                return {
                    "tenant_id": row[0],
                    "document_id": row[1],
                    "type": row[2],
                    "classification": row[3],
                    "source": row[4],
                    "content": "\n\n".join(chunks)
                }
