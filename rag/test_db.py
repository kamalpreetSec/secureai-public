import psycopg

DB_URL = "dbname=secureai user=secureai_rag"


def test_tenant(tenant_id):

    with psycopg.connect(DB_URL) as conn:

        with conn.transaction():

            with conn.cursor() as cur:

                # Set trusted tenant context
                cur.execute(
                    "SELECT set_config('app.tenant_id', %s, true)",
                    (tenant_id,)
                )

                # No tenant filter in SQL:
                # PostgreSQL RLS enforces isolation
                cur.execute(
                    """
                    SELECT tenant_id, document_id, chunk_text
                    FROM secureai.document_chunks
                    """
                )

                rows = cur.fetchall()
                if not rows:
                    raise RuntimeError("No fixture rows returned; tenant isolation was not verified")

                for row in rows:
                    if row[0] != tenant_id:
                        raise RuntimeError("Cross-tenant data exposure detected")

                print(
                    f"{tenant_id}: {len(rows)} authorized rows"
                )


test_tenant("tenant-a")
test_tenant("tenant-b")

print("Tenant isolation tests: PASS")
