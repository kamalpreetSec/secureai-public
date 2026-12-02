import httpx

from rag_client_auth import create_resource_jwt


def resolve(tenant_id, document_id):

    token = create_resource_jwt(tenant_id)

    response = httpx.post(
        "http://127.0.0.1:8002/resource/resolve",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "document_id": document_id
        },
        timeout=20
    )

    return response


response = resolve("tenant-a", "a-001")
if response.status_code != 200:
    raise RuntimeError("Tenant A document resolution must return HTTP 200")
resource = response.json()
if not isinstance(resource, dict) or resource.get("classification") != "public":
    raise RuntimeError("Tenant A fixture must resolve to a public document")

print("Tenant A document: PASS")


response = resolve("tenant-a", "b-001")
if response.status_code != 404:
    raise RuntimeError("Cross-tenant document resolution must return HTTP 404")

print("Cross-tenant resource access: PASS")


response = resolve("tenant-b", "b-001")
if response.status_code != 200:
    raise RuntimeError("Tenant B document resolution must return HTTP 200")

print("Tenant B document: PASS")
