from __future__ import annotations

def test_swagger_ui_available(client):
    resp = client.get("/api/docs")
    assert resp.status_code == 200
    assert "swagger" in resp.text.lower()

def test_openapi_schema_lists_endpoints(client):
    resp = client.get("/api/openapi.json")
    assert resp.status_code == 200
    schema = resp.json()
    assert schema["info"]["title"] == "SecureShare"
    paths = schema["paths"]
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/items/secrets" in paths
    assert "/api/v1/shares" in paths
    assert "/api/v1/admin/users" in paths

def test_healthz(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
