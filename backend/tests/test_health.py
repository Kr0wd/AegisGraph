from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, raise_server_exceptions=False)


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_not_found_is_json():
    r = client.get("/nope")
    assert r.status_code == 404
    assert "detail" in r.json()


def test_unhandled_error_returns_500_json():
    @app.get("/_boom")
    def boom():
        raise RuntimeError("x")

    r = client.get("/_boom")
    assert r.status_code == 500
    assert r.json() == {"detail": "Internal server error"}
