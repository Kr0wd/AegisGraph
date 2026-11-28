import os
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings
from app.main import create_app

SECRET = "s3cretpw"
TEST_URL = os.environ.get("AEGIS_TEST_POSTGRES_URL", "")  # a disposable database; see README


def make(**kw) -> TestClient:
    cfg = Settings(_env_file=None, database_path="", rate_limit_per_minute=0, ai_rate_limit_per_minute=0, **kw)
    return TestClient(create_app(cfg), raise_server_exceptions=False)


def test_not_configured_is_ready():
    r = make().get("/api/health/ready")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "postgres": "not_configured"}


def test_liveness_ignores_database():
    # Unreachable database must not fail the liveness probe that Docker uses.
    with make(postgres_url=f"postgresql://u:{SECRET}@127.0.0.1:1/db", postgres_timeout_s=1) as c:
        assert c.get("/api/health").status_code == 200


def test_unreachable_database_is_503_without_leaking_credentials():
    # Postgres configured => auth is on; a static key authenticates without touching the (down) database.
    with make(postgres_url=f"postgresql://u:{SECRET}@127.0.0.1:1/db", postgres_timeout_s=1, api_keys="k" * 16) as c:
        r = c.get("/api/health/ready", headers={"Authorization": "Bearer " + "k" * 16})
    assert r.status_code == 503
    assert r.json() == {"status": "unavailable", "postgres": "unavailable"}
    assert SECRET not in r.text


def test_ready_with_working_pool():
    class Conn:
        def execute(self, _sql):
            return self

        def fetchone(self):
            return (1,)

    class Pool:
        @contextmanager
        def connection(self, timeout=None):
            yield Conn()

    c = make()
    c.app.state.pg = Pool()
    assert c.get("/api/health/ready").json() == {"status": "ok", "postgres": "ok"}


def test_readiness_requires_api_key_when_auth_on():
    c = make(api_keys="k" * 16)
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/health/ready").status_code == 401


@pytest.mark.parametrize("url", ["mysql://u:pw@h/db", "localhost:5432", "http://x"])
def test_bad_url_rejected_without_echo(url):
    with pytest.raises(ValidationError) as e:
        Settings(_env_file=None, postgres_url=url + SECRET)
    assert SECRET not in str(e.value)
    assert "AEGIS_POSTGRES_URL must start with" in str(e.value)


def test_url_not_in_settings_repr():
    assert SECRET not in repr(Settings(_env_file=None, postgres_url=f"postgresql://u:{SECRET}@h/db"))


@pytest.mark.skipif(not TEST_URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable PostgreSQL database")
def test_real_postgres_ready():
    with make(postgres_url=TEST_URL, api_keys="k" * 16) as c:
        assert c.get("/api/health/ready", headers={"Authorization": "Bearer " + "k" * 16}).json() == {"status": "ok", "postgres": "ok"}
