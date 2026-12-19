import os

import psycopg2
from dotenv import load_dotenv
from psycopg2 import sql
from sqlalchemy.engine import make_url

# Point the app at a separate test database BEFORE importing it, so tests never
# touch dev data. (load_dotenv doesn't override env vars that are already set, so
# the app's own load_dotenv() calls keep this value.)
# Each test tenant gets its own OpenBao key through POST /v1/tenants, same as real
# tenants, and those keys are deleted at the end of the run.
load_dotenv()

_dev_url = make_url(os.environ["VAULT_DATABASE_URL"])
TEST_DB = f"{_dev_url.database}_test"
os.environ["VAULT_DATABASE_URL"] = _dev_url.set(database=TEST_DB).render_as_string(
    hide_password=False
)


def _create_test_db() -> None:
    conn = psycopg2.connect(
        host=_dev_url.host,
        port=_dev_url.port,
        user=_dev_url.username,
        password=_dev_url.password,
        dbname="postgres",
    )
    conn.autocommit = True  # CREATE DATABASE can't run inside a transaction
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB,))
        if cur.fetchone() is None:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(TEST_DB)))
    conn.close()


_create_test_db()

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, SQLModel, delete  # noqa: E402

from db.database import engine  # noqa: E402
from db.models import Token  # noqa: E402
from helper.openbao import TIMEOUT, _session, _url, enable_transit  # noqa: E402
from main import app  # noqa: E402

ADMIN = {"X-Admin-Token": os.environ["VAULT_ADMIN_TOKEN"]}
ALL_TOKEN_PERMS = ["tokens:create", "tokens:read", "tokens:delete", "encryption:rotate"]


def _delete_openbao_key(key_name: str) -> None:
    _session.post(
        _url(f"transit/keys/{key_name}/config"),
        json={"deletion_allowed": True},
        timeout=TIMEOUT,
    ).raise_for_status()
    _session.delete(
        _url(f"transit/keys/{key_name}"), timeout=TIMEOUT
    ).raise_for_status()


@pytest.fixture(scope="session")
def client():
    # openbao runs in -dev mode (in memory), so transit may be gone after a restart
    enable_transit()
    # fresh tables every run, the test db is throwaway
    SQLModel.metadata.drop_all(engine)
    with TestClient(app) as c:  # `with` runs the lifespan, which creates the tables
        yield c


def _make_tenant(client, name: str, permissions: list[str]) -> dict:
    """a tenant through the real admin route (so it gets its own openbao key),
    plus an api key for it. gives back the ids and the auth header."""
    res = client.post("/v1/tenants", json={"tenant_name": name}, headers=ADMIN)
    assert res.status_code == 201, res.text
    tenant = res.json()

    res = client.post(
        f"/v1/tenants/{tenant['tenant_id']}/api-keys",
        json={"key_name": f"{name} key", "permissions": permissions},
        headers=ADMIN,
    )
    assert res.status_code == 201, res.text
    tenant["headers"] = {"Authorization": f"Bearer {res.json()['api_key']}"}
    return tenant


@pytest.fixture(scope="session")
def tenant_a(client):
    tenant = _make_tenant(client, "tenant a", ALL_TOKEN_PERMS)
    yield tenant
    _delete_openbao_key(tenant["kms_key_name"])


@pytest.fixture(scope="session")
def tenant_b(client):
    tenant = _make_tenant(client, "tenant b", ALL_TOKEN_PERMS)
    yield tenant
    _delete_openbao_key(tenant["kms_key_name"])


@pytest.fixture(autouse=True)
def clean_tokens(client):
    with Session(engine) as s:
        s.exec(delete(Token))
        s.commit()
    yield


@pytest.fixture
def get_row():
    """Read a token row straight from the db, with a fresh session (no stale cache)."""

    def _get(token_id: str) -> Token | None:
        with Session(engine) as s:
            return s.get(Token, token_id)

    return _get
