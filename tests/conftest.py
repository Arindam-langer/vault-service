import os

import psycopg2
from dotenv import load_dotenv
from psycopg2 import sql
from sqlalchemy.engine import make_url

# Point the app at a separate test database and a separate OpenBao key BEFORE
# importing it, so tests never touch dev data or the real master key.
# (load_dotenv doesn't override env vars that are already set, so the app's own
# load_dotenv() calls keep these values.)
load_dotenv()

_dev_url = make_url(os.environ["VAULT_DATABASE_URL"])
TEST_DB = f"{_dev_url.database}_test"
os.environ["VAULT_DATABASE_URL"] = _dev_url.set(database=TEST_DB).render_as_string(
    hide_password=False
)
os.environ["BAO_KEY_NAME"] = "vault-test-key"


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
from sqlmodel import Session, delete  # noqa: E402

from db.database import engine  # noqa: E402
from db.models import Token  # noqa: E402
from helper.openbao import DEFAULT_KEY, create_key, enable_transit  # noqa: E402
from main import app  # noqa: E402

TEST_KEY = DEFAULT_KEY  # "vault-test-key", set above


@pytest.fixture(scope="session")
def client():
    # openbao runs in -dev mode (in memory), so transit + the key may be gone
    # after a container restart. both calls are safe to repeat.
    enable_transit()
    create_key(TEST_KEY)
    with TestClient(app) as c:  # `with` runs the lifespan, which creates the tables
        yield c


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
