import asyncio
import logging
import os

from dotenv import load_dotenv
from sqlmodel import Session

from db.database import engine
from db.tenant_crud import list_tenants
from db.token_crud import list_tokens_below_version, update_wrapped_dek
from helper.openbao import get_key_metadata, rewrap_dek

load_dotenv()
REWRAP_INTERVAL_SECONDS = int(os.getenv("REWRAP_INTERVAL_SECONDS") or 60 * 60)
REWRAP_BATCH_SIZE = 100

logger = logging.getLogger(__name__)


def rewrap_tenant_tokens(tenant_id: str, key_name: str) -> int:
    # no saved state: the tokens' key_version says what is left, so running this again
    # after a crash just finishes the rest
    rewrapped = 0
    try:
        with Session(engine) as session:
            latest = get_key_metadata(key_name)["latest_version"]
            while True:
                tokens = list_tokens_below_version(session, tenant_id, latest, REWRAP_BATCH_SIZE)
                if not tokens:
                    break
                saved = 0
                for token in tokens:
                    new_dek, new_version = rewrap_dek(token.encrypted_dek, key_name)
                    # false = a read's lazy rewrap got there first, nothing to do
                    if update_wrapped_dek(session, token.token_id, token.key_version, new_dek, new_version):
                        saved += 1
                rewrapped += saved
                # a whole batch with no saves means we'd loop on the same rows forever
                if saved == 0:
                    break
    except Exception:
        # caught here so one tenant failing doesn't stop the loop for the others.
        # whatever is left gets picked up on the next run
        logger.exception("Rewrap failed", extra={"tenant_id": tenant_id})
        return rewrapped

    if rewrapped:
        logger.info("Rewrapped tokens", extra={"tenant_id": tenant_id, "count": rewrapped})
    return rewrapped


def rewrap_all_tenants() -> int:
    with Session(engine) as session:
        tenants = list_tenants(session)
    return sum(rewrap_tenant_tokens(t.tenant_id, t.kms_key_name) for t in tenants)


async def rewrap_loop() -> None:
    # runs at startup (finishes anything a crash left behind), then every interval
    while True:
        count = await asyncio.to_thread(rewrap_all_tenants)
        logger.info("Rewrap check rewrapped %d tokens", count)
        await asyncio.sleep(REWRAP_INTERVAL_SECONDS)
