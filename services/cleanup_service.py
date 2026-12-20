import asyncio
import logging
import os
from datetime import timedelta

from dotenv import load_dotenv
from sqlmodel import Session, delete

from db.database import engine
from db.models import AuditLog, Token
from helper.helper import create_uuid, utcnow
from models.models import AuditOperation, AuditResult, PerformedBy

load_dotenv()
TOKEN_RETENTION_SECONDS = int(os.getenv("TOKEN_RETENTION_SECONDS") or 30 * 24 * 60 * 60)
CLEANUP_INTERVAL_SECONDS = int(os.getenv("CLEANUP_INTERVAL_SECONDS") or 60 * 60)

logger = logging.getLogger(__name__)


def delete_expired_tokens(session: Session) -> int:
    cutoff = utcnow() - timedelta(seconds=TOKEN_RETENTION_SECONDS)

    # RETURNING gives back only the rows this delete removed
    deleted = session.exec(
        delete(Token)
        .where(Token.revoked, Token.revoked_at < cutoff)
        .returning(Token.token_id, Token.tenant_id)
    ).all()

    for token_id, tenant_id in deleted:
        session.add(
            AuditLog(
                event_id=create_uuid("event"),
                tenant_id=tenant_id,
                performed_by=PerformedBy.SYSTEM.value,
                operation=AuditOperation.TOKENS_DELETE.value,
                token_id=token_id,
                result=AuditResult.SUCCESS.value,
            )
        )

    # the deletes and their audit rows are saved together, or not at all
    session.commit()
    return len(deleted)


def run_cleanup() -> int:
    with Session(engine) as session:
        return delete_expired_tokens(session)


async def cleanup_loop() -> None:
    while True:
        try:
            # the db code blocks, so it runs in a thread and the app keeps serving requests
            count = await asyncio.to_thread(run_cleanup)
            logger.info("Cleanup deleted %d expired tokens", count)
        except Exception:
            logger.exception("Cleanup failed")
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
