from datetime import datetime, timezone
from uuid import uuid4


def create_uuid(prefix: str) -> str:
    return f"{prefix}_{uuid4()}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
