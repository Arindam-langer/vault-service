import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from db.database import create_db_and_tables
from routers import (
    apikey_route,
    audit_route,
    key_lifecycle_route,
    route,
    tenant_route,
    token_route,
)
from services.cleanup_service import cleanup_loop
from services.rewrap_service import rewrap_loop

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting application")
    create_db_and_tables()
    cleanup_task = asyncio.create_task(cleanup_loop())
    rewrap_task = asyncio.create_task(rewrap_loop())
    yield
    cleanup_task.cancel()
    rewrap_task.cancel()
    logger.info("Shutting down application")


app = FastAPI(
    lifespan=lifespan,
)

app.include_router(route.router)
app.include_router(token_route.router)
app.include_router(key_lifecycle_route.router)
app.include_router(tenant_route.router)
app.include_router(apikey_route.router)
app.include_router(audit_route.router)
