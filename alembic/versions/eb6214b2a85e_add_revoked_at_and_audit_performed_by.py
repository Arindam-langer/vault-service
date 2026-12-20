"""add revoked_at and audit performed_by

Revision ID: eb6214b2a85e
Revises: 0746955b8777
Create Date: 2026-12-20 13:58:54.247621

"""
from typing import Sequence, Union

import sqlalchemy as sa
import sqlmodel

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'eb6214b2a85e'
down_revision: Union[str, Sequence[str], None] = '0746955b8777'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # existing audit rows were all written by api keys, so fill them in, then drop the default
    op.add_column(
        "audit_log",
        sa.Column("performed_by", sqlmodel.sql.sqltypes.AutoString(), nullable=False, server_default="api_key"),
    )
    op.alter_column("audit_log", "performed_by", server_default=None)
    op.alter_column("audit_log", "api_key_id", existing_type=sa.VARCHAR(), nullable=True)

    # tokens that are already revoked start their retention window now
    op.add_column("token", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE token SET revoked_at = now() WHERE revoked")


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("token", "revoked_at")
    # system rows have no api key, they can't exist once api_key_id is required again
    op.execute("DELETE FROM audit_log WHERE api_key_id IS NULL")
    op.alter_column("audit_log", "api_key_id", existing_type=sa.VARCHAR(), nullable=False)
    op.drop_column("audit_log", "performed_by")
