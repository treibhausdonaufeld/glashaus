"""Per-account UI theme (auto / light / dark).

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("account") as batch:
        batch.add_column(
            sa.Column("ui_theme", sa.String(10), nullable=False, server_default="auto")
        )


def downgrade() -> None:
    with op.batch_alter_table("account") as batch:
        batch.drop_column("ui_theme")
