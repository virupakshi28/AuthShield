"""Add finding confidence levels."""

import sqlalchemy as sa
from alembic import op

revision = "20261206_0002"
down_revision = "20261206_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_findings",
        sa.Column("confidence", sa.String(length=20), nullable=False, server_default="medium"),
    )


def downgrade() -> None:
    op.drop_column("scan_findings", "confidence")
