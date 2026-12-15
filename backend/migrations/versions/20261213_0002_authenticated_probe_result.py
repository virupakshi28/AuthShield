"""Persist primary authenticated probe outcomes."""

import sqlalchemy as sa
from alembic import op

revision = "20261213_0002"
down_revision = "20261206_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "discovered_endpoints",
        sa.Column(
            "authenticated_probe_status",
            sa.String(length=30),
            server_default="not_provided",
            nullable=False,
        ),
    )
    op.add_column(
        "discovered_endpoints",
        sa.Column("probe_error", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("discovered_endpoints", "probe_error")
    op.drop_column("discovered_endpoints", "authenticated_probe_status")
