"""Add account activity and JWT token version controls."""

import sqlalchemy as sa
from alembic import op


revision = "20261214_0003"
down_revision = "20261213_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("users")}
    if "is_active" not in columns:
        op.add_column(
            "users",
            sa.Column(
                "is_active",
                sa.Boolean(),
                nullable=False,
                server_default=sa.true(),
            ),
        )
        if bind.dialect.name != "sqlite":
            op.alter_column("users", "is_active", server_default=None)
    if "token_version" not in columns:
        op.add_column(
            "users",
            sa.Column(
                "token_version",
                sa.Integer(),
                nullable=False,
                server_default="0",
            ),
        )
        if bind.dialect.name != "sqlite":
            op.alter_column("users", "token_version", server_default=None)


def downgrade() -> None:
    bind = op.get_bind()
    columns = {
        column["name"]
        for column in sa.inspect(bind).get_columns("users")
    }
    if "token_version" in columns:
        op.drop_column("users", "token_version")
    if "is_active" in columns:
        op.drop_column("users", "is_active")
