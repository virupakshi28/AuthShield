"""Add nullable ownership to security scans without assigning legacy owners."""

import sqlalchemy as sa
from alembic import op


revision = "20261214_0004"
down_revision = "20261214_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table(
        "security_scans",
        recreate="always" if op.get_bind().dialect.name == "sqlite" else "auto",
    ) as batch_op:
        batch_op.add_column(sa.Column("owner_id", sa.Integer(), nullable=True))
        batch_op.create_foreign_key(
            "fk_security_scans_owner_id_users",
            "users",
            ["owner_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_security_scans_owner_id", ["owner_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table(
        "security_scans",
        recreate="always" if op.get_bind().dialect.name == "sqlite" else "auto",
    ) as batch_op:
        batch_op.drop_index("ix_security_scans_owner_id")
        batch_op.drop_constraint("fk_security_scans_owner_id_users", type_="foreignkey")
        batch_op.drop_column("owner_id")
