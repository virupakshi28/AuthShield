"""Create the initial AuthShield schema."""

import sqlalchemy as sa
from alembic import op

revision = "20261206_0001"
down_revision = None
branch_labels = None
depends_on = None

metadata = sa.MetaData()

users = sa.Table(
    "users",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("email", sa.String(255), nullable=False),
    sa.Column("password_hash", sa.String(255), nullable=False),
    sa.Column("role", sa.String(20), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.UniqueConstraint("email"),
    sa.Index("ix_users_email", "email"),
)
lab_resources = sa.Table(
    "lab_resources",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    sa.Column("name", sa.String(120), nullable=False),
    sa.Column("secret_note", sa.Text(), nullable=False),
    sa.Index("ix_lab_resources_owner_id", "owner_id"),
)
security_scans = sa.Table(
    "security_scans",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("target_url", sa.String(500), nullable=False),
    sa.Column("status", sa.String(30), nullable=False),
    sa.Column("findings_count", sa.Integer(), nullable=False),
    sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
)
api_endpoints = sa.Table(
    "api_endpoints",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("method", sa.String(10), nullable=False),
    sa.Column("path", sa.String(300), nullable=False),
    sa.UniqueConstraint("method", "path", name="uq_endpoint_method_path"),
)
scan_findings = sa.Table(
    "scan_findings",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("scan_id", sa.Integer(), sa.ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False),
    sa.Column("title", sa.String(200), nullable=False),
    sa.Column("category", sa.String(60), nullable=False),
    sa.Column("severity", sa.String(20), nullable=False),
    sa.Column("endpoint", sa.String(500), nullable=False),
    sa.Column("description", sa.Text(), nullable=False),
    sa.Column("evidence", sa.Text(), nullable=False),
    sa.Column("status", sa.String(30), nullable=False),
    sa.Index("ix_scan_findings_scan_id", "scan_id"),
)
discovered_endpoints = sa.Table(
    "discovered_endpoints",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("scan_id", sa.Integer(), sa.ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False),
    sa.Column("method", sa.String(10), nullable=False),
    sa.Column("path", sa.String(500), nullable=False),
    sa.Column("operation_id", sa.String(200), nullable=False),
    sa.Column("probe_status", sa.String(40), nullable=False),
    sa.Column("anonymous_status", sa.Integer()),
    sa.Column("authenticated_status", sa.Integer()),
    sa.Column("alternate_status", sa.Integer()),
    sa.Column("rate_limit_evidence", sa.Text(), nullable=False),
    sa.Column("bola_evidence", sa.Text(), nullable=False),
    sa.Index("ix_discovered_endpoints_scan_id", "scan_id"),
)
scan_authorizations = sa.Table(
    "scan_authorizations",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("scan_id", sa.Integer(), sa.ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False),
    sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    sa.Column("confirmation_note", sa.Text(), nullable=False),
    sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=False),
    sa.UniqueConstraint("scan_id"),
)
finding_details = sa.Table(
    "finding_details",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("finding_id", sa.Integer(), sa.ForeignKey("scan_findings.id", ondelete="CASCADE"), nullable=False),
    sa.Column("impact", sa.Text(), nullable=False),
    sa.Column("remediation", sa.Text(), nullable=False),
    sa.Column("reproduction_steps", sa.Text(), nullable=False),
    sa.Column("request_evidence", sa.Text(), nullable=False),
    sa.Column("response_evidence", sa.Text(), nullable=False),
    sa.UniqueConstraint("finding_id"),
)
audit_logs = sa.Table(
    "audit_logs",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
    sa.Column("event_type", sa.String(80), nullable=False),
    sa.Column("detail", sa.Text(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Index("ix_audit_logs_event_type", "event_type"),
    sa.Index("ix_audit_logs_created_at", "created_at"),
)
migration_created_tables = sa.Table(
    "authshield_migration_created_tables",
    metadata,
    sa.Column("table_name", sa.String(100), primary_key=True),
)


def upgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())
    created_tables: list[str] = []

    if migration_created_tables.name not in existing_tables:
        migration_created_tables.create(bind)
        created_tables.append(migration_created_tables.name)

    for table in metadata.sorted_tables:
        if table.name == migration_created_tables.name:
            continue
        if table.name in existing_tables:
            existing_columns = {
                column["name"]
                for column in sa.inspect(bind).get_columns(table.name)
            }
            expected_columns = set(table.c.keys())
            missing = expected_columns - existing_columns
            if missing:
                raise RuntimeError(
                    f"Existing table {table.name} is missing initial migration columns: "
                    f"{', '.join(sorted(missing))}. Restore the expected schema or apply the "
                    "versioned compatibility migrations before upgrading."
                )
            continue
        table.create(bind)
        created_tables.append(table.name)

    if created_tables:
        bind.execute(
            migration_created_tables.insert(),
            [{"table_name": table_name} for table_name in created_tables],
        )

def downgrade() -> None:
    bind = op.get_bind()
    if migration_created_tables.name not in sa.inspect(bind).get_table_names():
        return
    created_tables = list(bind.execute(
        sa.select(migration_created_tables.c.table_name)
    ).scalars())
    for table_name in reversed(created_tables):
        if table_name in sa.inspect(bind).get_table_names():
            op.drop_table(table_name)
