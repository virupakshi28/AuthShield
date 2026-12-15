from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class Role(str, Enum):
    admin = "admin"
    moderator = "moderator"
    user = "user"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=Role.user.value)
    is_active: Mapped[bool] = mapped_column(default=True)
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    resources: Mapped[list["LabResource"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    scans: Mapped[list["SecurityScan"]] = relationship(back_populates="owner")


class LabResource(Base):
    __tablename__ = "lab_resources"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    secret_note: Mapped[str] = mapped_column(Text)
    owner: Mapped[User] = relationship(back_populates="resources")


class SecurityScan(Base):
    __tablename__ = "security_scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    target_url: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(30), default="completed")
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    owner: Mapped["User | None"] = relationship(back_populates="scans")
    results: Mapped[list["ScanFinding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    endpoints: Mapped[list["DiscoveredEndpoint"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    authorization: Mapped["ScanAuthorization | None"] = relationship(back_populates="scan", cascade="all, delete-orphan", uselist=False)


class APIEndpoint(Base):
    __tablename__ = "api_endpoints"
    __table_args__ = (UniqueConstraint("method", "path", name="uq_endpoint_method_path"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(300))


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("security_scans.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(60))
    severity: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    endpoint: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), default="potential")
    scan: Mapped[SecurityScan] = relationship(back_populates="results")
    details: Mapped["FindingDetails | None"] = relationship(back_populates="finding", cascade="all, delete-orphan", uselist=False)


class DiscoveredEndpoint(Base):
    __tablename__ = "discovered_endpoints"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("security_scans.id", ondelete="CASCADE"), index=True)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(500))
    operation_id: Mapped[str] = mapped_column(String(200), default="")
    probe_status: Mapped[str] = mapped_column(String(40))
    anonymous_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    authenticated_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    authenticated_probe_status: Mapped[str] = mapped_column(
        String(30), default="not_provided", server_default="not_provided"
    )
    probe_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    alternate_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rate_limit_evidence: Mapped[str] = mapped_column(Text, default="")
    bola_evidence: Mapped[str] = mapped_column(Text, default="")
    scan: Mapped[SecurityScan] = relationship(back_populates="endpoints")


class ScanAuthorization(Base):
    __tablename__ = "scan_authorizations"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("security_scans.id", ondelete="CASCADE"), unique=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    confirmation_note: Mapped[str] = mapped_column(Text)
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    scan: Mapped[SecurityScan] = relationship(back_populates="authorization")


class FindingDetails(Base):
    __tablename__ = "finding_details"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("scan_findings.id", ondelete="CASCADE"), unique=True)
    impact: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    reproduction_steps: Mapped[str] = mapped_column(Text)
    request_evidence: Mapped[str] = mapped_column(Text)
    response_evidence: Mapped[str] = mapped_column(Text)
    finding: Mapped[ScanFinding] = relationship(back_populates="details")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(80), index=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
