"""Esquema común de activos y hallazgos, independiente del escáner."""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from socagent.common.tenants import RiskTier


class FindingStatus(StrEnum):
    NEW = "new"
    ACTIVE = "active"
    REOPENED = "reopened"
    FIXED = "fixed"


class Asset(BaseModel):
    asset_id: str  # id estable: "<escáner>:<id del escáner>"
    hostname: str | None = None
    ip: str | None = None
    os: str | None = None
    tags: list[str] = Field(default_factory=list)
    internet_facing: bool = False
    owner: str | None = None
    # 1 (baja) .. 5 (crítica). None = sin clasificar.
    criticality: int | None = None
    criticality_source: str | None = None  # cmdb, escáner, regla, cliente, por defecto


class Finding(BaseModel):
    finding_id: str
    tenant_id: str
    asset: Asset
    scanner: str
    scanner_vuln_id: str  # QID en Qualys, plugin id en Tenable
    title: str
    cves: list[str] = Field(default_factory=list)
    cvss_base: float | None = None  # preferimos CVSS v3
    scanner_severity: int | None = None  # 1..5 en Qualys
    solution: str | None = None
    exploit_public: bool = False
    status: FindingStatus = FindingStatus.ACTIVE
    first_found: datetime | None = None
    last_found: datetime | None = None
    evidence: str | None = None


class ThreatContext(BaseModel):
    epss: float | None = None  # probabilidad de explotación en 30 días (0..1)
    epss_percentile: float | None = None
    in_kev: bool = False
    kev_ransomware: bool = False
    kev_due_date: date | None = None


class ScoreBreakdown(BaseModel):
    base: float
    threat: float
    asset: float
    exposure: float
    total: float


class PrioritizedFinding(BaseModel):
    finding: Finding
    threat: ThreatContext
    score: ScoreBreakdown
    tier: RiskTier
    due_date: date
    rationale: str
    rationale_by: str  # "reglas" o "agente"
    needs_review: bool = False


class RemediationGroup(BaseModel):
    """Un ticket: una corrección para un propietario, que puede cerrar varias CVE."""

    group_id: str
    tenant_id: str
    owner: str
    fix_key: str
    title: str
    tier: RiskTier
    due_date: date
    findings: list[PrioritizedFinding]
    steps: str
    mitigation: str | None = None

    @property
    def cves(self) -> list[str]:
        return sorted({c for p in self.findings for c in p.finding.cves})

    @property
    def assets(self) -> list[str]:
        return sorted(
            {p.finding.asset.hostname or p.finding.asset.ip or p.finding.asset.asset_id
             for p in self.findings}
        )
