"""Modelos del análisis por tecnología.

Cada dato lleva su procedencia (`SourceRef`): el informe debe poder citar de
dónde sale cada activo, cada versión, cada CVE y cada PoC.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class SourceRef(BaseModel):
    """Procedencia de un dato. `system`: splunk, falcon-discover, falcon-spotlight,
    nvd, cisa-kev, epss, exploit-db, metasploit, github, mapeo-cpe..."""

    system: str
    detail: str  # nombre de la búsqueda de Splunk, endpoint de la API, URL...
    record_id: str | None = None
    observed_at: datetime | None = None
    url: str | None = None

    def label(self) -> str:
        return f"{self.system}:{self.detail}"


# --------------------------------------------------------------------- inventario


class InventoryRecord(BaseModel):
    """Una observación cruda de una fuente (un host, o un software en un host)."""

    kind: str  # "asset" | "software"
    source: SourceRef
    hostname: str | None = None
    ips: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    serial: str | None = None
    falcon_aid: str | None = None
    os: str | None = None
    owner: str | None = None
    criticality: int | None = None  # 1..5
    internet_facing: bool | None = None
    tags: list[str] = Field(default_factory=list)
    # Solo software
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    last_seen: datetime | None = None


class SpotlightFinding(BaseModel):
    """Vulnerabilidad ya detectada por Falcon Spotlight en un host."""

    record_id: str
    falcon_aid: str
    hostname: str | None = None
    cve: str
    cvss: float | None = None
    severity: str | None = None
    vector: str | None = None
    description: str | None = None
    exploit_status: int | None = None  # 0 sin probar, 30 disponible, 60 fácil, 90 activo
    exprt_rating: str | None = None
    is_kev: bool | None = None
    product_name_version: str | None = None
    remediations: list[dict] = Field(default_factory=list)  # {title, action, link}
    internet_facing: bool | None = None
    criticality: int | None = None
    status: str = "open"
    source: SourceRef


class Installation(BaseModel):
    """Software instalado en un activo consolidado, con la versión elegida."""

    asset_id: str
    version: str | None
    version_source: SourceRef | None
    sources: list[SourceRef] = Field(default_factory=list)
    other_versions: dict[str, str] = Field(default_factory=dict)  # fuente -> versión distinta
    distro_package: bool = False


class ConsolidatedAsset(BaseModel):
    asset_id: str
    hostnames: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    falcon_aid: str | None = None
    os: str | None = None
    owner: str | None = None
    criticality: int | None = None
    internet_facing: bool = False
    sources: list[SourceRef] = Field(default_factory=list)

    @property
    def name(self) -> str:
        return (self.hostnames or self.ips or [self.asset_id])[0]

    @property
    def source_systems(self) -> set[str]:
        return {s.system.split("-")[0] for s in self.sources}


class Technology(BaseModel):
    """Producto + versión normalizados con sus instalaciones."""

    key: str  # vendor|product|version
    vendor: str
    product: str
    version: str | None
    display_name: str
    installations: list[Installation] = Field(default_factory=list)
    cpe: str | None = None  # "vendor:product" en el diccionario CPE de NVD
    cpe_source: SourceRef | None = None
    cpe_confidence: str | None = None  # alta (mapeo curado), media (búsqueda NVD)

    @property
    def asset_ids(self) -> list[str]:
        return sorted({i.asset_id for i in self.installations})

    @property
    def label(self) -> str:
        """Nombre para mostrar con la versión, sin repetirla si ya va en el nombre."""
        if not self.version or self.version in self.display_name:
            return self.display_name
        return f"{self.display_name} {self.version}"


class Inventory(BaseModel):
    tenant_id: str
    assets: dict[str, ConsolidatedAsset] = Field(default_factory=dict)
    technologies: dict[str, Technology] = Field(default_factory=dict)
    spotlight: list[SpotlightFinding] = Field(default_factory=list)
    queries: list[dict] = Field(default_factory=list)  # {fuente, consulta, filas}
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- CVE y PoC


class AffectedRange(BaseModel):
    criteria: str
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None
    conditional: bool = False  # la configuración exige otra condición (AND)

    def describe(self) -> str:
        parts = []
        if self.start_including:
            parts.append(f">= {self.start_including}")
        if self.start_excluding:
            parts.append(f"> {self.start_excluding}")
        if self.end_including:
            parts.append(f"<= {self.end_including}")
        if self.end_excluding:
            parts.append(f"< {self.end_excluding}")
        if not parts:
            ver = self.criteria.split(":")[5] if self.criteria.count(":") >= 5 else "*"
            parts.append(ver if ver not in ("*", "-") else "todas")
        return " ".join(parts) + (" (condicional)" if self.conditional else "")


class CveRecord(BaseModel):
    cve: str
    description: str | None = None
    cvss: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    severity: str | None = None
    attack_vector: str | None = None  # NETWORK, ADJACENT, LOCAL, PHYSICAL
    published: date | None = None
    references: list[dict] = Field(default_factory=list)  # {url, tags}
    ranges: list[AffectedRange] = Field(default_factory=list)
    source: SourceRef


class Reliability(StrEnum):
    ALTA = "alta"
    MEDIA = "media"
    BAJA = "baja"


class ExploitRef(BaseModel):
    """Referencia a un PoC/exploit público. Nunca se descarga ni se ejecuta."""

    cve: str
    title: str
    url: str
    source: str  # exploit-db, metasploit, github, nvd-ref, falcon-spotlight
    reliability: Reliability
    reliability_reason: str
    published: date | None = None


class Detection(StrEnum):
    CONFIRMADA = "confirmada"  # inventario + Spotlight
    SPOTLIGHT = "solo-spotlight"  # Falcon la ve; el inventario no la explica
    INFERIDA = "inferida"  # por versión, activo sin cobertura de Spotlight
    NO_CONFIRMADA = "no-confirmada"  # por versión, pero Spotlight no la reporta en ese host


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class TechVuln(BaseModel):
    """Una CVE en una tecnología concreta, con sus activos afectados."""

    tech_key: str
    cve: str
    record: CveRecord | None = None
    cvss: float | None = None
    in_kev: bool = False
    kev_ransomware: bool = False
    kev_due_date: date | None = None
    kev_required_action: str | None = None
    epss: float | None = None
    falcon_exploit_status: int | None = None
    falcon_exprt: str | None = None
    affected_ranges: list[str] = Field(default_factory=list)
    fixed_version: str | None = None
    assets: dict[str, Detection] = Field(default_factory=dict)  # asset_id -> detección
    exploits: list[ExploitRef] = Field(default_factory=list)
    falcon_remediations: list[dict] = Field(default_factory=list)
    confidence_notes: list[str] = Field(default_factory=list)
    priority: Priority = Priority.P4
    score: float = 0.0
    sources: list[SourceRef] = Field(default_factory=list)

    @property
    def best_exploit(self) -> ExploitRef | None:
        order = {Reliability.ALTA: 0, Reliability.MEDIA: 1, Reliability.BAJA: 2}
        return min(self.exploits, key=lambda e: order[e.reliability], default=None)


class ApprovalState(StrEnum):
    PENDIENTE = "pendiente"
    APROBADA = "aprobada"
    RECHAZADA = "rechazada"


class Recommendation(BaseModel):
    """Propuesta de mitigación por tecnología. Nada se aplica sin doble aprobación."""

    tech_key: str
    summary: str
    steps: list[str] = Field(default_factory=list)
    temporary_mitigation: str | None = None
    validation: str | None = None
    risk_of_change: str | None = None
    references: list[str] = Field(default_factory=list)
    written_by: str = "reglas"  # reglas | agente
    analyst_approval: ApprovalState = ApprovalState.PENDIENTE
    client_approval: ApprovalState = ApprovalState.PENDIENTE

    @property
    def can_apply(self) -> bool:
        return (
            self.analyst_approval == ApprovalState.APROBADA
            and self.client_approval == ApprovalState.APROBADA
        )
