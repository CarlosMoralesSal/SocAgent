"""Registro de clientes (tenants).

Cada cliente declara qué escáner y qué sistema de tickets usa, dónde están sus
credenciales (ruta en AWS Secrets Manager, nunca el secreto en claro), su SLA
de remediación y sus reglas de criticidad para cuando no hay CMDB.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, Field


class ScannerKind(StrEnum):
    QUALYS = "qualys"
    TENABLE = "tenable"


class TicketingKind(StrEnum):
    JIRA = "jira"
    SERVICENOW = "servicenow"
    NONE = "none"


class RiskTier(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScannerConfig(BaseModel):
    kind: ScannerKind
    base_url: str
    secret_ref: str  # p. ej. "arn:aws:secretsmanager:...:secret:socagent/acme/qualys"


class TicketingConfig(BaseModel):
    kind: TicketingKind = TicketingKind.NONE
    base_url: str | None = None
    secret_ref: str | None = None
    project_key: str | None = None  # Jira
    table: str | None = None  # ServiceNow (incident, sn_vul_vulnerable_item...)


class SplunkSearch(BaseModel):
    """Búsqueda de inventario parametrizable.

    `spl` admite marcadores {index_windows}, {index_unix}, {asset_lookup}... que
    se rellenan con `SplunkConfig.params`. Los resultados deben devolver al menos
    `host`; las de software además `product` y, si se conoce, `version` y `vendor`.
    """

    name: str
    kind: str = Field(pattern="^(software|asset)$")
    spl: str
    enabled: bool = True


class SplunkConfig(BaseModel):
    base_url: str  # https://splunk.cliente.local:8089 (puerto de gestión/REST)
    secret_ref: str  # {"token": "..."} o {"username": "...", "password": "..."}
    verify_tls: bool | str = True  # True, False o ruta a un bundle de CA
    app: str = "search"
    earliest: str = "-7d"
    # Valores para los marcadores de las búsquedas por defecto.
    params: dict[str, str] = Field(
        default_factory=lambda: {
            "index_windows": "windows",
            "index_unix": "os",
            "asset_lookup": "asset_lookup_by_str",
        }
    )
    # Si se indica, sustituye a las búsquedas por defecto (techvuln/sources/splunk.py).
    searches: list[SplunkSearch] | None = None
    extra_searches: list[SplunkSearch] = Field(default_factory=list)


class FalconConfig(BaseModel):
    # us-1: https://api.crowdstrike.com · us-2: https://api.us-2.crowdstrike.com
    # eu-1: https://api.eu-1.crowdstrike.com · gov: https://api.laggar.gcw.crowdstrike.com
    base_url: str = "https://api.eu-1.crowdstrike.com"
    secret_ref: str  # {"client_id": "...", "client_secret": "..."}
    # MSSP (Flight Control): CID hijo del cliente si la API key es del CID padre.
    member_cid: str | None = None
    lookback_days: int = 30
    use_discover: bool = True
    use_spotlight: bool = True


class InventorySources(BaseModel):
    splunk: SplunkConfig | None = None
    falcon: FalconConfig | None = None


class CriticalityRule(BaseModel):
    """Regla para inferir criticidad cuando el cliente no tiene CMDB."""

    match_hostname_regex: str | None = None
    match_ip_cidr: str | None = None
    match_os_regex: str | None = None
    match_tag: str | None = None
    criticality: int = Field(ge=1, le=5)
    reason: str


class TenantConfig(BaseModel):
    tenant_id: str
    name: str
    scanner: ScannerConfig | None = None  # M10: no todos los clientes tienen escáner
    inventory: InventorySources | None = None  # Análisis por tecnología (Splunk/Falcon)
    ticketing: TicketingConfig = TicketingConfig()
    has_cmdb: bool = False
    # Días para remediar según nivel de riesgo.
    sla_days: dict[RiskTier, int] = Field(
        default_factory=lambda: {
            RiskTier.CRITICAL: 7,
            RiskTier.HIGH: 30,
            RiskTier.MEDIUM: 90,
            RiskTier.LOW: 180,
        }
    )
    criticality_rules: list[CriticalityRule] = Field(default_factory=list)
    # Criticidades ya confirmadas por el cliente: asset_id -> 1..5
    confirmed_criticality: dict[str, int] = Field(default_factory=dict)
    shadow_mode: bool = True  # en modo sombra no se crean tickets reales


class TenantRegistry:
    def __init__(self, tenants: list[TenantConfig]) -> None:
        self._by_id = {t.tenant_id: t for t in tenants}

    @classmethod
    def from_yaml(cls, path: str | Path) -> "TenantRegistry":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls([TenantConfig.model_validate(t) for t in data.get("tenants", [])])

    def get(self, tenant_id: str) -> TenantConfig:
        try:
            return self._by_id[tenant_id]
        except KeyError as exc:
            raise KeyError(f"Cliente desconocido: {tenant_id}") from exc

    def all(self) -> list[TenantConfig]:
        return list(self._by_id.values())
