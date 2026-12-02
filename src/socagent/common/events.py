"""Sobre común de eventos del bus (contrato v1).

Todo mensaje entre módulos viaja dentro de un `Envelope`. El `tenant_id` es
obligatorio: ningún evento existe fuera del contexto de un cliente.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0"


class EventType(StrEnum):
    # M10 Gestión de vulnerabilidades
    VULN_FINDINGS_NORMALIZED = "vuln.findings.normalized"
    VULN_PRIORITIZED = "vuln.prioritized"
    VULN_EXPLOITATION_SUSPECTED = "vuln.exploitation.suspected"
    VULN_REMEDIATION_PROPOSED = "vuln.remediation.proposed"
    VULN_EXCEPTION_REQUESTED = "vuln.exception.requested"
    VULN_VERIFIED = "vuln.verified"
    # Análisis de vulnerabilidades por inventario tecnológico (Splunk + Falcon)
    TECH_INVENTORY_BUILT = "vuln.tech.inventory.built"
    TECH_VULNS_ANALYZED = "vuln.tech.analyzed"
    TECH_MITIGATION_PROPOSED = "vuln.tech.mitigation.proposed"


class TLP(StrEnum):
    CLEAR = "CLEAR"
    GREEN = "GREEN"
    AMBER = "AMBER"
    RED = "RED"


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Envelope(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    type: EventType
    schema_version: str = SCHEMA_VERSION
    tenant_id: str
    correlation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str | None = None
    produced_by: str
    timestamp: datetime = Field(default_factory=_now)
    tlp: TLP = TLP.AMBER
    payload: dict[str, Any] = Field(default_factory=dict)
