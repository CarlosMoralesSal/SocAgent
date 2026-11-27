"""Flujo del módulo M10 para un cliente.

escáner -> normalizar y contextualizar activos -> priorizar -> plan de
remediación -> tickets (o modo sombra). Cada paso publica su evento en el bus
con el `tenant_id` del cliente.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime

from socagent.common.bus import EventBus
from socagent.common.events import Envelope, EventType
from socagent.common.tenants import TenantConfig
from socagent.vuln.adapters.base import ScannerAdapter
from socagent.vuln.criticality import CmdbLookup, enrich_asset, needs_confirmation
from socagent.vuln.models import Asset, PrioritizedFinding, RemediationGroup
from socagent.vuln.prioritizer import Prioritizer
from socagent.vuln.remediation import RemediationPlanner
from socagent.vuln.ticketing.base import TicketingAdapter

log = logging.getLogger(__name__)
PRODUCER = "vuln-m10@0.1.0"


@dataclass
class RunResult:
    tenant_id: str
    prioritized: list[PrioritizedFinding] = field(default_factory=list)
    groups: list[RemediationGroup] = field(default_factory=list)
    tickets: dict[str, str] = field(default_factory=dict)  # group_id -> ticket
    assets_to_confirm: list[Asset] = field(default_factory=list)

    def tier_counts(self) -> dict[str, int]:
        return dict(Counter(p.tier.value for p in self.prioritized))


class VulnPipeline:
    def __init__(
        self,
        tenant: TenantConfig,
        scanner: ScannerAdapter,
        prioritizer: Prioritizer,
        planner: RemediationPlanner,
        ticketing: TicketingAdapter,
        bus: EventBus,
        cmdb: CmdbLookup | None = None,
    ) -> None:
        self.tenant = tenant
        self.scanner = scanner
        self.prioritizer = prioritizer
        self.planner = planner
        self.ticketing = ticketing
        self.bus = bus
        self.cmdb = cmdb

    def _emit(self, type_: EventType, correlation_id: str, payload: dict) -> None:
        self.bus.publish(
            Envelope(
                type=type_,
                tenant_id=self.tenant.tenant_id,
                correlation_id=correlation_id,
                produced_by=PRODUCER,
                payload=payload,
            )
        )

    def run(self, since: datetime | None = None, today: date | None = None) -> RunResult:
        result = RunResult(tenant_id=self.tenant.tenant_id)
        run_id = f"{self.tenant.tenant_id}-{datetime.now():%Y%m%d%H%M%S}"

        # 1. Ingesta y contexto de activo (un enriquecimiento por activo).
        enriched: dict[str, Asset] = {}
        findings = []
        for f in self.scanner.fetch_findings(since):
            if f.tenant_id != self.tenant.tenant_id:
                raise ValueError("Hallazgo de otro cliente: se aborta para no mezclar datos")
            a = enriched.get(f.asset.asset_id)
            if a is None:
                a = enrich_asset(f.asset, self.tenant, self.cmdb)
                enriched[a.asset_id] = a
            findings.append(f.model_copy(update={"asset": a}))
        result.assets_to_confirm = [a for a in enriched.values() if needs_confirmation(a)]
        self._emit(
            EventType.VULN_FINDINGS_NORMALIZED,
            run_id,
            {"findings": len(findings), "assets": len(enriched), "scanner": self.scanner.name},
        )

        # 2. Priorización.
        result.prioritized = self.prioritizer.prioritize(findings, self.tenant, today)
        self._emit(
            EventType.VULN_PRIORITIZED,
            run_id,
            {
                "by_tier": result.tier_counts(),
                "needs_review": sum(p.needs_review for p in result.prioritized),
                "kev_open": sum(p.threat.in_kev for p in result.prioritized),
            },
        )

        # 3. Plan de remediación y tickets.
        result.groups = self.planner.plan(result.prioritized, self.tenant)
        for g in result.groups:
            try:
                result.tickets[g.group_id] = self.ticketing.create_ticket(g)
            except Exception:  # un ticket fallido no detiene el resto
                log.exception("No se pudo crear el ticket del grupo %s", g.group_id)
        self._emit(
            EventType.VULN_REMEDIATION_PROPOSED,
            run_id,
            {
                "groups": len(result.groups),
                "tickets_created": len(result.tickets),
                "ticketing": self.ticketing.name,
                "shadow_mode": self.tenant.shadow_mode,
            },
        )
        return result


def render_report(result: RunResult, tenant: TenantConfig) -> str:
    """Informe en Markdown para el analista (y, revisado, para el cliente)."""
    counts = result.tier_counts()
    lines = [
        f"# Vulnerabilidades · {tenant.name}",
        "",
        f"Hallazgos: {len(result.prioritized)} · "
        + " · ".join(f"{k}: {counts.get(k, 0)}" for k in ("critical", "high", "medium", "low")),
        f"Tickets propuestos: {len(result.groups)}"
        + (" (modo sombra, no enviados)" if tenant.shadow_mode else ""),
        "",
        "## Remediación por orden de prioridad",
        "",
        "| Prioridad | Fecha límite | Corrección | Equipos | CVE | Ticket |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for g in result.groups:
        lines.append(
            f"| {g.tier.value} | {g.due_date.isoformat()} | {g.title} | {len(g.assets)} | "
            f"{', '.join(g.cves[:5])}{' …' if len(g.cves) > 5 else ''} | {result.tickets.get(g.group_id, '-')} |"
        )
    review = [p for p in result.prioritized if p.needs_review]
    if review:
        lines += ["", "## Para revisar por el analista", ""]
        for p in review[:50]:
            lines.append(f"- **{p.finding.title}** en {p.finding.asset.hostname or p.finding.asset.ip}: {p.rationale}")
    if result.assets_to_confirm:
        lines += ["", "## Criticidad de activos a confirmar con el cliente", ""]
        lines += ["| Activo | Criticidad propuesta | Origen |", "| --- | --- | --- |"]
        for a in result.assets_to_confirm[:100]:
            lines.append(f"| {a.hostname or a.ip or a.asset_id} | {a.criticality} | {a.criticality_source} |")
    return "\n".join(lines) + "\n"
