"""Flujo completo para un cliente.

Splunk + Falcon -> inventario consolidado -> CVE (NVD) + reconciliación con
Spotlight -> KEV/EPSS -> PoC -> prioridad -> recomendaciones (propuestas) ->
informe. Publica eventos en el bus con el `tenant_id` del cliente.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from socagent.common.bus import EventBus
from socagent.common.events import Envelope, EventType
from socagent.common.tenants import TenantConfig
from socagent.techvuln.agent import TechVulnAgent
from socagent.techvuln.analysis import AnalysisResult, Analyzer
from socagent.techvuln.consolidate import consolidate
from socagent.techvuln.models import InventoryRecord, Recommendation, SpotlightFinding
from socagent.techvuln.sources.falcon import FalconClient
from socagent.techvuln.sources.splunk import SplunkClient

log = logging.getLogger(__name__)
PRODUCER = "techvuln@0.1.0"


@dataclass
class TechVulnRun:
    tenant: TenantConfig
    analysis: AnalysisResult
    recommendations: dict[str, Recommendation] = field(default_factory=dict)
    summary: str = ""
    summary_by: str = "reglas"
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    sources_ok: bool = True


class TechVulnPipeline:
    def __init__(
        self,
        tenant: TenantConfig,
        analyzer: Analyzer,
        agent: TechVulnAgent,
        bus: EventBus,
        *,
        splunk: SplunkClient | None = None,
        falcon: FalconClient | None = None,
    ) -> None:
        if splunk is None and falcon is None:
            raise ValueError("Hace falta al menos una fuente de inventario (Splunk o Falcon)")
        self.tenant, self.analyzer, self.agent, self.bus = tenant, analyzer, agent, bus
        self.splunk, self.falcon = splunk, falcon

    def _emit(self, type_: EventType, run_id: str, payload: dict) -> None:
        self.bus.publish(Envelope(type=type_, tenant_id=self.tenant.tenant_id, correlation_id=run_id,
                                  produced_by=PRODUCER, payload=payload))

    def run(self) -> TechVulnRun:
        run_id = f"{self.tenant.tenant_id}-tech-{datetime.now():%Y%m%d%H%M%S}"
        records: list[InventoryRecord] = []
        spotlight: list[SpotlightFinding] = []
        queries: list[dict] = []
        if self.splunk:
            r, q = self.splunk.collect()
            records += r
            queries += q
        if self.falcon:
            r, s, q = self.falcon.collect()
            records += r
            spotlight += s
            queries += q

        inv = consolidate(self.tenant.tenant_id, records, spotlight)
        inv.queries = queries
        failed = [q for q in queries if q.get("error")]
        sources_ok = len(failed) < len(queries)
        if failed:
            inv.warnings.insert(0, f"{len(failed)} de {len(queries)} consultas de inventario fallaron: "
                                   "el inventario puede estar incompleto (ver anexo).")
        self._emit(EventType.TECH_INVENTORY_BUILT, run_id, {
            "assets": len(inv.assets), "technologies": len(inv.technologies),
            "spotlight_findings": len(spotlight), "queries": queries,
        })

        result = self.analyzer.analyze(inv)
        self._emit(EventType.TECH_VULNS_ANALYZED, run_id, {
            "cves": len({v.cve for v in result.vulns}),
            "by_priority": {p: sum(1 for v in result.vulns if v.priority.value == p) for p in ("P1", "P2", "P3", "P4")},
            "kev": len({v.cve for v in result.vulns if v.in_kev}),
            "unmapped_technologies": len(result.unmapped),
        })

        run = TechVulnRun(tenant=self.tenant, analysis=result, sources_ok=sources_ok)
        run.recommendations = self.agent.recommend(result)
        run.summary, run.summary_by = self.agent.summary(result)
        self._emit(EventType.TECH_MITIGATION_PROPOSED, run_id, {
            "recommendations": len(run.recommendations),
            "by_agent": sum(1 for r in run.recommendations.values() if r.written_by == "agente"),
            "pending_approval": "analista+cliente",
        })
        return run
