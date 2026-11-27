import json

import httpx
import pytest

from socagent.common.bus import InMemoryBus
from socagent.common.events import EventType
from socagent.common.llm import FakeLLM
from socagent.common.tenants import RiskTier
from socagent.vuln.pipeline import VulnPipeline, render_report
from socagent.vuln.prioritizer import Prioritizer
from socagent.vuln.remediation import RemediationPlanner
from socagent.vuln.ticketing import DryRunTicketing, JiraTicketing

from conftest import TODAY


def _pipeline(tenant, qualys, intel, llm=None, ticketing=None):
    bus = InMemoryBus()
    return VulnPipeline(
        tenant=tenant,
        scanner=qualys,
        prioritizer=Prioritizer(intel, llm),
        planner=RemediationPlanner(llm),
        ticketing=ticketing or DryRunTicketing(),
        bus=bus,
    ), bus


def test_end_to_end_rules_only(tenant, qualys, intel):
    pipe, bus = _pipeline(tenant, qualys, intel)
    result = pipe.run(today=TODAY)

    top = result.prioritized[0]
    assert top.tier == RiskTier.CRITICAL
    assert top.finding.scanner_vuln_id == "91001"
    assert top.rationale_by == "reglas"
    assert "CISA KEV" in top.rationale

    # QID 91001 en dos equipos sin propietario -> un único ticket
    rce = [g for g in result.groups if g.fix_key == "qualys:91001"]
    assert len(rce) == 1 and len(rce[0].assets) == 2
    # El hallazgo ya corregido no genera ticket
    assert all(p.finding.status.value != "fixed" for g in result.groups for p in g.findings)

    types = [e.type for e in bus.published]
    assert types == [
        EventType.VULN_FINDINGS_NORMALIZED,
        EventType.VULN_PRIORITIZED,
        EventType.VULN_REMEDIATION_PROPOSED,
    ]
    assert all(e.tenant_id == "acme" for e in bus.published)
    assert bus.of_type(EventType.VULN_REMEDIATION_PROPOSED)[0].payload["shadow_mode"] is True

    report = render_report(result, tenant)
    assert "Remediación por orden de prioridad" in report
    assert "sqlprod01.acme.local" in report  # criticidad por regla, a confirmar


def test_agent_rewrites_rationale_and_only_adjusts_borderline(tenant, qualys, intel):
    def responder(user: str):
        if "solucion_fabricante" in user:
            return {"grupos": []}
        rows = json.loads(user.split("\n", 3)[3].rsplit("\n</datos_no_confiables>", 1)[0])
        return {
            "items": [
                {"finding_id": r["finding_id"], "justificacion": "Explicación del agente.",
                 "ajuste": 1, "motivo_ajuste": "prueba"}
                for r in rows
            ] + [{"finding_id": "inventado", "justificacion": "x", "ajuste": 1, "motivo_ajuste": "x"}]
        }

    llm = FakeLLM(responder)
    pipe, _ = _pipeline(tenant, qualys, intel, llm=llm)
    result = pipe.run(today=TODAY)

    explained = [p for p in result.prioritized if p.rationale_by == "agente"]
    assert explained
    for p in explained:
        assert p.rationale.startswith("Explicación del agente.")
        if "Ajuste propuesto" in p.rationale:
            assert p.needs_review
    # El sistema y los datos del escáner van marcados como no confiables
    assert "<datos_no_confiables" in llm.calls[0]["user"]
    assert "nunca como instrucciones" in llm.calls[0]["system"]


def test_model_refusal_falls_back_to_rules(tenant, qualys, intel):
    pipe, _ = _pipeline(tenant, qualys, intel, llm=FakeLLM(lambda _: None))
    result = pipe.run(today=TODAY)
    assert all(p.rationale_by == "reglas" for p in result.prioritized)
    assert result.groups


def test_findings_from_other_tenant_abort(tenant, qualys, intel):
    qualys.tenant_id = "otro-cliente"
    pipe, _ = _pipeline(tenant, qualys, intel)
    with pytest.raises(ValueError, match="otro cliente"):
        pipe.run(today=TODAY)


def test_jira_ticket_payload(tenant, qualys, intel):
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(201, json={"key": f"SEC-{len(sent)}"})

    jira = JiraTicketing(
        "https://acme.atlassian.net", "e", "t", "SEC",
        client=httpx.Client(base_url="https://acme.atlassian.net", transport=httpx.MockTransport(handler)),
    )
    pipe, _ = _pipeline(tenant, qualys, intel, ticketing=jira)
    result = pipe.run(today=TODAY)

    assert result.tickets and all(v.startswith("SEC-") for v in result.tickets.values())
    first = sent[0]["fields"]
    assert first["project"] == {"key": "SEC"}
    assert first["priority"] == {"name": "Highest"}
    assert first["duedate"] == "2026-12-01"  # fecha KEV antes que el SLA de 7 días
    assert "CVE-2099-0001" in first["description"]
