"""Línea de comandos.

    socagent vuln run --tenants config/tenants.yaml --tenant acme [--since 2026-11-01]
                      [--no-llm] [--live-tickets] [--report informe.md]
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime
from pathlib import Path

from socagent.common.bus import InMemoryBus
from socagent.common.secrets import AwsSecretsManager, EnvSecrets, SecretProvider
from socagent.common.tenants import ScannerKind, TenantConfig, TenantRegistry, TicketingKind
from socagent.vuln.adapters.qualys import QualysAdapter
from socagent.vuln.intel import PublicThreatIntel
from socagent.vuln.pipeline import VulnPipeline, render_report
from socagent.vuln.prioritizer import Prioritizer
from socagent.vuln.remediation import RemediationPlanner
from socagent.vuln.ticketing import DryRunTicketing, JiraTicketing, ServiceNowTicketing


def build_scanner(tenant: TenantConfig, secrets: SecretProvider):
    creds = secrets.get(tenant.scanner.secret_ref)
    if tenant.scanner.kind == ScannerKind.QUALYS:
        return QualysAdapter(tenant.tenant_id, tenant.scanner.base_url, creds["username"], creds["password"])
    raise NotImplementedError(f"Adaptador {tenant.scanner.kind} aún no implementado")


def build_ticketing(tenant: TenantConfig, secrets: SecretProvider, live: bool):
    t = tenant.ticketing
    if not live or tenant.shadow_mode or t.kind == TicketingKind.NONE:
        return DryRunTicketing()
    creds = secrets.get(t.secret_ref or "")
    if t.kind == TicketingKind.JIRA:
        return JiraTicketing(t.base_url or "", creds["email"], creds["api_token"], t.project_key or "")
    if t.kind == TicketingKind.SERVICENOW:
        return ServiceNowTicketing(t.base_url or "", creds["username"], creds["password"], table=t.table or "incident")
    raise NotImplementedError(t.kind)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="socagent")
    sub = parser.add_subparsers(dest="module", required=True)
    vuln = sub.add_parser("vuln", help="Gestión de vulnerabilidades (M10)")
    vsub = vuln.add_subparsers(dest="cmd", required=True)
    run = vsub.add_parser("run", help="Ejecuta el flujo para un cliente")
    run.add_argument("--tenants", required=True)
    run.add_argument("--tenant", required=True)
    run.add_argument("--since", help="Solo detecciones actualizadas desde esta fecha (ISO)")
    run.add_argument("--no-llm", action="store_true", help="Sin agente: solo reglas")
    run.add_argument("--live-tickets", action="store_true", help="Crear tickets reales (si el cliente no está en modo sombra)")
    run.add_argument("--secrets", choices=["aws", "env"], default="aws")
    run.add_argument("--report", help="Ruta del informe Markdown")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    tenant = TenantRegistry.from_yaml(args.tenants).get(args.tenant)
    secrets: SecretProvider = AwsSecretsManager() if args.secrets == "aws" else EnvSecrets()

    llm = None
    if not args.no_llm:
        from socagent.common.llm import BedrockClaude

        llm = BedrockClaude()

    pipeline = VulnPipeline(
        tenant=tenant,
        scanner=build_scanner(tenant, secrets),
        prioritizer=Prioritizer(PublicThreatIntel(), llm),
        planner=RemediationPlanner(llm),
        ticketing=build_ticketing(tenant, secrets, args.live_tickets),
        bus=InMemoryBus(),
    )
    since = datetime.fromisoformat(args.since) if args.since else None
    result = pipeline.run(since=since)
    report = render_report(result, tenant)
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
