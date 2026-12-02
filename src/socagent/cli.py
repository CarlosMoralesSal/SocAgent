"""Línea de comandos.

    socagent vuln run --tenants config/tenants.yaml --tenant acme [--since 2026-11-01]
                      [--no-llm] [--live-tickets] [--report informe.md]

    socagent techvuln run --tenants config/tenants.yaml --tenant acme
                      [--no-llm] [--no-github-poc] [--report informe.md] [--json datos.json]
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
    if tenant.scanner is None:
        raise ValueError(f"El cliente {tenant.tenant_id} no tiene escáner configurado")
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


def run_techvuln(args, tenant: TenantConfig, secrets: SecretProvider) -> int:
    import os

    from socagent.techvuln.agent import TechVulnAgent
    from socagent.techvuln.analysis import Analyzer
    from socagent.techvuln.cpe import CpeResolver
    from socagent.techvuln.exploits import ExploitFinder
    from socagent.techvuln.http import MetadataOnlyClient
    from socagent.techvuln.nvd import NvdClient
    from socagent.techvuln.pipeline import TechVulnPipeline
    from socagent.techvuln.report import render_json, render_markdown
    from socagent.techvuln.sources.falcon import FalconClient
    from socagent.techvuln.sources.splunk import SplunkClient

    inv = tenant.inventory
    if inv is None or (inv.splunk is None and inv.falcon is None):
        raise SystemExit(f"El cliente {tenant.tenant_id} no tiene fuentes de inventario (inventory.splunk/falcon)")
    splunk = SplunkClient(inv.splunk, secrets.get(inv.splunk.secret_ref)) if inv.splunk else None
    falcon = FalconClient(inv.falcon, secrets.get(inv.falcon.secret_ref)) if inv.falcon else None

    cache = Path(args.cache_dir)
    public = MetadataOnlyClient()
    nvd_key = os.environ.get("NVD_API_KEY")
    llm = None
    if not args.no_llm:
        from socagent.common.llm import BedrockClaude

        llm = BedrockClaude()
    analyzer = Analyzer(
        CpeResolver(public, api_key=nvd_key, use_nvd_search=args.cpe_search,
                    block_terms=[tenant.tenant_id, *tenant.name.split()]),
        NvdClient(public, cache / "nvd", api_key=nvd_key),
        PublicThreatIntel(cache / "intel"),
        ExploitFinder(public, cache / "exploits", use_github=not args.no_github_poc),
    )
    pipeline = TechVulnPipeline(tenant, analyzer, TechVulnAgent(llm), InMemoryBus(), splunk=splunk, falcon=falcon)
    run = pipeline.run()
    report = render_markdown(run)
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    if args.json:
        Path(args.json).write_text(render_json(run), encoding="utf-8")
    if not run.sources_ok:
        logging.error("Ninguna fuente de inventario respondió: el informe está vacío")
        return 2
    return 0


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

    tv = sub.add_parser("techvuln", help="Vulnerabilidades por inventario tecnológico (Splunk + Falcon)")
    tvsub = tv.add_subparsers(dest="cmd", required=True)
    tvrun = tvsub.add_parser("run", help="Inventario, CVE, PoC y recomendaciones para un cliente")
    tvrun.add_argument("--tenants", required=True)
    tvrun.add_argument("--tenant", required=True)
    tvrun.add_argument("--no-llm", action="store_true", help="Sin agente: recomendaciones y resumen por reglas")
    tvrun.add_argument("--no-github-poc", action="store_true", help="No consultar PoC-in-GitHub")
    tvrun.add_argument("--cpe-search", action="store_true",
                       help="Buscar en NVD el CPE de productos sin mapeo curado (envía su nombre a NVD)")
    tvrun.add_argument("--cache-dir", default=".cache")
    tvrun.add_argument("--secrets", choices=["aws", "env"], default="aws")
    tvrun.add_argument("--report", help="Ruta del informe Markdown")
    tvrun.add_argument("--json", help="Ruta de la exportación JSON")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    tenant = TenantRegistry.from_yaml(args.tenants).get(args.tenant)
    secrets: SecretProvider = AwsSecretsManager() if args.secrets == "aws" else EnvSecrets()
    if args.module == "techvuln":
        return run_techvuln(args, tenant, secrets)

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
