from __future__ import annotations

from datetime import date
from pathlib import Path

import httpx
import pytest

from socagent.common.tenants import CriticalityRule, ScannerConfig, TenantConfig
from socagent.vuln.adapters.qualys import QualysAdapter
from socagent.vuln.intel import StaticThreatIntel
from socagent.vuln.models import ThreatContext

FIXTURES = Path(__file__).parent / "fixtures"
TODAY = date(2026, 11, 27)


def qualys_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        path = request.url.path
        if path.endswith("/vm/detection/"):
            name = "qualys_detection_p2.xml" if "id_min" in str(request.url) else "qualys_detection_p1.xml"
            return httpx.Response(200, text=(FIXTURES / name).read_text())
        if path.endswith("/knowledge_base/vuln/"):
            return httpx.Response(200, text=(FIXTURES / "qualys_kb.xml").read_text())
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.fixture
def qualys_calls() -> list[httpx.Request]:
    return []


@pytest.fixture
def qualys(qualys_calls) -> QualysAdapter:
    client = httpx.Client(
        base_url="https://qualysapi.example",
        transport=qualys_transport(qualys_calls),
        headers={"X-Requested-With": "socagent"},
    )
    return QualysAdapter("acme", "https://qualysapi.example", "u", "p", client=client)


@pytest.fixture
def tenant() -> TenantConfig:
    return TenantConfig(
        tenant_id="acme",
        name="ACME",
        scanner=ScannerConfig(kind="qualys", base_url="https://qualysapi.example", secret_ref="x"),
        criticality_rules=[
            CriticalityRule(match_hostname_regex="sql", criticality=4, reason="base de datos"),
        ],
    )


@pytest.fixture
def intel() -> StaticThreatIntel:
    return StaticThreatIntel(
        {
            "CVE-2099-0001": ThreatContext(
                epss=0.92, epss_percentile=0.99, in_kev=True, kev_ransomware=True,
                kev_due_date=date(2026, 12, 1),
            ),
            "CVE-2099-0100": ThreatContext(epss=0.001, epss_percentile=0.2),
        }
    )
