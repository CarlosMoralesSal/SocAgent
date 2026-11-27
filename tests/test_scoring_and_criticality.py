from datetime import date

from socagent.common.tenants import RiskTier
from socagent.vuln import scoring
from socagent.vuln.criticality import enrich_asset, needs_confirmation
from socagent.vuln.models import Asset, Finding, ThreatContext

from conftest import TODAY


def _finding(asset: Asset, cvss: float = 9.8, exploit: bool = False) -> Finding:
    return Finding(
        finding_id="f1", tenant_id="acme", asset=asset, scanner="qualys",
        scanner_vuln_id="1", title="t", cves=["CVE-1"], cvss_base=cvss, exploit_public=exploit,
    )


def test_criticality_order(tenant):
    tagged = enrich_asset(Asset(asset_id="q:1", tags=["Criticality: Low"], hostname="sql01"), tenant)
    assert (tagged.criticality, tagged.criticality_source) == (2, "escáner")

    ruled = enrich_asset(Asset(asset_id="q:2", hostname="sqlprod01"), tenant)
    assert ruled.criticality == 4 and ruled.criticality_source.startswith("regla")
    assert needs_confirmation(ruled)

    default = enrich_asset(Asset(asset_id="q:3", hostname="pc-123"), tenant)
    assert (default.criticality, default.criticality_source) == (3, "por defecto")

    tenant.confirmed_criticality["q:3"] = 1
    confirmed = enrich_asset(Asset(asset_id="q:3", hostname="pc-123"), tenant)
    assert (confirmed.criticality, confirmed.criticality_source) == (1, "cliente")
    assert not needs_confirmation(confirmed)


def test_internet_exposure_from_tags(tenant):
    a = enrich_asset(Asset(asset_id="q:1", tags=["DMZ"]), tenant)
    assert a.internet_facing


def test_kev_on_exposed_asset_is_always_critical(tenant):
    asset = enrich_asset(Asset(asset_id="q:1", tags=["Internet Facing", "Criticality: Low"]), tenant)
    f = _finding(asset, cvss=5.0)
    threat = ThreatContext(in_kev=True)
    s = scoring.score(f, threat)
    assert scoring.tier_for(f, threat, s) == RiskTier.CRITICAL


def test_low_epss_medium_cvss_is_low_or_medium(tenant):
    asset = enrich_asset(Asset(asset_id="q:1", hostname="pc-1"), tenant)
    f = _finding(asset, cvss=5.0)
    threat = ThreatContext(epss=0.001, epss_percentile=0.1)
    s = scoring.score(f, threat)
    assert s.total < 55
    assert scoring.tier_for(f, threat, s) in (RiskTier.LOW, RiskTier.MEDIUM)


def test_due_date_uses_earlier_kev_deadline(tenant):
    threat = ThreatContext(in_kev=True, kev_due_date=date(2026, 11, 30))
    assert scoring.due_date(RiskTier.CRITICAL, tenant, threat, TODAY) == date(2026, 11, 30)
    # KEV ya vencido: la fecha límite es hoy, nunca en el pasado
    old = ThreatContext(in_kev=True, kev_due_date=date(2025, 1, 1))
    assert scoring.due_date(RiskTier.CRITICAL, tenant, old, TODAY) == TODAY
    assert scoring.due_date(RiskTier.HIGH, tenant, ThreatContext(), TODAY) == date(2026, 12, 27)
