"""Puntuación de riesgo determinista (0-100) y nivel de prioridad.

La puntuación es reproducible y auditable: el agente LLM no la calcula, solo
la explica y revisa los casos límite.

    base      0-40  CVSS (o severidad del escáner si no hay CVSS)
    amenaza   0-30  KEV = 30; si no, EPSS (percentil) + exploit público
    activo    0-20  criticidad 1..5
    exposición 0-10 activo expuesto a Internet
"""

from __future__ import annotations

from datetime import date, timedelta

from socagent.common.tenants import RiskTier, TenantConfig
from socagent.vuln.models import Finding, ScoreBreakdown, ThreatContext

TIER_THRESHOLDS = [(RiskTier.CRITICAL, 75.0), (RiskTier.HIGH, 55.0), (RiskTier.MEDIUM, 35.0)]
BORDERLINE_MARGIN = 5.0


def score(finding: Finding, threat: ThreatContext) -> ScoreBreakdown:
    if finding.cvss_base is not None:
        base = finding.cvss_base * 4.0
    elif finding.scanner_severity is not None:
        base = finding.scanner_severity * 8.0
    else:
        base = 20.0

    if threat.in_kev:
        thr = 30.0
    else:
        thr = (threat.epss_percentile or 0.0) * 15.0 + (10.0 if finding.exploit_public else 0.0)
        thr = min(thr, 25.0)

    crit = finding.asset.criticality or 3
    asset = (crit - 1) / 4.0 * 20.0
    exposure = 10.0 if finding.asset.internet_facing else 0.0
    total = round(min(base + thr + asset + exposure, 100.0), 1)
    return ScoreBreakdown(
        base=round(base, 1), threat=round(thr, 1), asset=round(asset, 1),
        exposure=exposure, total=total,
    )


def tier_for(finding: Finding, threat: ThreatContext, s: ScoreBreakdown) -> RiskTier:
    crit = finding.asset.criticality or 3
    # Explotada activamente en un activo expuesto o crítico: siempre lo primero.
    if threat.in_kev and (finding.asset.internet_facing or crit >= 4):
        return RiskTier.CRITICAL
    for tier, threshold in TIER_THRESHOLDS:
        if s.total >= threshold:
            return tier
    return RiskTier.LOW


def is_borderline(s: ScoreBreakdown) -> bool:
    return any(abs(s.total - th) < BORDERLINE_MARGIN for _, th in TIER_THRESHOLDS)


def due_date(tier: RiskTier, tenant: TenantConfig, threat: ThreatContext, today: date) -> date:
    due = today + timedelta(days=tenant.sla_days[tier])
    if threat.kev_due_date and threat.kev_due_date < due:
        due = max(threat.kev_due_date, today)
    return due


def rule_rationale(finding: Finding, threat: ThreatContext, s: ScoreBreakdown, tier: RiskTier) -> str:
    parts = []
    if finding.cvss_base is not None:
        parts.append(f"CVSS {finding.cvss_base}")
    if threat.in_kev:
        parts.append("explotada activamente (CISA KEV)")
        if threat.kev_ransomware:
            parts.append("usada en campañas de ransomware")
    elif threat.epss is not None:
        parts.append(f"EPSS {threat.epss:.1%}")
    if finding.exploit_public and not threat.in_kev:
        parts.append("exploit público")
    parts.append(
        f"activo de criticidad {finding.asset.criticality} ({finding.asset.criticality_source})"
    )
    if finding.asset.internet_facing:
        parts.append("expuesto a Internet")
    return f"Prioridad {tier.value} ({s.total}/100): " + ", ".join(parts) + "."
