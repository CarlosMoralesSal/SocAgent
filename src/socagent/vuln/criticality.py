"""Criticidad y exposición de activos, con o sin CMDB.

Orden de preferencia:
1. Criticidad confirmada por el cliente (guardada en su ficha).
2. CMDB del cliente (si `has_cmdb`; el conector de CMDB se enchufa aquí).
3. Etiquetas del escáner (p. ej. "Criticality: High" o "CRIT-4").
4. Reglas del cliente por nombre, subred, sistema operativo o etiqueta.
5. Valor por defecto (3) marcado para que el cliente lo confirme.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Callable

from socagent.common.tenants import CriticalityRule, TenantConfig
from socagent.vuln.models import Asset

DEFAULT_CRITICALITY = 3

_TAG_CRIT = re.compile(
    r"crit\w*\s*[:=_\-\s]\s*(critical|cr[ií]tica|high|alta|medium|media|low|baja|[1-5])",
    re.IGNORECASE,
)
_WORDS = {
    "critical": 5, "crítica": 5, "critica": 5,
    "high": 4, "alta": 4,
    "medium": 3, "media": 3,
    "low": 2, "baja": 2,
}
_INTERNET_TAG = re.compile(r"internet|external|externo|dmz|public", re.IGNORECASE)

CmdbLookup = Callable[[Asset], tuple[int | None, str | None]]


def _from_tags(tags: list[str]) -> int | None:
    for tag in tags:
        m = _TAG_CRIT.search(tag)
        if m:
            val = m.group(1).lower()
            return int(val) if val.isdigit() else _WORDS[val]
    return None


def _rule_matches(rule: CriticalityRule, asset: Asset) -> bool:
    checks = []
    if rule.match_hostname_regex:
        checks.append(bool(asset.hostname and re.search(rule.match_hostname_regex, asset.hostname, re.I)))
    if rule.match_os_regex:
        checks.append(bool(asset.os and re.search(rule.match_os_regex, asset.os, re.I)))
    if rule.match_tag:
        checks.append(any(rule.match_tag.lower() == t.lower() for t in asset.tags))
    if rule.match_ip_cidr:
        try:
            checks.append(
                bool(asset.ip)
                and ipaddress.ip_address(asset.ip) in ipaddress.ip_network(rule.match_ip_cidr)
            )
        except ValueError:
            checks.append(False)
    return bool(checks) and all(checks)


def enrich_asset(asset: Asset, tenant: TenantConfig, cmdb: CmdbLookup | None = None) -> Asset:
    """Devuelve una copia del activo con criticidad, origen, propietario y exposición."""
    a = asset.model_copy(deep=True)
    a.internet_facing = a.internet_facing or any(_INTERNET_TAG.search(t) for t in a.tags)

    if a.asset_id in tenant.confirmed_criticality:
        a.criticality, a.criticality_source = tenant.confirmed_criticality[a.asset_id], "cliente"
        return a
    if tenant.has_cmdb and cmdb is not None:
        crit, owner = cmdb(a)
        if crit is not None:
            a.criticality, a.criticality_source = crit, "cmdb"
            a.owner = a.owner or owner
            return a
    tag_crit = _from_tags(a.tags)
    if tag_crit is not None:
        a.criticality, a.criticality_source = tag_crit, "escáner"
        return a
    matched = [r for r in tenant.criticality_rules if _rule_matches(r, a)]
    if matched:
        best = max(matched, key=lambda r: r.criticality)
        a.criticality, a.criticality_source = best.criticality, f"regla: {best.reason}"
        return a
    a.criticality, a.criticality_source = DEFAULT_CRITICALITY, "por defecto"
    return a


def needs_confirmation(asset: Asset) -> bool:
    """Activos cuya criticidad debería confirmar el cliente."""
    return asset.criticality_source in {"por defecto"} or (
        asset.criticality_source or ""
    ).startswith("regla")
