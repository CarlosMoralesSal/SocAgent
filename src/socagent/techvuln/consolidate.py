"""Consolidación del inventario de varias fuentes.

Activos: se fusionan con union-find por identificadores fuertes:
AID de Falcon, hostname corto normalizado, MAC y número de serie. La IP sola no
fusiona (DHCP, NAT); solo se usa para enriquecer.

Software: por activo y producto normalizado se elige la versión "más fiable":
1. Falcon Discover (sensor en el propio equipo),
2. Splunk con evento de endpoint (add-on de Windows/Unix),
3. CMDB/otras búsquedas;
y a igualdad de fuente, la observación más reciente. Si las fuentes discrepan
se guarda la otra versión para revisión.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone

from socagent.techvuln.models import (
    ConsolidatedAsset, Installation, Inventory, InventoryRecord, SourceRef, SpotlightFinding, Technology,
)
from socagent.techvuln.normalize import is_distro_package, norm_product, norm_vendor

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def short_host(h: str | None) -> str | None:
    if not h:
        return None
    h = h.strip().lower()
    try:
        ipaddress.ip_address(h)
        return None  # una IP no es un hostname
    except ValueError:
        pass
    h = h.split("\\")[-1]  # DOMINIO\host
    return h.split(".")[0] or None


def norm_mac(m: str) -> str | None:
    hexs = re.sub(r"[^0-9a-f]", "", m.lower())
    if len(hexs) != 12 or hexs in ("000000000000", "ffffffffffff"):
        return None
    return hexs


class _UF:
    def __init__(self) -> None:
        self.p: dict[int, int] = {}

    def find(self, x: int) -> int:
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def _identifiers(r: InventoryRecord) -> list[str]:
    ids = []
    if r.falcon_aid:
        ids.append("aid:" + r.falcon_aid.lower())
    sh = short_host(r.hostname)
    if sh:
        ids.append("host:" + sh)
    ids += ["mac:" + m for m in (norm_mac(x) for x in r.macs) if m]
    if r.serial and r.serial.strip().lower() not in ("", "none", "0", "to be filled by o.e.m."):
        ids.append("serial:" + r.serial.strip().lower())
    return ids


def _source_rank(src: SourceRef) -> int:
    if src.system == "falcon-discover":
        return 3
    if src.system == "splunk" and src.detail != "cmdb_activos":
        return 2
    return 1


def consolidate(
    tenant_id: str,
    records: list[InventoryRecord],
    spotlight: list[SpotlightFinding] | None = None,
) -> Inventory:
    inv = Inventory(tenant_id=tenant_id, spotlight=list(spotlight or []))
    # Los hallazgos de Spotlight también aportan activos (por AID y hostname).
    all_recs = list(records) + [
        InventoryRecord(kind="asset", source=s.source, hostname=s.hostname, falcon_aid=s.falcon_aid,
                        internet_facing=s.internet_facing, criticality=s.criticality)
        for s in inv.spotlight
    ]

    # 1. Union-find de activos por identificadores compartidos.
    uf = _UF()
    owner_of: dict[str, int] = {}
    usable: list[int] = []
    for i, r in enumerate(all_recs):
        ids = _identifiers(r)
        if not ids:
            inv.warnings.append(f"Registro sin identificador de activo descartado ({r.source.label()})")
            continue
        usable.append(i)
        uf.find(i)
        for ident in ids:
            if ident in owner_of:
                uf.union(i, owner_of[ident])
            else:
                owner_of[ident] = i

    groups: dict[int, list[int]] = defaultdict(list)
    for i in usable:
        groups[uf.find(i)].append(i)

    rec_asset: dict[int, str] = {}
    for members in groups.values():
        recs = [all_recs[i] for i in members]
        asset = _merge_asset(recs)
        inv.assets[asset.asset_id] = asset
        for i in members:
            rec_asset[i] = asset.asset_id

    # 2. Software por activo y producto.
    by_asset_product: dict[tuple[str, str, str], list[InventoryRecord]] = defaultdict(list)
    names: dict[tuple[str, str], str] = {}
    for i in usable:
        r = all_recs[i]
        if r.kind != "software" or not r.product:
            continue
        vendor = norm_vendor(r.vendor)
        product = norm_product(r.product, vendor)
        if not product:
            continue
        by_asset_product[(rec_asset[i], vendor, product)].append(r)
        names.setdefault((vendor, product), r.product.strip())

    # Un mismo producto puede venir con fabricante vacío desde una fuente: se unifica.
    vendors_for: dict[str, set[str]] = defaultdict(set)
    for (_, v, p) in by_asset_product:
        if v:
            vendors_for[p].add(v)
    merged: dict[tuple[str, str, str], list[InventoryRecord]] = defaultdict(list)
    for (aid, v, p), recs in by_asset_product.items():
        if not v and len(vendors_for[p]) == 1:
            v = next(iter(vendors_for[p]))
        merged[(aid, v, p)].extend(recs)

    for (asset_id, vendor, product), recs in merged.items():
        recs = sorted(recs, key=lambda r: (_source_rank(r.source), r.last_seen or _EPOCH), reverse=True)
        chosen = next((r for r in recs if r.version), recs[0])
        others = {
            r.source.label(): r.version for r in recs
            if r.version and chosen.version and r.version != chosen.version
        }
        inst = Installation(
            asset_id=asset_id,
            version=chosen.version,
            version_source=chosen.source,
            sources=_dedupe_sources(r.source for r in recs),
            other_versions=others,
            distro_package=is_distro_package(chosen.version),
        )
        key = f"{vendor}|{product}|{chosen.version or '?'}"
        tech = inv.technologies.get(key)
        if tech is None:
            display = names.get((vendor, product)) or product
            tech = Technology(key=key, vendor=vendor, product=product, version=chosen.version,
                              display_name=display)
            inv.technologies[key] = tech
        tech.installations.append(inst)
        if others:
            inv.warnings.append(
                f"Versión discrepante de {tech.display_name} en {inv.assets[asset_id].name}: "
                f"elegida {chosen.version} ({chosen.source.label()}), también {others}"
            )
    return inv


def _dedupe_sources(srcs) -> list[SourceRef]:
    seen, out = set(), []
    for s in srcs:
        k = (s.system, s.detail)
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


def _merge_asset(recs: list[InventoryRecord]) -> ConsolidatedAsset:
    aids = sorted({r.falcon_aid for r in recs if r.falcon_aid})
    hosts = sorted({r.hostname.strip().lower() for r in recs if r.hostname and short_host(r.hostname)})
    ips = sorted({ip for r in recs for ip in r.ips})
    macs = sorted({m for r in recs for m in (norm_mac(x) for x in r.macs) if m})
    # Id estable: AID si lo hay; si no, hostname corto; si no, MAC.
    anchor = (aids[0] if aids else None) or (short_host(hosts[0]) if hosts else None) or (macs[0] if macs else "x")
    asset_id = "a-" + hashlib.sha256(anchor.encode()).hexdigest()[:12]
    best_os = sorted((r for r in recs if r.os), key=lambda r: _source_rank(r.source), reverse=True)
    crits = [r.criticality for r in recs if r.criticality]
    return ConsolidatedAsset(
        asset_id=asset_id,
        hostnames=hosts,
        ips=ips,
        macs=macs,
        falcon_aid=aids[0] if aids else None,
        os=best_os[0].os if best_os else None,
        owner=next((r.owner for r in recs if r.owner), None),
        criticality=max(crits) if crits else None,
        internet_facing=any(r.internet_facing for r in recs),
        sources=_dedupe_sources(r.source for r in recs),
    )
