"""Identificación, reconciliación y priorización de CVE por tecnología."""

from __future__ import annotations

import logging
import math
from collections import defaultdict
from dataclasses import dataclass, field

from socagent.techvuln.cpe import CpeResolver
from socagent.techvuln.exploits import ExploitFinder
from socagent.techvuln.models import (
    CveRecord, Detection, Inventory, Priority, Reliability, SourceRef, SpotlightFinding, Technology, TechVuln,
)
from socagent.techvuln.normalize import norm_product, upstream_version
from socagent.techvuln.nvd import NvdClient, fixed_version, matching_ranges
from socagent.vuln.intel import PerCveIntel

log = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    inventory: Inventory
    vulns: list[TechVuln] = field(default_factory=list)
    unmapped: list[Technology] = field(default_factory=list)  # sin CPE
    no_version: list[Technology] = field(default_factory=list)

    def by_tech(self) -> dict[str, list[TechVuln]]:
        out: dict[str, list[TechVuln]] = defaultdict(list)
        for v in self.vulns:
            out[v.tech_key].append(v)
        for vs in out.values():
            vs.sort(key=rank)
        return dict(sorted(out.items(), key=lambda kv: rank(kv[1][0])))

    def top(self, n: int = 5) -> list[TechVuln]:
        return sorted(self.vulns, key=rank)[:n]


def rank(v: TechVuln) -> tuple[int, float]:
    """Orden: primero la prioridad (P1..P4) y, dentro de ella, la puntuación."""
    return int(v.priority.value[1]), -v.score


class Analyzer:
    def __init__(
        self,
        cpe: CpeResolver,
        nvd: NvdClient | None,
        intel: PerCveIntel,
        exploits: ExploitFinder | None,
        *,
        github_lookups: int = 150,
    ) -> None:
        self.cpe, self.nvd, self.intel, self.exploits = cpe, nvd, intel, exploits
        self.github_lookups = github_lookups

    def analyze(self, inv: Inventory) -> AnalysisResult:
        res = AnalysisResult(inventory=inv)
        vulns: dict[tuple[str, str], TechVuln] = {}

        # 1. CVE por versión instalada (NVD).
        for tech in inv.technologies.values():
            cpe, src, conf = self.cpe.resolve(tech.vendor, tech.product)
            tech.cpe, tech.cpe_source, tech.cpe_confidence = cpe, src, conf
            if not cpe:
                res.unmapped.append(tech)
                continue
            version = upstream_version(tech.version)
            if not version:
                res.no_version.append(tech)
                continue
            if self.nvd is None:
                continue
            for rec in self.nvd.cves_for_product(cpe):
                hits = matching_ranges(rec, version)
                if not hits:
                    continue
                tv = vulns.setdefault((tech.key, rec.cve), TechVuln(tech_key=tech.key, cve=rec.cve, record=rec))
                tv.affected_ranges = sorted({h.describe() for h in hits})
                tv.fixed_version = fixed_version(hits)
                tv.sources = [rec.source] + ([src] if src else [])
                if all(h.conditional for h in hits):
                    tv.confidence_notes.append("solo afecta en combinación con otra plataforma/componente (configuración AND de NVD)")
                if conf == "media":
                    tv.confidence_notes.append(f"CPE {cpe} obtenido por búsqueda en NVD: confirmar el mapeo")
                for inst in tech.installations:
                    tv.assets[inst.asset_id] = Detection.INFERIDA
                if any(i.distro_package for i in tech.installations):
                    tv.confidence_notes.append(
                        "paquete de distribución: la distro puede haber aplicado el parche sin cambiar la versión "
                        "(backport); validar con su aviso de seguridad")

        # 2. Reconciliación con Falcon Spotlight.
        self._reconcile(inv, vulns)

        # 3. Contexto de amenaza (KEV, EPSS) por CVE.
        ctx = self.intel.context_by_cve({c for (_, c) in vulns})
        for tv in vulns.values():
            c = ctx.get(tv.cve)
            if c:
                tv.in_kev = tv.in_kev or c.in_kev
                tv.kev_ransomware = c.kev_ransomware
                tv.kev_due_date = c.kev_due_date
                tv.epss = c.epss
            kev = self.intel.kev_record(tv.cve)
            if kev:
                tv.in_kev = True
                tv.kev_required_action = kev.get("requiredAction")
                tv.sources.append(SourceRef(
                    system="cisa-kev", detail="known_exploited_vulnerabilities.json", record_id=tv.cve,
                    url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"))
            if tv.epss is not None:
                tv.sources.append(SourceRef(system="epss", detail="api.first.org", record_id=tv.cve,
                                            url=f"https://api.first.org/data/v1/epss?cve={tv.cve}"))
            if tv.cvss is None and tv.record:
                tv.cvss = tv.record.cvss

        # 4. PoC/exploits (GitHub solo para lo más relevante, por límites de tasa).
        if self.exploits is not None:
            ordered = sorted(vulns.values(), key=_pre_score, reverse=True)
            gh_done: dict[str, list] = {}
            for tv in ordered:
                use_gh = tv.cve in gh_done or len(gh_done) < self.github_lookups
                refs = self.exploits.find(tv.cve, tv.record, github=use_gh and tv.cve not in gh_done)
                if use_gh:
                    gh = gh_done.setdefault(tv.cve, [e for e in refs if e.source == "github"])
                    refs = [e for e in refs if e.source != "github"] + gh
                tv.exploits = refs

        # 5. Prioridad.
        for tv in vulns.values():
            assets = [inv.assets[a] for a in tv.assets if a in inv.assets]
            tv.priority, tv.score = prioritize(tv, assets)
        res.vulns = sorted(vulns.values(), key=rank)
        return res

    def _reconcile(self, inv: Inventory, vulns: dict[tuple[str, str], TechVuln]) -> None:
        aid_to_asset = {a.falcon_aid: a.asset_id for a in inv.assets.values() if a.falcon_aid}
        spot_by: dict[tuple[str, str], SpotlightFinding] = {}
        for s in inv.spotlight:
            asset_id = aid_to_asset.get(s.falcon_aid)
            if asset_id:
                spot_by[(asset_id, s.cve)] = s
        spotlight_on = bool(inv.spotlight) or any(q.get("consulta") == "vulnerabilidades" for q in inv.queries)
        matched: set[tuple[str, str]] = set()

        for tv in vulns.values():
            for asset_id in list(tv.assets):
                s = spot_by.get((asset_id, tv.cve))
                if s is not None:
                    tv.assets[asset_id] = Detection.CONFIRMADA
                    matched.add((asset_id, tv.cve))
                    _apply_spotlight(tv, s)
                elif spotlight_on and inv.assets[asset_id].falcon_aid:
                    tv.assets[asset_id] = Detection.NO_CONFIRMADA

        # CVE que Spotlight ve y el inventario no explica.
        techs_by_asset: dict[str, list[Technology]] = defaultdict(list)
        for t in inv.technologies.values():
            for i in t.installations:
                techs_by_asset[i.asset_id].append(t)
        for (asset_id, cve), s in spot_by.items():
            if (asset_id, cve) in matched:
                continue
            tech = _match_tech(s, techs_by_asset.get(asset_id, []))
            if tech is None:
                key = f"spotlight|{(s.product_name_version or 'desconocido').lower()}"
                tech = inv.technologies.get(key)
                if tech is None:
                    tech = Technology(key=key, vendor="", product=norm_product(s.product_name_version or ""),
                                      version=None, display_name=s.product_name_version or "Producto (Spotlight)")
                    inv.technologies[key] = tech
            tv = vulns.get((tech.key, cve))
            if tv is None:
                tv = TechVuln(tech_key=tech.key, cve=cve, record=CveRecord(
                    cve=cve, description=s.description, cvss=s.cvss, severity=s.severity,
                    cvss_vector=s.vector, source=s.source))
                tv.sources = [s.source]
                vulns[(tech.key, cve)] = tv
            if asset_id not in tv.assets:
                tv.assets[asset_id] = Detection.SPOTLIGHT
            _apply_spotlight(tv, s)


def _match_tech(s: SpotlightFinding, techs: list[Technology]) -> Technology | None:
    if not s.product_name_version:
        return None
    name = norm_product(s.product_name_version)
    for t in techs:
        if name in (t.product, f"{t.vendor} {t.product}".strip()) or (t.product and name.endswith(" " + t.product)):
            return t
    return None


def _apply_spotlight(tv: TechVuln, s: SpotlightFinding) -> None:
    if s.cvss is not None and tv.cvss is None:
        tv.cvss = s.cvss
    if s.exploit_status is not None:
        tv.falcon_exploit_status = max(tv.falcon_exploit_status or 0, s.exploit_status)
    tv.falcon_exprt = tv.falcon_exprt or s.exprt_rating
    if s.is_kev:
        tv.in_kev = True
    for r in s.remediations:
        if r not in tv.falcon_remediations:
            tv.falcon_remediations.append(r)
    if not any(x.system == "falcon-spotlight" for x in tv.sources):
        tv.sources.append(s.source)


def _pre_score(tv: TechVuln) -> float:
    cvss = tv.cvss if tv.cvss is not None else (tv.record.cvss if tv.record and tv.record.cvss else 0)
    return cvss + (10 if tv.in_kev else 0) + (tv.falcon_exploit_status or 0) / 30


def prioritize(tv: TechVuln, assets) -> tuple[Priority, float]:
    """Prioridad determinista P1..P4 y puntuación para ordenar.

    P1: en CISA KEV o explotación activa según Falcon; o CVSS >= 9 con PoC fiable o EPSS >= 0,5.
    P2: CVSS >= 7 con PoC, EPSS >= 0,1 o activo expuesto a Internet.
    P3: CVSS >= 7, o CVSS >= 4 con PoC.
    P4: resto.
    Sube un nivel si algún activo es crítico (>= 4) o está expuesto. Las detecciones
    solo inferidas y no confirmadas por Spotlight nunca pasan de P2 sin KEV.
    """
    cvss = tv.cvss if tv.cvss is not None else 0.0
    epss = tv.epss or 0.0
    poc_good = any(e.reliability in (Reliability.ALTA, Reliability.MEDIA) for e in tv.exploits)
    poc_any = bool(tv.exploits) or (tv.falcon_exploit_status or 0) >= 30
    exposed = any(a.internet_facing for a in assets)
    critical = any((a.criticality or 0) >= 4 for a in assets)
    active = tv.in_kev or (tv.falcon_exploit_status or 0) >= 90

    if active or (cvss >= 9 and (poc_good or epss >= 0.5)):
        level = 1
    elif cvss >= 7 and (poc_any or epss >= 0.1 or exposed):
        level = 2
    elif cvss >= 7 or (cvss >= 4 and poc_any):
        level = 3
    else:
        level = 4
    if level > 1 and (exposed or critical):
        level -= 1
    only_unconfirmed = tv.assets and all(d == Detection.NO_CONFIRMADA for d in tv.assets.values())
    if only_unconfirmed and not active and level < 2:
        level = 2
        tv.confidence_notes.append("Spotlight no la reporta en estos equipos: prioridad limitada a P2 hasta validar")

    score = (
        cvss * 5
        + (35 if tv.in_kev else 0)
        + (10 if tv.kev_ransomware else 0)
        + epss * 25
        + (15 if poc_good else 5 if poc_any else 0)
        + (10 if exposed else 0)
        + (5 if critical else 0)
        + min(10.0, 3 * math.log2(1 + len(tv.assets)))
        - (15 if only_unconfirmed else 0)
    )
    return Priority(f"P{level}"), round(score, 1)
