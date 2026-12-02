"""Contexto de amenaza: FIRST EPSS y catálogo CISA KEV.

Ambas fuentes son públicas. Se consultan desde la cuenta de AWS del SOC y se
cachean en disco para no repetir descargas en cada ejecución.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import date
from pathlib import Path
from typing import Iterable, Protocol

import httpx

from socagent.vuln.models import ThreatContext

log = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
_EPSS_BATCH = 100


class ThreatIntel(Protocol):
    def context_for(self, cves: Iterable[str]) -> ThreatContext: ...


class PerCveIntel(Protocol):
    """Contexto por CVE individual (lo usa el análisis por tecnología)."""

    def context_by_cve(self, cves: Iterable[str]) -> dict[str, ThreatContext]: ...

    def kev_record(self, cve: str) -> dict | None: ...


class PublicThreatIntel:
    def __init__(
        self,
        cache_dir: str | Path = ".cache/intel",
        *,
        client: httpx.Client | None = None,
        kev_ttl_s: int = 6 * 3600,
    ) -> None:
        self._http = client or httpx.Client(timeout=30.0)
        self._cache = Path(cache_dir)
        self._cache.mkdir(parents=True, exist_ok=True)
        self._kev_ttl = kev_ttl_s
        self._kev: dict[str, dict] | None = None
        self._epss: dict[str, tuple[float, float]] = {}

    def prefetch(self, cves: Iterable[str]) -> None:
        """Descarga EPSS en lotes para todas las CVE de una ejecución."""
        pending = sorted({c for c in cves if c not in self._epss})
        for i in range(0, len(pending), _EPSS_BATCH):
            batch = pending[i : i + _EPSS_BATCH]
            try:
                resp = self._http.get(EPSS_URL, params={"cve": ",".join(batch)})
                resp.raise_for_status()
            except httpx.HTTPError as exc:
                log.warning("EPSS no disponible (%s); se sigue sin EPSS", exc)
                return
            for row in resp.json().get("data", []):
                self._epss[row["cve"]] = (float(row["epss"]), float(row["percentile"]))

    def context_for(self, cves: Iterable[str]) -> ThreatContext:
        cves = list(cves)
        if not cves:
            return ThreatContext()
        kev = self._kev_catalog()
        self.prefetch(cves)
        epss_vals = [self._epss[c] for c in cves if c in self._epss]
        kev_hits = [kev[c] for c in cves if c in kev]
        due_dates = [date.fromisoformat(k["dueDate"]) for k in kev_hits if k.get("dueDate")]
        return ThreatContext(
            epss=max((e for e, _ in epss_vals), default=None),
            epss_percentile=max((p for _, p in epss_vals), default=None),
            in_kev=bool(kev_hits),
            kev_ransomware=any(
                k.get("knownRansomwareCampaignUse") == "Known" for k in kev_hits
            ),
            kev_due_date=min(due_dates, default=None),
        )

    def context_by_cve(self, cves: Iterable[str]) -> dict[str, ThreatContext]:
        cves = sorted(set(cves))
        self.prefetch(cves)
        return {c: self.context_for([c]) for c in cves}

    def kev_record(self, cve: str) -> dict | None:
        return self._kev_catalog().get(cve)

    def _kev_catalog(self) -> dict[str, dict]:
        if self._kev is not None:
            return self._kev
        path = self._cache / "kev.json"
        fresh = path.exists() and time.time() - path.stat().st_mtime < self._kev_ttl
        if not fresh:
            try:
                resp = self._http.get(KEV_URL)
                resp.raise_for_status()
                path.write_text(resp.text, encoding="utf-8")
            except httpx.HTTPError as exc:
                log.warning("No se pudo actualizar KEV (%s); uso la copia en caché", exc)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            self._kev = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
        else:
            self._kev = {}
        return self._kev


class StaticThreatIntel:
    """Para tests y laboratorio: contexto fijo por CVE."""

    def __init__(
        self, by_cve: dict[str, ThreatContext], kev_records: dict[str, dict] | None = None
    ) -> None:
        self._by_cve = by_cve
        self._kev_records = kev_records or {}

    def context_by_cve(self, cves: Iterable[str]) -> dict[str, ThreatContext]:
        return {c: self._by_cve.get(c, ThreatContext()) for c in set(cves)}

    def kev_record(self, cve: str) -> dict | None:
        return self._kev_records.get(cve)

    def context_for(self, cves: Iterable[str]) -> ThreatContext:
        ctxs = [self._by_cve[c] for c in cves if c in self._by_cve]
        if not ctxs:
            return ThreatContext()
        return ThreatContext(
            epss=max((c.epss for c in ctxs if c.epss is not None), default=None),
            epss_percentile=max(
                (c.epss_percentile for c in ctxs if c.epss_percentile is not None), default=None
            ),
            in_kev=any(c.in_kev for c in ctxs),
            kev_ransomware=any(c.kev_ransomware for c in ctxs),
            kev_due_date=min((c.kev_due_date for c in ctxs if c.kev_due_date), default=None),
        )
