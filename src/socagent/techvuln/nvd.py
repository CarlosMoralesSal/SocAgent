"""CVE por producto desde la API 2.0 de NVD, con evaluación local de rangos.

Se pide a NVD el histórico de CVE de cada `vendor:product`
(`virtualMatchString=cpe:2.3:a:vendor:product`) y se evalúa en local si la
versión instalada cae en algún rango vulnerable. Así cada producto se consulta
una vez aunque haya muchas versiones, y la decisión es reproducible.

Respuestas cacheadas en disco (TTL 24 h por defecto). Con `NVD_API_KEY` el límite
es 50 peticiones/30 s; sin ella, 5/30 s.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import date
from pathlib import Path

import httpx

from socagent.techvuln.http import NVD_URL
from socagent.techvuln.models import AffectedRange, CveRecord, SourceRef
from socagent.techvuln.normalize import Version, in_range

log = logging.getLogger(__name__)
_PAGE = 2000


class NvdClient:
    def __init__(
        self,
        http: httpx.Client,
        cache_dir: str | Path = ".cache/nvd",
        *,
        api_key: str | None = None,
        ttl_s: int = 24 * 3600,
        min_interval_s: float | None = None,
    ) -> None:
        self._http = http
        self._cache = Path(cache_dir)
        self._cache.mkdir(parents=True, exist_ok=True)
        self._api_key = api_key
        self._ttl = ttl_s
        self._interval = min_interval_s if min_interval_s is not None else (0.7 if api_key else 6.5)
        self._last = 0.0
        self._mem: dict[str, list[CveRecord]] = {}

    def cves_for_product(self, cpe_vp: str) -> list[CveRecord]:
        if cpe_vp in self._mem:
            return self._mem[cpe_vp]
        raw = self._cached(cpe_vp)
        if raw is None:
            raw = self._download(cpe_vp)
        recs = [r for r in (parse_cve(v["cve"], cpe_vp) for v in raw) if r is not None]
        self._mem[cpe_vp] = recs
        return recs

    def _path(self, cpe_vp: str) -> Path:
        return self._cache / (hashlib.sha256(cpe_vp.encode()).hexdigest()[:24] + ".json")

    def _cached(self, cpe_vp: str) -> list[dict] | None:
        p = self._path(cpe_vp)
        if p.exists() and time.time() - p.stat().st_mtime < self._ttl:
            return json.loads(p.read_text(encoding="utf-8"))
        return None

    def _download(self, cpe_vp: str) -> list[dict]:
        vendor, product = cpe_vp.split(":", 1)
        match = f"cpe:2.3:a:{vendor}:{product}"
        headers = {"apiKey": self._api_key} if self._api_key else {}
        out: list[dict] = []
        start = 0
        while True:
            wait = self._interval - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()
            try:
                resp = self._http.get(
                    f"{NVD_URL}/cves/2.0",
                    params={"virtualMatchString": match, "resultsPerPage": _PAGE, "startIndex": start},
                    headers=headers,
                )
                resp.raise_for_status()
            except httpx.HTTPError as exc:
                log.warning("NVD no disponible para %s (%s)", cpe_vp, exc)
                p = self._path(cpe_vp)  # copia caducada mejor que nada
                return json.loads(p.read_text(encoding="utf-8")) if p.exists() else out
            body = resp.json()
            out.extend(body.get("vulnerabilities", []))
            start += body.get("resultsPerPage", 0) or _PAGE
            if start >= body.get("totalResults", 0):
                break
        self._path(cpe_vp).write_text(json.dumps(out), encoding="utf-8")
        return out


def _metric(cve: dict) -> tuple[float | None, str | None, str | None, str | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
        items = metrics.get(key) or []
        if not items:
            continue
        m = next((i for i in items if i.get("type") == "Primary"), items[0])
        d = m.get("cvssData", {})
        sev = d.get("baseSeverity") or m.get("baseSeverity")
        av = d.get("attackVector") or d.get("accessVector")
        return d.get("baseScore"), ver, d.get("vectorString"), sev, av
    return None, None, None, None, None


def parse_cve(cve: dict, cpe_vp: str) -> CveRecord | None:
    prefix = f"cpe:2.3:a:{cpe_vp}:"
    ranges: list[AffectedRange] = []
    for conf in cve.get("configurations") or []:
        nodes = conf.get("nodes") or []
        conditional = conf.get("operator") == "AND" or len(nodes) > 1
        for node in nodes:
            for m in node.get("cpeMatch") or []:
                if m.get("vulnerable") and m.get("criteria", "").startswith(prefix):
                    ranges.append(AffectedRange(
                        criteria=m["criteria"],
                        start_including=m.get("versionStartIncluding"),
                        start_excluding=m.get("versionStartExcluding"),
                        end_including=m.get("versionEndIncluding"),
                        end_excluding=m.get("versionEndExcluding"),
                        conditional=conditional,
                    ))
    if not ranges:
        return None
    descs = cve.get("descriptions") or []
    desc = next((d["value"] for d in descs if d.get("lang") == "es"), None) or next(
        (d["value"] for d in descs if d.get("lang") == "en"), None)
    score, ver, vector, sev, av = _metric(cve)
    pub = cve.get("published")
    return CveRecord(
        cve=cve["id"],
        description=desc,
        cvss=score,
        cvss_version=ver,
        cvss_vector=vector,
        severity=sev,
        attack_vector=av,
        published=date.fromisoformat(pub[:10]) if pub else None,
        references=[{"url": r.get("url"), "tags": r.get("tags", [])} for r in cve.get("references") or []],
        ranges=ranges,
        source=SourceRef(system="nvd", detail="cves/2.0", record_id=cve["id"],
                         url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}"),
    )


def matching_ranges(rec: CveRecord, version: str) -> list[AffectedRange]:
    hits = []
    for r in rec.ranges:
        parts = r.criteria.split(":")
        exact = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else None
        if exact and parts[6:7] and parts[6] not in ("*", "-", ""):
            exact = f"{exact}{parts[6]}"  # update: 1.1.1 + k
        try:
            ok = in_range(
                version, exact=exact,
                start_including=r.start_including, start_excluding=r.start_excluding,
                end_including=r.end_including, end_excluding=r.end_excluding,
            )
        except Exception:  # versión no comparable
            ok = False
        if ok:
            hits.append(r)
    return hits


def fixed_version(ranges: list[AffectedRange]) -> str | None:
    """Primera versión corregida conocida (`versionEndExcluding` más alto de los rangos)."""
    ends = [r.end_excluding for r in ranges if r.end_excluding]
    if not ends:
        return None
    return max(ends, key=Version)
