"""Inventario y vulnerabilidades desde CrowdStrike Falcon.

APIs usadas (todas de solo lectura):

- OAuth2: `POST /oauth2/token` (client credentials). Para MSSP con Flight
  Control se pasa `member_cid` para actuar sobre el CID hijo del cliente.
- Falcon Discover: `GET /discover/combined/hosts/v1` y
  `GET /discover/combined/applications/v1` (scope *Assets: Read*).
- Falcon Spotlight: `GET /spotlight/combined/vulnerabilities/v1` con facetas
  `cve`, `host_info` y `remediation` (scope *Vulnerabilities: Read*).

Paginación por cursor `after`. Ante un 429 se espera lo que indica
`X-RateLimit-RetryAfter` (epoch) o `Retry-After`.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Iterator

import httpx

from socagent.common.tenants import FalconConfig
from socagent.techvuln.models import InventoryRecord, SourceRef, SpotlightFinding

log = logging.getLogger(__name__)

HOSTS_EP = "/discover/combined/hosts/v1"
APPS_EP = "/discover/combined/applications/v1"
SPOTLIGHT_EP = "/spotlight/combined/vulnerabilities/v1"

_CRIT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unassigned": None}


def _ts(v) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


class FalconClient:
    def __init__(
        self,
        cfg: FalconConfig,
        creds: dict[str, str],
        *,
        client: httpx.Client | None = None,
        now: datetime | None = None,
    ) -> None:
        self.cfg = cfg
        self._creds = creds
        self._http = client or httpx.Client(base_url=cfg.base_url, timeout=60.0)
        self._token: str | None = None
        self._token_exp = 0.0
        self._now = now or datetime.now(timezone.utc)

    # ------------------------------------------------------------------ http
    def _auth(self) -> dict[str, str]:
        if not self._token or time.time() > self._token_exp - 60:
            data = {"client_id": self._creds["client_id"], "client_secret": self._creds["client_secret"]}
            if self.cfg.member_cid:
                data["member_cid"] = self.cfg.member_cid
            resp = self._http.post("/oauth2/token", data=data)
            resp.raise_for_status()
            body = resp.json()
            self._token = body["access_token"]
            self._token_exp = time.time() + int(body.get("expires_in", 1799))
        return {"Authorization": f"Bearer {self._token}"}

    def _get(self, path: str, params: list[tuple[str, str]]) -> dict:
        for attempt in range(5):
            resp = self._http.get(path, params=params, headers=self._auth())
            if resp.status_code == 429:
                time.sleep(_retry_wait(resp, attempt))
                continue
            if resp.status_code == 401 and attempt == 0:
                self._token = None  # token revocado o caducado: se renueva una vez
                continue
            if resp.status_code >= 400:
                errors = resp.json().get("errors") if "json" in resp.headers.get("content-type", "") else None
                raise RuntimeError(f"Falcon {path} devolvió {resp.status_code}: {errors or resp.text[:300]}")
            return resp.json()
        raise RuntimeError(f"Falcon {path}: límite de peticiones agotado")

    def _paginate(self, path: str, params: list[tuple[str, str]]) -> Iterator[dict]:
        after: str | None = None
        while True:
            page_params = list(params) + ([("after", after)] if after else [])
            body = self._get(path, page_params)
            yield from body.get("resources") or []
            after = ((body.get("meta") or {}).get("pagination") or {}).get("after")
            if not after or not body.get("resources"):
                return

    # ---------------------------------------------------------------- discover
    def _since(self) -> str:
        return (self._now - timedelta(days=self.cfg.lookback_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def hosts(self) -> Iterator[InventoryRecord]:
        params = [("filter", f"last_seen_timestamp:>'{self._since()}'"), ("limit", "100")]
        for h in self._paginate(HOSTS_EP, params):
            yield _host_record(h, SourceRef(system="falcon-discover", detail=HOSTS_EP, record_id=h.get("id"),
                                            observed_at=_ts(h.get("last_seen_timestamp"))))

    def applications(self) -> Iterator[InventoryRecord]:
        params = [
            ("filter", f"last_updated_timestamp:>'{self._since()}'"),
            ("facet", "host_info"),
            ("limit", "1000"),
        ]
        for app in self._paginate(APPS_EP, params):
            host = app.get("host") or {}
            rec = _host_record(host, SourceRef(system="falcon-discover", detail=APPS_EP, record_id=app.get("id"),
                                               observed_at=_ts(app.get("last_updated_timestamp"))))
            if not app.get("name"):
                continue
            yield rec.model_copy(update={
                "kind": "software",
                "vendor": app.get("vendor"),
                "product": app.get("name"),
                "version": app.get("version"),
                "last_seen": _ts(app.get("last_updated_timestamp")) or _ts(app.get("last_used_timestamp")),
            })

    # --------------------------------------------------------------- spotlight
    def spotlight(self) -> Iterator[SpotlightFinding]:
        params = [
            ("filter", "status:['open','reopen']"),
            ("facet", "cve"),
            ("facet", "host_info"),
            ("facet", "remediation"),
            ("limit", "5000"),
        ]
        for v in self._paginate(SPOTLIGHT_EP, params):
            cve = v.get("cve") or {}
            cve_id = cve.get("id") or v.get("vulnerability_id")
            if not cve_id or not str(cve_id).startswith("CVE-"):
                continue
            hi = v.get("host_info") or {}
            rems = [
                {"title": r.get("title"), "action": r.get("action"), "link": r.get("link") or r.get("vendor_url")}
                for r in ((v.get("remediation") or {}).get("entities") or [])
            ]
            apps = v.get("apps") or []
            yield SpotlightFinding(
                record_id=v.get("id", ""),
                falcon_aid=v.get("aid", ""),
                hostname=hi.get("hostname"),
                cve=cve_id,
                cvss=cve.get("base_score"),
                severity=cve.get("severity"),
                vector=cve.get("vector"),
                description=cve.get("description"),
                exploit_status=cve.get("exploit_status"),
                exprt_rating=cve.get("exprt_rating"),
                is_kev=cve.get("is_cisa_kev"),
                product_name_version=(apps[0].get("product_name_version") if apps else None),
                remediations=rems,
                internet_facing=_yes(hi.get("internet_exposure")),
                criticality=_CRIT.get(str(hi.get("asset_criticality", "")).lower()),
                status=v.get("status", "open"),
                source=SourceRef(system="falcon-spotlight", detail=SPOTLIGHT_EP, record_id=v.get("id"),
                                 observed_at=_ts(v.get("updated_timestamp") or v.get("created_timestamp"))),
            )

    def collect(self) -> tuple[list[InventoryRecord], list[SpotlightFinding], list[dict]]:
        records: list[InventoryRecord] = []
        spot: list[SpotlightFinding] = []
        trace: list[dict] = []
        steps = []
        if self.cfg.use_discover:
            steps += [("hosts", HOSTS_EP, self.hosts, records), ("aplicaciones", APPS_EP, self.applications, records)]
        if self.cfg.use_spotlight:
            steps.append(("vulnerabilidades", SPOTLIGHT_EP, self.spotlight, spot))
        for name, ep, fn, sink in steps:
            before = len(sink)
            try:
                sink.extend(fn())
                trace.append({"fuente": "falcon", "consulta": name, "endpoint": ep, "filas": len(sink) - before})
            except (httpx.HTTPError, RuntimeError) as exc:
                log.error("Falcon %s falló: %s", ep, exc)
                trace.append({"fuente": "falcon", "consulta": name, "endpoint": ep,
                              "filas": len(sink) - before, "error": str(exc)})
        return records, spot, trace


def _yes(v) -> bool | None:
    if v is None:
        return None
    return str(v).lower() in ("yes", "true", "exposed", "1")


def _host_record(h: dict, src: SourceRef) -> InventoryRecord:
    ips = list(h.get("local_ip_addresses") or [])
    if h.get("local_ip") and h["local_ip"] not in ips:
        ips.append(h["local_ip"])
    if h.get("external_ip"):
        ips.append(h["external_ip"])
    plat, osv = h.get("platform_name"), h.get("os_version")
    os_name = osv if osv and plat and plat.lower() in osv.lower() else " ".join(x for x in (plat, osv) if x) or None
    return InventoryRecord(
        kind="asset",
        source=src,
        hostname=h.get("hostname"),
        ips=ips,
        macs=list(h.get("mac_addresses") or []),
        serial=h.get("serial_number"),
        falcon_aid=h.get("aid"),
        os=os_name,
        criticality=_CRIT.get(str(h.get("criticality", "")).lower()),
        internet_facing=_yes(h.get("internet_exposure")),
        tags=list(h.get("tags") or []),
    )


def _retry_wait(resp: httpx.Response, attempt: int) -> float:
    ra = resp.headers.get("X-RateLimit-RetryAfter")
    if ra:
        try:
            return max(0.5, min(60.0, float(ra) - time.time()))
        except ValueError:
            pass
    try:
        return min(60.0, float(resp.headers.get("Retry-After", "")))
    except ValueError:
        return min(30.0, 2.0 * (2**attempt))
