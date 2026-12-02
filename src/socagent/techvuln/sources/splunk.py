"""Inventario desde Splunk vía API REST (puerto de gestión, 8089).

Se usa `/services/search/v2/jobs/export`, que transmite los resultados según
se generan (NDJSON) sin dejar jobs abiertos. Las búsquedas son parametrizables
por cliente en `tenants.yaml` (`inventory.splunk`). Las búsquedas por defecto
cubren los add-ons más comunes:

- `cmdb_activos`: lookup de activos de Splunk ES (`asset_lookup_by_str`) u otra CMDB.
- `software_windows`: Splunk Add-on for Microsoft Windows, `WinHostMon Type=Application`.
- `paquetes_unix`: Splunk Add-on for Unix and Linux, `sourcetype=package`.

Cada fila debe devolver `host`; las de software también `product`, y si se
conocen `version`, `vendor`, `ip`, `os`, `mac`, `falcon_aid`, `serial`,
`owner`, `priority` y `last_seen` (epoch).

Los datos se leen desde la cuenta de AWS del SOC; no se envían a terceros.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Iterator

import httpx

from socagent.common.tenants import SplunkConfig, SplunkSearch
from socagent.techvuln.models import InventoryRecord, SourceRef

log = logging.getLogger(__name__)

DEFAULT_SEARCHES: list[SplunkSearch] = [
    SplunkSearch(
        name="cmdb_activos",
        kind="asset",
        spl=(
            "| inputlookup {asset_lookup} "
            "| eval host=coalesce(nt_host, dns, ip) "
            "| table host ip mac dns nt_host owner priority category bunit"
        ),
    ),
    SplunkSearch(
        name="software_windows",
        kind="software",
        spl=(
            "search index={index_windows} sourcetype=WinHostMon Type=Application "
            "| stats latest(Version) as version latest(Publisher) as vendor "
            "max(_time) as last_seen by host Name "
            "| rename Name as product"
        ),
    ),
    SplunkSearch(
        name="paquetes_unix",
        kind="software",
        spl=(
            "search index={index_unix} sourcetype=package "
            "| eval version=if(isnull(RELEASE) OR RELEASE=\"\", VERSION, VERSION.\"-\".RELEASE) "
            "| stats latest(version) as version latest(VENDOR) as vendor "
            "max(_time) as last_seen by host NAME "
            "| rename NAME as product"
        ),
    ),
]

_SAFE_PARAM = re.compile(r"^[A-Za-z0-9_\-:.*]+$")
_PRIORITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1, "unknown": None}


def render_spl(search: SplunkSearch, params: dict[str, str]) -> str:
    """Rellena los marcadores validando cada valor (evita inyección de SPL desde la config)."""
    for k, v in params.items():
        if not _SAFE_PARAM.match(v):
            raise ValueError(f"Valor no permitido para {k!r} en búsqueda de Splunk: {v!r}")
    spl = search.spl.format(**params)
    return spl if spl.lstrip().startswith(("|", "search ")) else f"search {spl}"


class SplunkClient:
    def __init__(
        self,
        cfg: SplunkConfig,
        creds: dict[str, str],
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.cfg = cfg
        if client is None:
            auth = None
            headers = {}
            if creds.get("token"):
                headers["Authorization"] = f"Bearer {creds['token']}"
            elif creds.get("username") and creds.get("password"):
                auth = (creds["username"], creds["password"])
            else:
                raise ValueError(f"Faltan credenciales de Splunk ({cfg.secret_ref}): token o username/password")
            client = httpx.Client(
                base_url=cfg.base_url, headers=headers, auth=auth,
                verify=cfg.verify_tls, timeout=httpx.Timeout(30.0, read=600.0),
            )
        self._http = client

    def searches(self) -> list[SplunkSearch]:
        base = self.cfg.searches if self.cfg.searches is not None else DEFAULT_SEARCHES
        return [s for s in [*base, *self.cfg.extra_searches] if s.enabled]

    def export(self, spl: str, earliest: str | None = None, latest: str = "now") -> Iterator[dict]:
        """Ejecuta una búsqueda y devuelve los resultados finales uno a uno."""
        data = {
            "search": spl,
            "output_mode": "json",
            "earliest_time": earliest or self.cfg.earliest,
            "latest_time": latest,
        }
        url = f"/servicesNS/-/{self.cfg.app}/search/v2/jobs/export"
        with self._http.stream("POST", url, data=data) as resp:
            if resp.status_code >= 400:
                resp.read()
                raise RuntimeError(f"Splunk devolvió {resp.status_code}: {resp.text[:300]}")
            for line in resp.iter_lines():
                if not line.strip():
                    continue
                obj = json.loads(line)
                for m in obj.get("messages", []) or []:
                    if m.get("type") in ("FATAL", "ERROR"):
                        raise RuntimeError(f"Error de Splunk: {m.get('text')}")
                if obj.get("preview"):
                    continue
                if "result" in obj:
                    yield obj["result"]

    def collect(self) -> tuple[list[InventoryRecord], list[dict]]:
        """Lanza todas las búsquedas configuradas. Devuelve registros y trazas de consulta."""
        records: list[InventoryRecord] = []
        trace: list[dict] = []
        for search in self.searches():
            spl = render_spl(search, self.cfg.params)
            n = 0
            try:
                for row in self.export(spl):
                    rec = _to_record(search, row)
                    if rec is not None:
                        records.append(rec)
                        n += 1
            except (httpx.HTTPError, RuntimeError) as exc:
                log.error("Búsqueda de Splunk %s falló: %s", search.name, exc)
                trace.append({"fuente": "splunk", "consulta": search.name, "spl": spl, "filas": n, "error": str(exc)})
                continue
            trace.append({"fuente": "splunk", "consulta": search.name, "spl": spl, "filas": n})
        return records, trace


def _first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _many(v) -> list[str]:
    if v is None or v == "":
        return []
    items = v if isinstance(v, list) else re.split(r"[\s,;|]+", str(v))
    return [i for i in (x.strip() for x in items) if i]


def _to_record(search: SplunkSearch, row: dict) -> InventoryRecord | None:
    host = _first(row.get("host"))
    if not host:
        return None
    product = _first(row.get("product"))
    if search.kind == "software" and not product:
        return None
    last_seen = _first(row.get("last_seen"))
    ts = None
    if last_seen:
        try:
            ts = datetime.fromtimestamp(float(last_seen), tz=timezone.utc)
        except (TypeError, ValueError):
            ts = None
    prio = _first(row.get("priority"))
    crit = _PRIORITY.get(str(prio).lower()) if prio else None
    exposed = _first(row.get("internet_facing"))
    return InventoryRecord(
        kind=search.kind,
        source=SourceRef(system="splunk", detail=search.name, record_id=str(host), observed_at=ts),
        hostname=str(host),
        ips=_many(row.get("ip")),
        macs=_many(row.get("mac")),
        serial=_first(row.get("serial")),
        falcon_aid=_first(row.get("falcon_aid")),
        os=_first(row.get("os")),
        owner=_first(row.get("owner")),
        criticality=crit,
        internet_facing=(str(exposed).lower() in ("1", "true", "yes", "si", "sí")) if exposed is not None else None,
        vendor=_first(row.get("vendor")),
        product=product,
        version=_first(row.get("version")),
        last_seen=ts,
    )
