"""Cliente HTTP con lista de permitidos para fuentes públicas de inteligencia.

Garantías de diseño:

1. **Solo metadatos.** Se permite descargar índices (CSV de Exploit-DB, JSON de
   metadatos de Metasploit, listados de PoC-in-GitHub, API de NVD, KEV, EPSS).
   Cualquier URL que apunte a código de exploit (p. ej. `exploit-db.com/download`,
   `/exploits/...` en el repo de Exploit-DB, ficheros `.py/.rb/.c` de repos) se
   bloquea antes de salir.
2. **Sin datos del cliente.** A las fuentes públicas solo se envían
   identificadores CVE y nombres de producto CPE; nunca hostnames, IPs ni el
   identificador del cliente. Los módulos que llaman aquí solo reciben esos datos.

Las URL base pueden apuntar a réplicas internas (variables de entorno
SOCAGENT_*_URL) para clientes que exigen no salir a Internet.
"""

from __future__ import annotations

import logging
import os
import re
import time

import httpx

log = logging.getLogger(__name__)

NVD_URL = os.environ.get("SOCAGENT_NVD_URL", "https://services.nvd.nist.gov/rest/json")
EXPLOITDB_CSV_URL = os.environ.get(
    "SOCAGENT_EXPLOITDB_CSV_URL",
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
)
METASPLOIT_META_URL = os.environ.get(
    "SOCAGENT_METASPLOIT_META_URL",
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
)
POC_IN_GITHUB_URL = os.environ.get(
    "SOCAGENT_POC_IN_GITHUB_URL",
    "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master",
)

_ALLOWED_PREFIXES = [
    NVD_URL,
    EXPLOITDB_CSV_URL,
    METASPLOIT_META_URL,
    POC_IN_GITHUB_URL,
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://api.first.org/data/v1/epss",
]

# Nunca, aunque coincida con un prefijo permitido.
_DENY = [
    re.compile(r"exploit-db\.com/(download|raw)/", re.I),
    re.compile(r"exploitdb/-/(raw|blob)/[^/]+/exploits/", re.I),
    re.compile(r"metasploit-framework/[^/]+/modules/", re.I),
    re.compile(r"\.(py|rb|c|cpp|go|sh|ps1|pl|php|js|exe|elf|bin|zip|7z|tar|gz)(\?|$)", re.I),
]
# Ficheros de metadatos permitidos a pesar de la regla de extensiones.
_META_FILES = re.compile(r"(files_exploits\.csv|modules_metadata_base\.json|/CVE-\d{4}-\d+\.json)$", re.I)


class BlockedFetch(RuntimeError):
    pass


def check_url(url: str, extra_prefixes: list[str] | None = None) -> None:
    allowed = _ALLOWED_PREFIXES + (extra_prefixes or [])
    if not any(url.startswith(p) for p in allowed):
        raise BlockedFetch(f"URL fuera de la lista de fuentes permitidas: {url}")
    path = url.split("?", 1)[0]
    if _META_FILES.search(path):
        return
    if any(d.search(url) for d in _DENY):
        raise BlockedFetch(f"Descarga de código de exploit bloqueada: {url}")


class MetadataOnlyClient(httpx.Client):
    """httpx.Client que valida cada petición contra la lista de permitidos y
    respeta los límites de tasa (429 con Retry-After)."""

    def __init__(self, *args, extra_prefixes: list[str] | None = None, max_retries: int = 3, **kwargs):
        kwargs.setdefault("timeout", 60.0)
        kwargs.setdefault("follow_redirects", False)
        super().__init__(*args, **kwargs)
        self._extra = extra_prefixes or []
        self._max_retries = max_retries

    def send(self, request: httpx.Request, **kwargs) -> httpx.Response:  # type: ignore[override]
        check_url(str(request.url), self._extra)
        for attempt in range(self._max_retries + 1):
            resp = super().send(request, **kwargs)
            if resp.status_code not in (429, 503) or attempt == self._max_retries:
                return resp
            wait = _retry_after(resp, attempt)
            log.info("%s devolvió %s; reintento en %.1fs", request.url.host, resp.status_code, wait)
            resp.close()
            time.sleep(wait)
        return resp  # pragma: no cover


def _retry_after(resp: httpx.Response, attempt: int) -> float:
    try:
        return min(60.0, float(resp.headers.get("Retry-After", "")))
    except ValueError:
        return min(60.0, 2.0 * (2**attempt))
