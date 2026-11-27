"""Adaptador de Qualys VMDR.

Usa dos APIs de Qualys:

- Host List Detection (`/api/2.0/fo/asset/host/vm/detection/`): hosts con sus
  detecciones, etiquetas y fechas. Paginada mediante el bloque WARNING/URL.
- KnowledgeBase (`/api/2.0/fo/knowledge_base/vuln/`): título, CVE, CVSS,
  solución y exploits conocidos de cada QID.

Solo lectura salvo `request_rescan`, que lanza un escaneo de verificación.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Iterable, Iterator

import httpx

from socagent.vuln.models import Asset, Finding, FindingStatus

log = logging.getLogger(__name__)

DETECTION_PATH = "/api/2.0/fo/asset/host/vm/detection/"
KB_PATH = "/api/2.0/fo/knowledge_base/vuln/"
SCAN_PATH = "/api/2.0/fo/scan/"

_STATUS = {
    "New": FindingStatus.NEW,
    "Active": FindingStatus.ACTIVE,
    "Re-Opened": FindingStatus.REOPENED,
    "Fixed": FindingStatus.FIXED,
}
# Tipos de detección de Qualys que tratamos como vulnerabilidad.
_VULN_TYPES = {"Confirmed", "Potential"}
_KB_BATCH = 500


def _text(el: ET.Element | None, path: str) -> str | None:
    if el is None:
        return None
    found = el.find(path)
    if found is None or found.text is None:
        return None
    return found.text.strip()


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _float(value: str | None) -> float | None:
    if not value:
        return None
    try:
        # Qualys puede devolver "7.5 (AV:N/...)": nos quedamos con el número.
        return float(value.split()[0])
    except ValueError:
        return None


class QualysAdapter:
    name = "qualys"

    def __init__(
        self,
        tenant_id: str,
        base_url: str,
        username: str,
        password: str,
        *,
        client: httpx.Client | None = None,
        page_size: int = 1000,
        include_potential: bool = True,
    ) -> None:
        self.tenant_id = tenant_id
        self._page_size = page_size
        self._types = _VULN_TYPES if include_potential else {"Confirmed"}
        self._http = client or httpx.Client(
            base_url=base_url.rstrip("/"),
            auth=(username, password),
            headers={"X-Requested-With": "socagent"},
            timeout=httpx.Timeout(120.0),
        )

    # ---------- API pública ----------

    def fetch_findings(self, since: datetime | None = None) -> Iterator[Finding]:
        hosts = list(self._iter_hosts(since))
        qids = sorted({d["qid"] for _, dets in hosts for d in dets})
        kb = self._fetch_kb(qids)
        for asset, detections in hosts:
            for det in detections:
                info = kb.get(det["qid"], {})
                yield Finding(
                    finding_id=f"qualys:{asset.asset_id.split(':', 1)[1]}:{det['qid']}",
                    tenant_id=self.tenant_id,
                    asset=asset,
                    scanner=self.name,
                    scanner_vuln_id=det["qid"],
                    title=info.get("title") or f"QID {det['qid']}",
                    cves=info.get("cves", []),
                    cvss_base=info.get("cvss3") or info.get("cvss2"),
                    scanner_severity=det["severity"],
                    solution=info.get("solution"),
                    exploit_public=info.get("exploit_public", False),
                    status=det["status"],
                    first_found=det["first_found"],
                    last_found=det["last_found"],
                    evidence=det["results"],
                )

    def request_rescan(self, asset_ids: list[str]) -> str:
        ips = [a.split(":", 1)[1] for a in asset_ids]
        resp = self._http.post(
            SCAN_PATH,
            data={
                "action": "launch",
                "scan_title": f"socagent-verificacion-{datetime.now(timezone.utc):%Y%m%d%H%M}",
                "ip": ",".join(ips),
            },
        )
        resp.raise_for_status()
        root = ET.fromstring(resp.text)
        for item in root.iter("ITEM"):
            if _text(item, "KEY") == "REFERENCE":
                return _text(item, "VALUE") or ""
        return ""

    # ---------- Host List Detection ----------

    def _iter_hosts(self, since: datetime | None) -> Iterator[tuple[Asset, list[dict]]]:
        params: dict[str, str] = {
            "action": "list",
            "show_tags": "1",
            "show_results": "1",
            "status": "New,Active,Re-Opened,Fixed",
            "truncation_limit": str(self._page_size),
        }
        if since is not None:
            params["detection_updated_since"] = since.astimezone(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        url: str | None = DETECTION_PATH
        data: dict[str, str] | None = params
        while url:
            resp = self._http.post(url, data=data) if data else self._http.get(url)
            resp.raise_for_status()
            root = ET.fromstring(resp.text)
            for host in root.iter("HOST"):
                parsed = self._parse_host(host)
                if parsed[1]:
                    yield parsed
            url, data = self._next_page(root), None

    @staticmethod
    def _next_page(root: ET.Element) -> str | None:
        warning = root.find("./RESPONSE/WARNING")
        if warning is None:
            return None
        return _text(warning, "URL")

    def _parse_host(self, host: ET.Element) -> tuple[Asset, list[dict]]:
        host_id = _text(host, "ID") or ""
        tags = [t.text.strip() for t in host.findall("./TAGS/TAG/NAME") if t.text]
        asset = Asset(
            asset_id=f"qualys:{host_id}",
            hostname=_text(host, "DNS") or _text(host, "NETBIOS"),
            ip=_text(host, "IP"),
            os=_text(host, "OS"),
            tags=tags,
        )
        detections = []
        for det in host.findall("./DETECTION_LIST/DETECTION"):
            if _text(det, "TYPE") not in self._types:
                continue
            detections.append(
                {
                    "qid": _text(det, "QID") or "",
                    "severity": int(_text(det, "SEVERITY") or 0) or None,
                    "status": _STATUS.get(_text(det, "STATUS") or "", FindingStatus.ACTIVE),
                    "first_found": _dt(_text(det, "FIRST_FOUND_DATETIME")),
                    "last_found": _dt(_text(det, "LAST_FOUND_DATETIME")),
                    "results": _text(det, "RESULTS"),
                }
            )
        return asset, detections

    # ---------- KnowledgeBase ----------

    def _fetch_kb(self, qids: Iterable[str]) -> dict[str, dict]:
        qids = list(qids)
        out: dict[str, dict] = {}
        for i in range(0, len(qids), _KB_BATCH):
            batch = qids[i : i + _KB_BATCH]
            resp = self._http.post(
                KB_PATH, data={"action": "list", "details": "All", "ids": ",".join(batch)}
            )
            resp.raise_for_status()
            root = ET.fromstring(resp.text)
            for vuln in root.iter("VULN"):
                qid = _text(vuln, "QID")
                if not qid:
                    continue
                out[qid] = {
                    "title": _text(vuln, "TITLE"),
                    "cves": [c.text.strip() for c in vuln.findall("./CVE_LIST/CVE/ID") if c.text],
                    "cvss3": _float(_text(vuln, "CVSS_V3/BASE")),
                    "cvss2": _float(_text(vuln, "CVSS/BASE")),
                    "solution": _text(vuln, "SOLUTION"),
                    "exploit_public": vuln.find("./CORRELATION/EXPLOITS") is not None,
                }
        return out
