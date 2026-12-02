"""Resolución tecnología -> CPE (vendor:product en el diccionario de NVD).

1. Mapeo curado (`data/cpe_map.yaml`): confianza alta.
2. Opcional (desactivado por defecto): búsqueda en la API de CPE de NVD por
   palabras clave. Confianza media, y la tecnología queda marcada para que el
   analista confirme el mapeo.
3. Sin resultado: la tecnología aparece en "Tecnologías sin CPE" del informe.

Cuidado con la búsqueda en NVD: un nombre de software interno ("Portal Nóminas
ACME") ya es información del cliente. Por eso es opcional, nunca se buscan
productos que contengan el nombre o el id del cliente (`block_terms`) y solo se
envían el fabricante y el producto normalizados.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

import httpx
import yaml

from socagent.techvuln.http import NVD_URL
from socagent.techvuln.models import SourceRef

log = logging.getLogger(__name__)
_MAP_PATH = Path(__file__).parent / "data" / "cpe_map.yaml"


class CpeResolver:
    def __init__(
        self,
        http: httpx.Client | None = None,
        *,
        map_path: Path | None = None,
        extra_map: list[dict] | None = None,
        use_nvd_search: bool = False,
        api_key: str | None = None,
        block_terms: list[str] | None = None,
    ) -> None:
        entries = yaml.safe_load((map_path or _MAP_PATH).read_text(encoding="utf-8")) or []
        self._map = [*(extra_map or []), *entries]
        self._http = http
        self._use_nvd = use_nvd_search and http is not None
        self._api_key = api_key
        self._block = [t.lower() for t in (block_terms or []) if len(t) >= 3]
        self._cache: dict[tuple[str, str], tuple[str | None, SourceRef | None, str | None]] = {}

    def resolve(self, vendor: str, product: str) -> tuple[str | None, SourceRef | None, str | None]:
        """Devuelve (cpe "vendor:product", fuente, confianza)."""
        key = (vendor, product)
        if key not in self._cache:
            self._cache[key] = self._resolve(vendor, product)
        return self._cache[key]

    def _resolve(self, vendor: str, product: str):
        for e in self._map:
            if product in e["products"] and (not e.get("vendors") or vendor in e["vendors"]):
                return e["cpe"], SourceRef(system="mapeo-cpe", detail="cpe_map.yaml"), "alta"
        text = f"{vendor} {product}".lower()
        if self._use_nvd and product and not any(t in text for t in self._block):
            return self._search_nvd(vendor, product)
        return None, None, None

    def _search_nvd(self, vendor: str, product: str):
        words = " ".join(w for w in [vendor, product] if w)
        headers = {"apiKey": self._api_key} if self._api_key else {}
        try:
            resp = self._http.get(
                f"{NVD_URL}/cpes/2.0",
                params={"keywordSearch": words, "resultsPerPage": 50},
                headers=headers,
            )
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            log.warning("Búsqueda de CPE en NVD falló para %r: %s", words, exc)
            return None, None, None
        best: tuple[int, str] | None = None
        ptoks = set(re.split(r"[\s_\-]+", product))
        for p in resp.json().get("products", []):
            cpe = (p.get("cpe") or {})
            if cpe.get("deprecated"):
                continue
            parts = cpe.get("cpeName", "").split(":")
            if len(parts) < 5 or parts[2] != "a":
                continue
            c_vendor, c_product = parts[3], parts[4]
            ctoks = set(re.split(r"[_\-]+", c_product.replace("\\", "")))
            score = 3 * len(ptoks & ctoks) - len(ctoks - ptoks)
            if vendor and (c_vendor == vendor.replace(" ", "_") or c_vendor in vendor.split()):
                score += 3
            if ptoks & ctoks and (best is None or score > best[0]):
                best = (score, f"{c_vendor}:{c_product}")
        if best is None or best[0] < 3:
            return None, None, None
        src = SourceRef(system="nvd", detail="cpes/2.0 keywordSearch", record_id=best[1],
                        url=f"https://nvd.nist.gov/products/cpe/search/results?keyword={best[1]}")
        return best[1], src, "media"
