"""Interfaz común de los adaptadores de escáner.

Los agentes solo conocen esta interfaz. Añadir un escáner nuevo (Tenable,
Rapid7...) es escribir otra clase que la implemente.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterator, Protocol

from socagent.vuln.models import Finding


class ScannerAdapter(Protocol):
    name: str

    def fetch_findings(self, since: datetime | None = None) -> Iterator[Finding]:
        """Hallazgos abiertos (y cerrados desde `since`, para verificar), ya normalizados."""
        ...

    def request_rescan(self, asset_ids: list[str]) -> str:
        """Pide un reescaneo de verificación. Devuelve una referencia del escáner."""
        ...
