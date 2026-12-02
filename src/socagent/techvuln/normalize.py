"""Normalización de fabricante, producto y versión, y comparación de versiones."""

from __future__ import annotations

import re
from functools import total_ordering

_VENDOR_SUFFIXES = re.compile(
    r"[,.]?\s+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|s\.?a\.?|s\.?l\.?|"
    r"ag|bv|plc|foundation|software|technologies|systems|project|team|community)\.?$",
    re.I,
)
VENDOR_ALIASES = {
    "the apache software foundation": "apache",
    "apache software foundation": "apache",
    "igor pavlov": "7-zip",
    "the git development community": "git",
    "the document foundation": "libreoffice",
    "python software foundation": "python",
    "oracle america": "oracle",
    "videolan": "videolan",
    "don ho": "notepad-plus-plus",
    "notepad++ team": "notepad-plus-plus",
    "simon tatham": "putty",
    "red hat": "redhat",
    "canonical": "canonical",
    "vmware by broadcom": "vmware",
}
_PRODUCT_NOISE = [
    re.compile(r"\((x64|x86|64-bit|32-bit|amd64|arm64)[^)]*\)", re.I),
    re.compile(r"\b(x64|x86|64-bit|32-bit|amd64|arm64|x86_64|i686|noarch)\b", re.I),
    re.compile(r"\b[a-z]{2}-[A-Z]{2}\b"),  # es-ES, en-US
    re.compile(r"\s+v?\d+(\.\d+)+[a-z0-9.\-]*\s*$", re.I),  # versión al final del nombre
    re.compile(r"\s+\d+\s*$"),  # "Office 16"
    re.compile(r"[™®©]"),
]
_DISTRO = re.compile(r"(\.el\d|\.fc\d|ubuntu|deb\d|\+deb|\.amzn\d|\.sles|\.suse|-\d+\.module)", re.I)


def norm_vendor(vendor: str | None) -> str:
    if not vendor:
        return ""
    v = re.sub(r"\s+", " ", vendor.strip().lower())
    if v in VENDOR_ALIASES:
        return VENDOR_ALIASES[v]
    v = re.sub(r"^the\s+", "", v)
    for _ in range(2):
        v = _VENDOR_SUFFIXES.sub("", v).strip(" ,.")
    return VENDOR_ALIASES.get(v, v)


def norm_product(product: str | None, vendor: str = "") -> str:
    if not product:
        return ""
    p = product.strip()
    for rx in _PRODUCT_NOISE:
        p = rx.sub(" ", p)
    p = re.sub(r"\s+", " ", p).strip(" -_").lower()
    if vendor and p.startswith(vendor + " ") and len(p) > len(vendor) + 1:
        p = p[len(vendor) + 1 :]
    return p


def is_distro_package(version: str | None) -> bool:
    return bool(version and _DISTRO.search(version))


def upstream_version(version: str | None) -> str | None:
    """Quita epoch (`1:`) y la release de distro (`-12.el8`) para comparar con NVD."""
    if not version:
        return None
    v = version.strip()
    v = re.sub(r"^\d+:", "", v)
    if is_distro_package(v) or re.search(r"-\d", v):
        v = v.split("-", 1)[0]
    v = re.sub(r"\+.*$", "", v)
    return v or None


@total_ordering
class Version:
    """Comparación tolerante: 2.4.49 < 2.4.50, 1.1.1k > 1.1.1j, 23.01 == 23.1."""

    def __init__(self, raw: str) -> None:
        self.raw = raw
        parts = re.findall(r"\d+|[a-z]+", raw.lower())
        self.key = tuple((0, int(p), "") if p.isdigit() else (-1 if p in _PRE else 1, 0, p) for p in parts)

    def _cmp_key(self, n: int):
        k = list(self.key)
        while len(k) < n:
            k.append((0, 0, ""))
        # Quitar ceros finales para que 23.1 == 23.1.0
        return tuple(k)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        n = max(len(self.key), len(other.key))
        return self._cmp_key(n) == other._cmp_key(n)

    def __lt__(self, other: "Version") -> bool:
        n = max(len(self.key), len(other.key))
        return self._cmp_key(n) < other._cmp_key(n)

    def __hash__(self) -> int:
        k = list(self.key)
        while k and k[-1] == (0, 0, ""):
            k.pop()
        return hash(tuple(k))

    def __repr__(self) -> str:
        return f"Version({self.raw!r})"


_PRE = {"alpha", "a", "beta", "b", "rc", "pre", "dev", "preview"}


def in_range(
    version: str,
    *,
    exact: str | None = None,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    v = Version(version)
    if exact is not None:
        return v == Version(exact)
    if not any((start_including, start_excluding, end_including, end_excluding)):
        return True  # todas las versiones
    if start_including and v < Version(start_including):
        return False
    if start_excluding and v <= Version(start_excluding):
        return False
    if end_including and v > Version(end_including):
        return False
    if end_excluding and v >= Version(end_excluding):
        return False
    return True
