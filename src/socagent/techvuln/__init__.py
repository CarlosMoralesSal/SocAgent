"""Análisis de vulnerabilidades por inventario tecnológico.

Construye el inventario de tecnologías de un cliente desde Splunk y CrowdStrike
Falcon (Discover + Spotlight), lo consolida, identifica CVE por tecnología
(NVD + CISA KEV + EPSS), referencia PoC/exploits públicos sin descargarlos y
propone mitigaciones que el analista y el cliente deben consensuar.
"""
