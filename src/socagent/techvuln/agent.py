"""Agente de análisis: redacta recomendaciones y el resumen ejecutivo.

El modelo (Claude en Amazon Bedrock, en la cuenta de AWS del SOC) no busca CVE
ni PoC: eso lo hace el código de forma determinista y trazable. El agente solo
redacta sobre los datos ya obtenidos. Cada respuesta se valida: si menciona una
CVE o un enlace que no estaba en los datos, se descarta y se usa la versión por
reglas.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from socagent.common.llm import LLM, untrusted
from socagent.techvuln.analysis import AnalysisResult
from socagent.techvuln.exploits import falcon_exploit_label
from socagent.techvuln.models import Detection, Recommendation, Technology, TechVuln
from socagent.techvuln.normalize import Version

log = logging.getLogger(__name__)

SYSTEM_PROMPT = (Path(__file__).parent / "prompts" / "analista_vulnerabilidades.md").read_text(encoding="utf-8")
_BATCH = 12
_CVE_RX = re.compile(r"CVE-\d{4}-\d{4,}")
_URL_RX = re.compile(r"https?://[^\s)\]>\"']+")
_ADVISORY_TAGS = {"Vendor Advisory", "Patch", "Mitigation", "Release Notes"}

REC_SCHEMA = {
    "type": "object",
    "properties": {
        "recomendaciones": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "tech_key": {"type": "string"},
                    "resumen": {"type": "string"},
                    "pasos": {"type": "array", "items": {"type": "string"}},
                    "mitigacion_temporal": {"type": "string"},
                    "validacion": {"type": "string"},
                    "riesgo_cambio": {"type": "string"},
                    "referencias": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["tech_key", "resumen", "pasos", "mitigacion_temporal", "validacion",
                             "riesgo_cambio", "referencias"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["recomendaciones"],
    "additionalProperties": False,
}

SUMMARY_SCHEMA = {
    "type": "object",
    "properties": {"resumen_ejecutivo": {"type": "string"}},
    "required": ["resumen_ejecutivo"],
    "additionalProperties": False,
}


# ------------------------------------------------------------------ por reglas


def _advisories(vs: list[TechVuln], limit: int = 4) -> list[str]:
    urls: list[str] = []
    for v in vs:
        for ref in (v.record.references if v.record else []):
            if _ADVISORY_TAGS & set(ref.get("tags") or []) and ref["url"] not in urls:
                urls.append(ref["url"])
        for r in v.falcon_remediations:
            if r.get("link") and r["link"] not in urls:
                urls.append(r["link"])
    return urls[:limit]


def rule_recommendation(tech: Technology, vs: list[TechVuln], exposed: bool) -> Recommendation:
    fixes = [v.fixed_version for v in vs if v.fixed_version]
    target = max(fixes, key=Version) if fixes else None
    steps: list[str] = []
    if target:
        n = sum(1 for v in vs if v.fixed_version)
        steps.append(f"Actualizar {tech.display_name} de {tech.version or '?'} a {target} o superior "
                     f"(corrige {n} de {len(vs)} CVE según NVD).")
    for r in {(r.get("title") or r.get("action") or ""): r for v in vs for r in v.falcon_remediations}.values():
        text = r.get("action") or r.get("title")
        if text:
            steps.append(f"Remediación de Falcon Spotlight: {text}")
    kev = [v for v in vs if v.kev_required_action]
    for v in kev[:3]:
        steps.append(f"{v.cve} (CISA KEV): {v.kev_required_action}")
    if not steps:
        steps.append(f"Revisar el aviso del fabricante de {tech.display_name}: NVD no indica versión corregida.")
    temp = None
    if exposed:
        temp = "Mientras no se parchee, restringir el acceso desde Internet al servicio afectado y vigilarlo en el SIEM."
    elif kev:
        temp = "Aplicar la mitigación del fabricante indicada en el aviso mientras se planifica el parche."
    return Recommendation(
        tech_key=tech.key,
        summary=(f"Actualizar a {target} o superior." if target else "Aplicar la corrección del fabricante.")
        + (" Hay CVE con explotación activa (CISA KEV)." if kev else ""),
        steps=steps,
        temporary_mitigation=temp,
        validation=(f"Comprobar en Falcon Spotlight que las CVE pasan a cerradas y en el inventario de Splunk/Falcon "
                    f"que la versión instalada es {target or 'la corregida'} o superior."),
        risk_of_change="Probar primero en un grupo piloto; puede requerir reinicio del servicio o del equipo.",
        references=_advisories(vs),
        written_by="reglas",
    )


def rule_summary(result: AnalysisResult) -> str:
    inv = result.inventory
    p1 = [v for v in result.vulns if v.priority.value == "P1"]
    kev = {v.cve for v in result.vulns if v.in_kev}
    affected = {a for v in result.vulns for a in v.assets}
    lines = [
        f"Se han analizado {len(inv.assets)} equipos y {len(inv.technologies)} tecnologías. "
        f"{len(affected)} equipos tienen al menos una vulnerabilidad conocida.",
        f"Hay {len({v.cve for v in p1})} CVE de prioridad P1 y {len(kev)} con explotación activa conocida (CISA KEV).",
    ]
    if result.unmapped:
        n = len(result.unmapped)
        lines.append(f"{n} {'tecnología no se ha' if n == 1 else 'tecnologías no se han'} podido mapear a CPE "
                     f"y {'no se ha evaluado' if n == 1 else 'no se han evaluado'}.")
    lines.append("Las recomendaciones son propuestas pendientes de aprobación por el analista y por el cliente.")
    return " ".join(lines)


# ------------------------------------------------------------------ con agente


class TechVulnAgent:
    def __init__(self, llm: LLM | None) -> None:
        self._llm = llm

    def recommend(self, result: AnalysisResult) -> dict[str, Recommendation]:
        inv = result.inventory
        by_tech = result.by_tech()
        recs: dict[str, Recommendation] = {}
        for key, vs in by_tech.items():
            exposed = any(inv.assets[a].internet_facing for v in vs for a in v.assets if a in inv.assets)
            recs[key] = rule_recommendation(inv.technologies[key], vs, exposed)
        if self._llm is None:
            return recs
        keys = list(by_tech)
        for i in range(0, len(keys), _BATCH):
            batch = keys[i : i + _BATCH]
            payload = [self._tech_payload(inv.technologies[k], by_tech[k], result) for k in batch]
            out = self._llm.structured(
                system=SYSTEM_PROMPT,
                user=("Redacta la recomendación de mitigación de cada tecnología.\n"
                      + untrusted("inventario-y-cve", json.dumps(payload, ensure_ascii=False, indent=1, default=str))),
                schema=REC_SCHEMA,
            )
            if not out:
                log.info("Sin respuesta del modelo: se mantienen las recomendaciones por reglas")
                continue
            for item in out.get("recomendaciones", []):
                key = item.get("tech_key")
                if key not in batch:
                    continue
                allowed_cves = {v.cve for v in by_tech[key]}
                allowed_urls = _urls_in(payload[batch.index(key)])
                if not _grounded(item, allowed_cves, allowed_urls):
                    log.warning("Respuesta del agente para %s cita datos ausentes: se descarta", key)
                    continue
                recs[key] = Recommendation(
                    tech_key=key,
                    summary=item["resumen"].strip(),
                    steps=[s.strip() for s in item["pasos"] if s.strip()],
                    temporary_mitigation=item["mitigacion_temporal"].strip() or None,
                    validation=item["validacion"].strip() or None,
                    risk_of_change=item["riesgo_cambio"].strip() or None,
                    references=[u for u in item["referencias"] if u in allowed_urls],
                    written_by="agente",
                )
        return recs

    def summary(self, result: AnalysisResult) -> tuple[str, str]:
        base = rule_summary(result)
        if self._llm is None:
            return base, "reglas"
        inv = result.inventory
        top = [self._vuln_payload(v, result) for v in result.top(5)]
        stats = {
            "equipos": len(inv.assets),
            "equipos_por_fuente": _source_counts(inv),
            "tecnologias": len(inv.technologies),
            "tecnologias_sin_cpe": len(result.unmapped),
            "cve_por_prioridad": {p: len({v.cve for v in result.vulns if v.priority.value == p})
                                  for p in ("P1", "P2", "P3", "P4")},
            "cve_kev": len({v.cve for v in result.vulns if v.in_kev}),
            "top5": top,
        }
        out = self._llm.structured(
            system=SYSTEM_PROMPT,
            user=("Redacta el resumen ejecutivo (máximo 250 palabras).\n"
                  + untrusted("estadisticas", json.dumps(stats, ensure_ascii=False, indent=1, default=str))),
            schema=SUMMARY_SCHEMA,
        )
        text = (out or {}).get("resumen_ejecutivo", "").strip()
        if not text or not _grounded({"t": text}, {v.cve for v in result.vulns}, _urls_in(stats)):
            return base, "reglas"
        return text, "agente"

    # ------------------------------------------------------------ payloads
    def _vuln_payload(self, v: TechVuln, result: AnalysisResult) -> dict:
        inv = result.inventory
        assets = [inv.assets[a] for a in v.assets if a in inv.assets]
        return {
            "cve": v.cve,
            "tecnologia": inv.technologies[v.tech_key].display_name,
            "version_instalada": inv.technologies[v.tech_key].version,
            "prioridad": v.priority.value,
            "cvss": v.cvss,
            "vector_ataque": v.record.attack_vector if v.record else None,
            "descripcion": (v.record.description or "")[:600] if v.record else None,
            "versiones_afectadas": v.affected_ranges,
            "version_corregida": v.fixed_version,
            "kev": v.in_kev,
            "kev_ransomware": v.kev_ransomware,
            "kev_accion_requerida": v.kev_required_action,
            "kev_fecha_limite": v.kev_due_date,
            "epss": v.epss,
            "falcon_explotacion": falcon_exploit_label(v.falcon_exploit_status),
            "falcon_exprt": v.falcon_exprt,
            "equipos": len(assets),
            "equipos_por_deteccion": {d.value: sum(1 for x in v.assets.values() if x == d) for d in Detection},
            "equipos_expuestos_internet": sum(1 for a in assets if a.internet_facing),
            "equipos_criticos": sum(1 for a in assets if (a.criticality or 0) >= 4),
            "poc": [{"fuente": e.source, "fiabilidad": e.reliability.value, "motivo": e.reliability_reason,
                     "url": e.url} for e in v.exploits[:5]],
            "remediacion_falcon": v.falcon_remediations[:3],
            "avisos_confianza": v.confidence_notes,
            "fuentes": [s.url or s.label() for s in v.sources],
        }

    def _tech_payload(self, tech: Technology, vs: list[TechVuln], result: AnalysisResult) -> dict:
        return {
            "tech_key": tech.key,
            "tecnologia": tech.display_name,
            "fabricante": tech.vendor,
            "version": tech.version,
            "cpe": tech.cpe,
            "equipos": len(tech.asset_ids),
            "fuentes_inventario": sorted({s.label() for i in tech.installations for s in i.sources}),
            "avisos_fabricante": _advisories(vs, 6),
            "cves": [self._vuln_payload(v, result) for v in vs[:15]],
        }


def _source_counts(inv) -> dict[str, int]:
    out = {"splunk": 0, "falcon": 0, "ambas": 0}
    for a in inv.assets.values():
        s = a.source_systems
        if {"splunk", "falcon"} <= s:
            out["ambas"] += 1
        elif "splunk" in s:
            out["splunk"] += 1
        elif "falcon" in s:
            out["falcon"] += 1
    return out


def _urls_in(obj) -> set[str]:
    return set(_URL_RX.findall(json.dumps(obj, ensure_ascii=False, default=str)))


def _grounded(item: dict, allowed_cves: set[str], allowed_urls: set[str]) -> bool:
    text = json.dumps(item, ensure_ascii=False)
    if not set(_CVE_RX.findall(text)) <= allowed_cves:
        return False
    urls = {u.rstrip(".,;") for u in _URL_RX.findall(text)}
    return urls <= {u.rstrip(".,;") for u in allowed_urls}
