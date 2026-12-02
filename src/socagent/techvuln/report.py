"""Informe Markdown (analista y, revisado, cliente) y exportación JSON."""

from __future__ import annotations

import json
from datetime import datetime

from socagent.techvuln.agent import _source_counts
from socagent.techvuln.exploits import falcon_exploit_label
from socagent.techvuln.models import Detection, Reliability
from socagent.techvuln.pipeline import TechVulnRun

_DET = {
    Detection.CONFIRMADA: "Confirmada (inventario + Spotlight)",
    Detection.SPOTLIGHT: "Solo Spotlight",
    Detection.INFERIDA: "Inferida por versión",
    Detection.NO_CONFIRMADA: "Inferida; Spotlight no la ve",
}


def _cell(s) -> str:
    return str(s if s is not None else "-").replace("|", "\\|").replace("\n", " ")


def _poc(v) -> str:
    if not v.exploits:
        lbl = falcon_exploit_label(v.falcon_exploit_status)
        return f"Sin PoC pública indexada{f' · Falcon: {lbl}' if lbl else ''}"
    best = v.best_exploit
    n = {r: sum(1 for e in v.exploits if e.reliability == r) for r in Reliability}
    counts = ", ".join(f"{k.value}: {c}" for k, c in n.items() if c)
    return f"[{best.source}]({best.url}) (fiabilidad {best.reliability.value}) · {counts}"


def render_markdown(run: TechVulnRun) -> str:
    res, inv, tenant = run.analysis, run.analysis.inventory, run.tenant
    counts = _source_counts(inv)
    by_tech = res.by_tech()
    L: list[str] = [
        f"# Análisis de vulnerabilidades por tecnología · {tenant.name}",
        "",
        f"Generado: {run.generated_at:%Y-%m-%d %H:%M} UTC · Equipos: {len(inv.assets)} "
        f"(Splunk {counts['splunk']} · CrowdStrike {counts['falcon']} · ambas {counts['ambas']}) · "
        f"Tecnologías: {len(inv.technologies)} · CVE: {len({v.cve for v in res.vulns})}",
        "",
        "> Todas las recomendaciones son **propuestas**: se aplicarán solo con la aprobación del analista "
        "del SOC y del responsable del cliente. Este módulo no descarga ni ejecuta exploits: solo los referencia.",
        "",
        f"## Resumen ejecutivo ({'agente' if run.summary_by == 'agente' else 'reglas'})",
        "",
        run.summary,
        "",
        "### Las 5 vulnerabilidades más urgentes",
        "",
        "| # | CVE | Tecnología | Prioridad | CVSS | Explotación activa | PoC / exploit | Equipos (Splunk · CrowdStrike) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for i, v in enumerate(res.top(5), 1):
        t = inv.technologies[v.tech_key]
        assets = [inv.assets[a] for a in v.assets if a in inv.assets]
        sp = sum(1 for a in assets if "splunk" in a.source_systems)
        fa = sum(1 for a in assets if "falcon" in a.source_systems)
        active = "Sí (CISA KEV)" if v.in_kev else ("Sí (Falcon)" if (v.falcon_exploit_status or 0) >= 90 else "No conocida")
        L.append(f"| {i} | [{v.cve}](https://nvd.nist.gov/vuln/detail/{v.cve}) | {_cell(t.label)} | "
                 f"{v.priority.value} | {_cell(v.cvss)} | {active} | {_poc(v)} | {len(assets)} ({sp} · {fa}) |")

    L += ["", "## Vulnerabilidades por tecnología", ""]
    for key, vs in by_tech.items():
        t = inv.technologies[key]
        rec = run.recommendations.get(key)
        srcs = sorted({s.label() for i in t.installations for s in i.sources})
        n_assets = len({a for v in vs for a in v.assets})
        L += [
            f"### {t.label} · {n_assets} equipos · prioridad máx. "
            f"{min(v.priority.value for v in vs)}",
            "",
            f"Fuentes del inventario: {', '.join(srcs) or 'Falcon Spotlight'}"
            + (f" · CPE `{t.cpe}` ({t.cpe_confidence})" if t.cpe else ""),
            "",
            "| Prioridad | CVE | CVSS | KEV | EPSS | Versiones afectadas | Impacto / vector | PoC / exploit | Detección | Fuente |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for v in vs[:40]:
            det = ", ".join(f"{_DET[d]}: {sum(1 for x in v.assets.values() if x == d)}"
                            for d in Detection if d in v.assets.values())
            desc = (v.record.description or "")[:160] + ("…" if v.record and len(v.record.description or "") > 160 else "") if v.record else ""
            av = v.record.attack_vector if v.record else None
            src = ", ".join(sorted({s.system for s in v.sources}))
            L.append(
                f"| {v.priority.value} | [{v.cve}](https://nvd.nist.gov/vuln/detail/{v.cve}) | {_cell(v.cvss)} | "
                f"{'Sí' if v.in_kev else 'No'} | {f'{v.epss:.2f}' if v.epss is not None else '-'} | "
                f"{_cell('; '.join(v.affected_ranges) or '-')} | {_cell(desc)}{f' (vector: {av})' if av else ''} | "
                f"{_poc(v)} | {det} | {src} |"
            )
        if len(vs) > 40:
            L.append(f"\n_{len(vs) - 40} CVE más de menor prioridad en el JSON._")
        notes = sorted({n for v in vs for n in v.confidence_notes})
        if notes:
            L += ["", "Avisos de confianza: " + "; ".join(notes) + "."]
        if rec:
            L += ["", f"**Recomendación propuesta** ({rec.written_by}) · estado: analista "
                  f"{rec.analyst_approval.value}, cliente {rec.client_approval.value}", "", rec.summary, ""]
            L += [f"{n}. {s}" for n, s in enumerate(rec.steps, 1)]
            if rec.temporary_mitigation:
                L.append(f"\n- Mitigación temporal: {rec.temporary_mitigation}")
            if rec.validation:
                L.append(f"- Validación: {rec.validation}")
            if rec.risk_of_change:
                L.append(f"- Riesgo del cambio: {rec.risk_of_change}")
            if rec.references:
                L.append("- Referencias: " + ", ".join(rec.references))
        L.append("")

    review: list[str] = []
    if res.unmapped:
        review += ["### Tecnologías sin CPE (no evaluadas; ampliar `data/cpe_map.yaml`)", ""]
        review += [f"- {t.label} ({t.vendor or 'fabricante desconocido'}) · "
                   f"{len(t.asset_ids)} equipos" for t in sorted(res.unmapped, key=lambda t: -len(t.asset_ids))[:60]]
        review.append("")
    if res.no_version:
        review += ["### Tecnologías sin versión en ninguna fuente", ""]
        review += [f"- {t.display_name} · {len(t.asset_ids)} equipos" for t in res.no_version[:40]]
        review.append("")
    if inv.warnings:
        review += ["### Avisos de consolidación", ""] + [f"- {w}" for w in inv.warnings[:60]] + [""]
    if review:
        L += ["## Para revisar por el analista", ""] + review

    L += ["## Anexo: fuentes", "", "### Consultas ejecutadas", "",
          "| Fuente | Consulta | Filas | Error |", "| --- | --- | --- | --- |"]
    for q in inv.queries:
        L.append(f"| {q['fuente']} | {_cell(q.get('consulta'))} | {q.get('filas', 0)} | {_cell(q.get('error'))} |")
    L += ["", "### Equipos afectados y su procedencia", "",
          "| Equipo | IP | SO | Criticidad | Expuesto | Fuentes |", "| --- | --- | --- | --- | --- | --- |"]
    affected = {a for v in res.vulns for a in v.assets}
    for a in sorted((inv.assets[x] for x in affected if x in inv.assets), key=lambda a: a.name)[:300]:
        L.append(f"| {_cell(a.name)} | {_cell(', '.join(a.ips[:3]))} | {_cell(a.os)} | {_cell(a.criticality)} | "
                 f"{'Sí' if a.internet_facing else 'No'} | {', '.join(sorted({s.label() for s in a.sources}))} |")
    L += ["", "Fuentes públicas: NVD (nvd.nist.gov), CISA KEV, FIRST EPSS, Exploit-DB, Metasploit (Rapid7), "
          "PoC-in-GitHub (nomi-sec). A estas fuentes solo se envían identificadores CVE y nombres de producto."]
    return "\n".join(L) + "\n"


def render_json(run: TechVulnRun) -> str:
    res, inv = run.analysis, run.analysis.inventory
    data = {
        "tenant_id": inv.tenant_id,
        "generated_at": run.generated_at.isoformat(),
        "summary": {"text": run.summary, "by": run.summary_by},
        "queries": inv.queries,
        "assets": [a.model_dump(mode="json") for a in inv.assets.values()],
        "technologies": [
            {**t.model_dump(mode="json"), "recommendation":
             run.recommendations[t.key].model_dump(mode="json") if t.key in run.recommendations else None}
            for t in inv.technologies.values()
        ],
        "vulnerabilities": [v.model_dump(mode="json") for v in res.vulns],
        "unmapped": [t.key for t in res.unmapped],
        "warnings": inv.warnings,
    }
    return json.dumps(data, ensure_ascii=False, indent=1, default=str)
