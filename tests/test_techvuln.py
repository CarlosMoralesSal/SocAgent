import json
from datetime import datetime, timezone

import httpx
import pytest

import techvuln_fixtures as fx
from socagent.common.bus import InMemoryBus
from socagent.common.events import EventType
from socagent.common.llm import FakeLLM
from socagent.common.tenants import SplunkSearch
from socagent.techvuln.agent import TechVulnAgent
from socagent.techvuln.analysis import Analyzer
from socagent.techvuln.consolidate import consolidate
from socagent.techvuln.cpe import CpeResolver
from socagent.techvuln.exploits import ExploitFinder
from socagent.techvuln.http import BlockedFetch, MetadataOnlyClient, check_url
from socagent.techvuln.models import Detection, Priority, Reliability
from socagent.techvuln.normalize import Version, in_range, upstream_version
from socagent.techvuln.nvd import NvdClient
from socagent.techvuln.pipeline import TechVulnPipeline
from socagent.techvuln.report import render_json, render_markdown
from socagent.techvuln.sources.falcon import FalconClient
from socagent.techvuln.sources.splunk import SplunkClient, render_spl
from socagent.vuln.intel import PublicThreatIntel

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


@pytest.fixture
def calls():
    return {"splunk": [], "falcon": [], "public": []}


@pytest.fixture
def splunk(calls):
    t = fx.tenant()
    client = httpx.Client(base_url=fx.SPLUNK_URL, transport=httpx.MockTransport(fx.splunk_handler(calls["splunk"])))
    return SplunkClient(t.inventory.splunk, {"token": "x"}, client=client)


@pytest.fixture
def falcon(calls):
    t = fx.tenant()
    client = httpx.Client(base_url=fx.FALCON_URL, transport=httpx.MockTransport(fx.falcon_handler(calls["falcon"])))
    return FalconClient(t.inventory.falcon, {"client_id": "id", "client_secret": "s"}, client=client, now=NOW)


@pytest.fixture
def public(calls):
    return MetadataOnlyClient(transport=httpx.MockTransport(fx.public_handler(calls["public"])))


@pytest.fixture
def analyzer(public, tmp_path):
    return Analyzer(
        CpeResolver(public, use_nvd_search=True, block_terms=["acme", "ACME"]),
        NvdClient(public, tmp_path / "nvd", min_interval_s=0),
        PublicThreatIntel(tmp_path / "intel", client=public),
        ExploitFinder(public, tmp_path / "exploits"),
    )


# ------------------------------------------------------------------ normalización

def test_version_comparison_and_ranges():
    assert Version("2.4.49") < Version("2.4.50")
    assert Version("1.1.1k") > Version("1.1.1j") and Version("1.1.1k") < Version("1.1.1t")
    assert Version("23.01") == Version("23.1.0")
    assert Version("3.0.0rc1") < Version("3.0.0")
    assert in_range("120.0.6099.109", end_excluding="120.0.6099.129")
    assert not in_range("120.0.6099.129", end_excluding="120.0.6099.129")
    assert upstream_version("1:1.1.1k-12.el8_9") == "1.1.1k"


# ------------------------------------------------------------------ fuentes

def test_splunk_runs_default_searches_and_skips_previews(splunk, calls):
    records, trace = splunk.collect()
    assert {q["consulta"]: q["filas"] for q in trace} == {"cmdb_activos": 2, "software_windows": 2, "paquetes_unix": 2}
    assert all(r.hostname != "ignorar" for r in records)
    chrome = next(r for r in records if r.product == "Google Chrome")
    assert chrome.source.system == "splunk" and chrome.source.detail == "software_windows"
    web = next(r for r in records if r.hostname == "web01.acme.local")
    assert web.criticality == 5 and web.owner == "equipo-web"
    form = calls["splunk"][1].content.decode()
    assert "output_mode=json" in form and "earliest_time=-7d" in form


def test_splunk_rejects_spl_injection_in_params():
    s = SplunkSearch(name="x", kind="software", spl="search index={index_windows}")
    with pytest.raises(ValueError):
        render_spl(s, {"index_windows": "windows | delete"})
    assert render_spl(s, {"index_windows": "win_*"}) == "search index=win_*"


def test_falcon_paginates_and_uses_member_cid(falcon, calls):
    records, spot, trace = falcon.collect()
    assert {q["consulta"]: q["filas"] for q in trace} == {"hosts": 3, "aplicaciones": 3, "vulnerabilidades": 4}
    token_req = calls["falcon"][0]
    assert token_req.url.path == "/oauth2/token" and b"member_cid=child-cid-1" in token_req.content
    # Un único token para todas las páginas
    assert sum(1 for r in calls["falcon"] if r.url.path == "/oauth2/token") == 1
    apps_req = next(r for r in calls["falcon"] if r.url.path.endswith("applications/v1"))
    assert "last_updated_timestamp:>'2026-11-02T00:00:00Z'" in apps_req.url.params["filter"]
    assert spot[0].exploit_status == 90 and spot[0].remediations[0]["title"] == "Update Google Chrome"


# ------------------------------------------------------------------ consolidación

def test_consolidation_merges_sources_and_picks_falcon_version(splunk, falcon):
    r1, _ = splunk.collect()
    r2, spot, _ = falcon.collect()
    inv = consolidate("acme", r1 + r2, spot)
    # WS-001, web01, LAP-002, dc01
    assert len(inv.assets) == 4
    web = next(a for a in inv.assets.values() if a.falcon_aid == fx.AID_WEB)
    assert web.source_systems == {"splunk", "falcon"}
    assert web.criticality == 5 and web.internet_facing  # CMDB de Splunk + exposición de Falcon
    chrome = [t for t in inv.technologies.values() if t.product == "chrome"]
    assert len(chrome) == 1 and chrome[0].version == "120.0.6099.109"
    assert len(chrome[0].installations) == 2
    ws_inst = next(i for i in chrome[0].installations if i.asset_id == next(
        a.asset_id for a in inv.assets.values() if a.falcon_aid == fx.AID_WS))
    assert ws_inst.version_source.system == "falcon-discover"
    assert "120.0.6099.71" in ws_inst.other_versions.values()
    assert any("Versión discrepante" in w for w in inv.warnings)


# ------------------------------------------------------------------ análisis completo

def _run(tenant, analyzer, splunk, falcon, llm=None):
    bus = InMemoryBus()
    pipe = TechVulnPipeline(tenant, analyzer, TechVulnAgent(llm), bus, splunk=splunk, falcon=falcon)
    return pipe.run(), bus


def test_end_to_end_rules_only(analyzer, splunk, falcon, calls):
    t = fx.tenant()
    run, bus = _run(t, analyzer, splunk, falcon)
    res = run.analysis
    by = {(res.inventory.technologies[v.tech_key].product, v.cve): v for v in res.vulns}

    # Apache 2.4.49: KEV + Metasploit (alta) + Exploit-DB verificado + confirmada por Spotlight
    apache = by[("httpd", "CVE-2021-41773")]
    assert apache.priority == Priority.P1 and apache.in_kev and apache.kev_ransomware
    assert Detection.CONFIRMADA in apache.assets.values()
    srcs = {e.source: e.reliability for e in apache.exploits}
    assert srcs["metasploit"] == Reliability.ALTA and srcs["exploit-db"] == Reliability.ALTA
    assert srcs["nvd-ref"] == Reliability.MEDIA
    gh = [e for e in apache.exploits if e.source == "github"]
    assert {e.reliability for e in gh} == {Reliability.MEDIA, Reliability.BAJA}
    # CVE-2021-42013 inferida por versión en web01 y no reportada por Spotlight
    assert by[("httpd", "CVE-2021-42013")].assets and all(
        d == Detection.NO_CONFIRMADA for d in by[("httpd", "CVE-2021-42013")].assets.values())

    # Chrome: en 2 equipos, confirmada por Spotlight, versión corregida desde NVD
    chrome = by[("chrome", "CVE-2023-7024")]
    assert len(chrome.assets) == 2 and set(chrome.assets.values()) == {Detection.CONFIRMADA}
    assert chrome.fixed_version == "120.0.6099.129"
    assert ("chrome", "CVE-2023-9001") not in by  # versión no afectada

    # OpenSSL de RHEL: aviso de backport
    ossl = by[("openssl", "CVE-2023-0286")]
    assert any("backport" in n for n in ossl.confidence_notes)

    # 7-Zip solo en Splunk (sin Falcon en ese equipo para esa app) -> no-confirmada (WS-001 tiene Falcon)
    assert ("7-zip", "CVE-2024-11477") in by

    # CVE solo de Spotlight
    foo = next(v for v in res.vulns if v.cve == "CVE-2099-9999")
    assert set(foo.assets.values()) == {Detection.SPOTLIGHT}

    # Tecnología sin CPE
    assert any(t.display_name == "Herramienta Interna ACME" for t in res.unmapped)

    # Eventos y aislamiento por cliente
    assert [e.type for e in bus.published] == [
        EventType.TECH_INVENTORY_BUILT, EventType.TECH_VULNS_ANALYZED, EventType.TECH_MITIGATION_PROPOSED]
    assert all(e.tenant_id == "acme" for e in bus.published)

    # Ningún dato del cliente sale hacia fuentes públicas
    leaked = ["acme", "web01", "ws-001", "lap-002", "10.50.1.10", "10.1.1.20", fx.AID_WEB]
    for req in calls["public"]:
        blob = (str(req.url) + req.content.decode(errors="ignore")).lower()
        assert not any(x.lower() in blob for x in leaked), req.url

    # Recomendaciones por reglas, pendientes de doble aprobación
    rec = run.recommendations[chrome.tech_key]
    assert "120.0.6099.129" in rec.summary and not rec.can_apply
    assert any("Falcon Spotlight" in s for s in rec.steps)

    md = render_markdown(run)
    for section in ("Resumen ejecutivo", "Las 5 vulnerabilidades más urgentes", "Vulnerabilidades por tecnología",
                    "Tecnologías sin CPE", "Anexo: fuentes", "propuestas"):
        assert section in md
    assert "https://www.rapid7.com/db/modules/exploit/multi/http/apache_normalize_path_rce/" in md
    data = json.loads(render_json(run))
    assert data["tenant_id"] == "acme" and data["vulnerabilities"]


def test_agent_output_is_grounded(analyzer, splunk, falcon):
    def responder(user: str):
        if "resumen ejecutivo" in user:
            return {"resumen_ejecutivo": "Prioridad máxima: CVE-2021-41773 en Apache, con explotación activa."}
        payload = json.loads(user.split("\n", 2)[2].rsplit("\n", 1)[0])
        out = []
        for t in payload:
            text = f"Actualizar {t['tecnologia']}."
            refs = t["avisos_fabricante"][:1]
            if t["tecnologia"] == "7-Zip 23.01 (x64)":
                text += " Ver también CVE-2030-0001."  # inventada: debe descartarse
            out.append({"tech_key": t["tech_key"], "resumen": text, "pasos": ["Paso 1"],
                        "mitigacion_temporal": "", "validacion": "Spotlight", "riesgo_cambio": "bajo",
                        "referencias": refs})
        return {"recomendaciones": out}

    llm = FakeLLM(responder)
    run, _ = _run(fx.tenant(), analyzer, splunk, falcon, llm)
    by_name = {run.analysis.inventory.technologies[k].display_name: r for k, r in run.recommendations.items()}
    assert by_name["7-Zip 23.01 (x64)"].written_by == "reglas"  # alucinación descartada
    assert by_name["Google Chrome"].written_by == "agente"
    assert run.summary_by == "agente" and "CVE-2021-41773" in run.summary
    # El prompt del sistema pulido y los datos marcados como no confiables
    assert "No** describas cómo explotar" in llm.calls[0]["system"]
    assert "<datos_no_confiables" in llm.calls[0]["user"]


def test_llm_failure_falls_back_to_rules(analyzer, splunk, falcon):
    run, _ = _run(fx.tenant(), analyzer, splunk, falcon, FakeLLM())  # devuelve None
    assert run.summary_by == "reglas"
    assert all(r.written_by == "reglas" for r in run.recommendations.values())


# ------------------------------------------------------------------ salvaguardas

@pytest.mark.parametrize("url", [
    "https://www.exploit-db.com/download/50383",
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/exploits/multiple/webapps/50383.sh",
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/multi/http/x.rb",
    "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2021/exploit.py",
    "https://github.com/alguien/CVE-2021-41773/archive/main.zip",
    "https://evil.example/collect?host=web01",
])
def test_exploit_code_and_unknown_hosts_are_blocked(url):
    with pytest.raises(BlockedFetch):
        check_url(url)


def test_metadata_indexes_are_allowed():
    check_url("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv")
    check_url("https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2021/CVE-2021-41773.json")
    check_url("https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:google:chrome")


def test_cpe_search_skips_tenant_named_products(public, calls):
    r = CpeResolver(public, use_nvd_search=True, block_terms=["acme"])
    assert r.resolve("acme", "herramienta interna acme") == (None, None, None)
    assert not calls["public"]
    r.resolve("contoso", "visor")
    assert "keywordSearch=contoso+visor" in str(calls["public"][0].url)
