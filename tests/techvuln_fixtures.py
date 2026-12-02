"""Datos simulados de Splunk, Falcon y fuentes públicas para los tests de techvuln."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx

from socagent.common.tenants import FalconConfig, InventorySources, SplunkConfig, TenantConfig

SPLUNK_URL = "https://splunk.acme.example:8089"
FALCON_URL = "https://api.eu-1.crowdstrike.com"

AID_WS = "aaaa0000000000000000000000000001"
AID_WEB = "bbbb0000000000000000000000000002"
AID_LAP = "cccc0000000000000000000000000003"


def tenant() -> TenantConfig:
    return TenantConfig(
        tenant_id="acme",
        name="ACME",
        inventory=InventorySources(
            splunk=SplunkConfig(base_url=SPLUNK_URL, secret_ref="ACME_SPLUNK"),
            falcon=FalconConfig(base_url=FALCON_URL, secret_ref="ACME_FALCON", member_cid="child-cid-1"),
        ),
    )


# ----------------------------------------------------------------- Splunk

SPLUNK_ROWS = {
    "inputlookup": [
        {"host": "web01.acme.local", "ip": "10.50.1.10", "owner": "equipo-web", "priority": "critical"},
        {"host": "dc01", "ip": "10.0.0.5", "priority": "critical"},
    ],
    "WinHostMon": [
        {"host": "WS-001", "product": "Google Chrome", "version": "120.0.6099.71", "vendor": "Google LLC",
         "last_seen": "1764000000"},
        {"host": "WS-001", "product": "7-Zip 23.01 (x64)", "version": "23.01", "vendor": "Igor Pavlov",
         "last_seen": "1764000000"},
    ],
    "sourcetype=package": [
        {"host": "web01", "product": "httpd", "version": "2.4.49", "vendor": "", "last_seen": "1764000000"},
        {"host": "web01", "product": "openssl", "version": "1:1.1.1k-12.el8_9", "vendor": "Red Hat, Inc.",
         "last_seen": "1764000000"},
    ],
}


def splunk_handler(calls: list) -> callable:
    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        assert request.url.path == "/servicesNS/-/search/search/v2/jobs/export"
        form = parse_qs(request.content.decode())
        spl = form["search"][0]
        rows = next((v for k, v in SPLUNK_ROWS.items() if k in spl), [])
        lines = [json.dumps({"preview": True, "result": {"host": "ignorar"}})]
        lines += [json.dumps({"preview": False, "offset": i, "result": r}) for i, r in enumerate(rows)]
        return httpx.Response(200, text="\n".join(lines) + "\n")

    return handle


# ----------------------------------------------------------------- Falcon

def _host(aid, hostname, ip, exposure="No", crit="Unassigned"):
    return {"aid": aid, "hostname": hostname, "local_ip_addresses": [ip], "platform_name": "Windows",
            "os_version": "Windows 11", "internet_exposure": exposure, "criticality": crit,
            "mac_addresses": [], "last_seen_timestamp": "2026-12-01T10:00:00Z"}


FALCON_HOSTS = [
    _host(AID_WS, "WS-001", "10.1.1.20"),
    {**_host(AID_WEB, "web01", "10.50.1.10", exposure="Yes", crit="High"), "platform_name": "Linux",
     "os_version": "RHEL 8.9"},
    _host(AID_LAP, "LAP-002", "10.1.1.33"),
]

FALCON_APPS = [
    {"id": "app1", "name": "Google Chrome", "vendor": "Google", "version": "120.0.6099.109",
     "last_updated_timestamp": "2026-12-01T10:00:00Z", "host": FALCON_HOSTS[0]},
    {"id": "app2", "name": "Google Chrome", "vendor": "Google", "version": "120.0.6099.109",
     "last_updated_timestamp": "2026-12-01T10:00:00Z", "host": FALCON_HOSTS[2]},
    {"id": "app3", "name": "Herramienta Interna ACME", "vendor": "ACME", "version": "1.0",
     "last_updated_timestamp": "2026-12-01T10:00:00Z", "host": FALCON_HOSTS[0]},
]


def _spot(i, aid, hostname, cve, pnv, score, exploit, kev, rems=None, exposure="No"):
    return {
        "id": f"v{i}", "aid": aid, "status": "open", "created_timestamp": "2026-11-20T00:00:00Z",
        "cve": {"id": cve, "base_score": score, "severity": "HIGH", "exploit_status": exploit,
                "exprt_rating": "CRITICAL" if exploit >= 90 else "MEDIUM", "is_cisa_kev": kev,
                "description": f"Descripción de {cve}"},
        "apps": [{"product_name_version": pnv}],
        "host_info": {"hostname": hostname, "internet_exposure": exposure, "asset_criticality": "High"},
        "remediation": {"entities": rems or []},
    }


CHROME_REM = [{"title": "Update Google Chrome", "action": "Actualizar Google Chrome a 120.0.6099.129 o superior",
               "link": "https://chromereleases.googleblog.com/2023/12/stable-channel-update-for-desktop_20.html"}]
FALCON_SPOTLIGHT = [
    _spot(1, AID_WS, "WS-001", "CVE-2023-7024", "Google Chrome 120.0.6099.109", 8.8, 90, True, CHROME_REM),
    _spot(2, AID_LAP, "LAP-002", "CVE-2023-7024", "Google Chrome 120.0.6099.109", 8.8, 90, True, CHROME_REM),
    _spot(3, AID_WEB, "web01", "CVE-2021-41773", "Apache HTTP Server 2.4.49", 7.5, 90, True, exposure="Yes"),
    _spot(4, AID_WEB, "web01", "CVE-2099-9999", "Foo Agent 1.2", 6.5, 0, False, exposure="Yes"),
]


def falcon_handler(calls: list) -> callable:
    def page(resources, req, size=2):
        after = req.url.params.get("after")
        start = int(after) if after else 0
        chunk = resources[start : start + size]
        nxt = str(start + size) if start + size < len(resources) else None
        return httpx.Response(200, json={"meta": {"pagination": {"after": nxt}}, "resources": chunk, "errors": []})

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        path = request.url.path
        if path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "tok", "expires_in": 1799})
        assert request.headers["Authorization"] == "Bearer tok"
        if path == "/discover/combined/hosts/v1":
            return page(FALCON_HOSTS, request)
        if path == "/discover/combined/applications/v1":
            return page(FALCON_APPS, request)
        if path == "/spotlight/combined/vulnerabilities/v1":
            return page(FALCON_SPOTLIGHT, request)
        return httpx.Response(404, json={"errors": [{"message": "not found"}]})

    return handle


# ----------------------------------------------------------------- Fuentes públicas

def _cve(cve_id, cpe_vp, matches, score, av="NETWORK", refs=None, desc=None):
    return {"cve": {
        "id": cve_id, "published": "2023-12-20T00:00:00.000",
        "descriptions": [{"lang": "en", "value": desc or f"Vulnerabilidad {cve_id}"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "HIGH", "attackVector": av,
            "vectorString": f"CVSS:3.1/AV:{av[0]}/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": f"cpe:2.3:a:{cpe_vp}:{m.pop('v', '*')}:*:*:*:*:*:*:*", **m}
            for m in matches]}]}],
        "references": refs or [],
    }}


NVD = {
    "google:chrome": [
        _cve("CVE-2023-7024", "google:chrome", [{"versionEndExcluding": "120.0.6099.129"}], 8.8,
             refs=[{"url": "https://chromereleases.googleblog.com/2023/12/stable-channel-update-for-desktop_20.html",
                    "tags": ["Release Notes", "Vendor Advisory"]}]),
        _cve("CVE-2023-9001", "google:chrome", [{"versionEndExcluding": "119.0"}], 9.6),  # no afecta
    ],
    "apache:http_server": [
        _cve("CVE-2021-41773", "apache:http_server", [{"v": "2.4.49"}], 7.5,
             refs=[{"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]},
                   {"url": "http://packetstormsecurity.com/files/164418/x.html", "tags": ["Exploit", "Third Party Advisory"]}]),
        _cve("CVE-2021-42013", "apache:http_server", [{"v": "2.4.49"}, {"v": "2.4.50"}], 9.8),
    ],
    "7-zip:7-zip": [
        _cve("CVE-2024-11477", "7-zip:7-zip", [{"versionEndExcluding": "24.07"}], 7.8, av="LOCAL"),
    ],
    "openssl:openssl": [
        _cve("CVE-2023-0286", "openssl:openssl",
             [{"versionStartIncluding": "1.1.1", "versionEndExcluding": "1.1.1t"}], 7.4),
    ],
}

KEV = {"vulnerabilities": [
    {"cveID": "CVE-2021-41773", "dueDate": "2021-11-17", "knownRansomwareCampaignUse": "Known",
     "requiredAction": "Apply updates per vendor instructions."},
    {"cveID": "CVE-2021-42013", "dueDate": "2021-11-17", "knownRansomwareCampaignUse": "Known",
     "requiredAction": "Apply updates per vendor instructions."},
    {"cveID": "CVE-2023-7024", "dueDate": "2024-01-23", "knownRansomwareCampaignUse": "Unknown",
     "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product."},
]}

EDB_CSV = (
    "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,"
    "aliases,screenshot_url,application_url,source_url\n"
    "50383,exploits/multiple/webapps/50383.sh,\"Apache HTTP Server 2.4.49 - Directory Traversal / RCE\","
    "2021-10-06,Autor,webapps,multiple,,2021-10-06,2022-02-11,1,CVE-2021-41773,,,,,\n"
    "51193,exploits/windows/local/51193.txt,\"7-Zip 23.01 - Prueba\",2024-11-30,Autor,local,windows,,"
    "2024-11-30,2024-11-30,0,CVE-2024-11477,,,,,\n"
)

MSF = {"exploit_multi/http/apache_normalize_path_rce": {
    "name": "Apache 2.4.49/2.4.50 Traversal RCE", "fullname": "exploit/multi/http/apache_normalize_path_rce",
    "rank": 600, "type": "exploit", "check": True, "disclosure_date": "2021-05-10",
    "references": ["CVE-2021-41773", "CVE-2021-42013"]}}

POC_GITHUB = {"CVE-2021-41773": [
    {"full_name": "alguien/CVE-2021-41773", "html_url": "https://github.com/alguien/CVE-2021-41773",
     "description": "PoC", "stargazers_count": 3, "fork": False, "created_at": "2021-10-06T00:00:00Z"},
    {"full_name": "popular/CVE-2021-41773", "html_url": "https://github.com/popular/CVE-2021-41773",
     "description": "Scanner", "stargazers_count": 300, "fork": False, "created_at": "2021-10-06T00:00:00Z"},
]}


def public_handler(calls: list) -> callable:
    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        url = str(request.url)
        host, path = request.url.host, request.url.path
        if host == "services.nvd.nist.gov" and path.endswith("/cves/2.0"):
            vm = request.url.params["virtualMatchString"].removeprefix("cpe:2.3:a:")
            vulns = NVD.get(vm, [])
            return httpx.Response(200, json={"resultsPerPage": len(vulns), "startIndex": 0,
                                             "totalResults": len(vulns), "vulnerabilities": vulns})
        if host == "services.nvd.nist.gov" and path.endswith("/cpes/2.0"):
            return httpx.Response(200, json={"products": []})
        if "files_exploits.csv" in url:
            return httpx.Response(200, text=EDB_CSV)
        if "modules_metadata_base.json" in url:
            return httpx.Response(200, json=MSF)
        if "PoC-in-GitHub" in url:
            cve = path.rsplit("/", 1)[-1].removesuffix(".json")
            return httpx.Response(200, json=POC_GITHUB[cve]) if cve in POC_GITHUB else httpx.Response(404)
        if "known_exploited_vulnerabilities" in url:
            return httpx.Response(200, json=KEV)
        if host == "api.first.org":
            cves = request.url.params["cve"].split(",")
            return httpx.Response(200, json={"data": [
                {"cve": c, "epss": "0.94" if c.startswith("CVE-2021") else "0.02", "percentile": "0.99"}
                for c in cves]})
        return httpx.Response(404)

    return handle
