# Análisis de vulnerabilidades por inventario tecnológico

Agente de "analista de vulnerabilidades": construye el inventario de tecnologías de un
cliente desde **Splunk** y **CrowdStrike Falcon**, identifica las CVE que le afectan,
localiza PoC/exploits públicos (sin descargarlos) y propone mitigaciones que el analista y
el cliente deben consensuar.

```
Splunk (API REST)        Falcon Discover        Falcon Spotlight
  CMDB / software          hosts + apps           CVE ya detectadas
        \                      |                      /
         +------ consolidación (dedupe de activos y versiones) ------+
                               |
             CPE (mapeo curado) -> NVD (rangos de versión, local)
                               |
       reconciliación con Spotlight: confirmada / solo-spotlight / inferida / no-confirmada
                               |
              CISA KEV + EPSS + PoC (Metasploit, Exploit-DB, GitHub, NVD)
                               |
                  prioridad P1-P4 determinista
                               |
     agente (Claude en Bedrock): recomendaciones + resumen ejecutivo, validados
                               |
          informe Markdown + JSON · eventos vuln.tech.* en el bus
```

## Uso

```bash
socagent techvuln run --tenants config/tenants.yaml --tenant acme \
    --report acme-tecnologias.md --json acme-tecnologias.json

# Sin modelo (solo reglas), sin PoC-in-GitHub, credenciales desde variables de entorno
# secret_ref socagent/acme/splunk -> variables SOCAGENT_ACME_SPLUNK_*
SOCAGENT_ACME_SPLUNK_TOKEN=... SOCAGENT_ACME_FALCON_CLIENT_ID=... SOCAGENT_ACME_FALCON_CLIENT_SECRET=... \
socagent techvuln run --tenants config/tenants.yaml --tenant acme --secrets env --no-llm --no-github-poc
```

Configuración por cliente en `tenants.yaml` → `inventory.splunk` / `inventory.falcon`
(ver `config/tenants.example.yaml`). Puede haber solo una de las dos fuentes.

| Variable de entorno | Uso |
| --- | --- |
| `SOCAGENT_AWS_REGION`, `SOCAGENT_BEDROCK_MODEL` | Claude en Bedrock (como M10) |
| `NVD_API_KEY` | Opcional; sube el límite de NVD de 5 a 50 peticiones / 30 s |
| `SOCAGENT_NVD_URL`, `SOCAGENT_EXPLOITDB_CSV_URL`, `SOCAGENT_METASPLOIT_META_URL`, `SOCAGENT_POC_IN_GITHUB_URL` | Réplicas internas de las fuentes públicas (entornos sin salida a Internet) |

## Fuentes y permisos necesarios

**Splunk** (`/servicesNS/-/<app>/search/v2/jobs/export`, salida NDJSON en streaming).
Usuario o token con rol que pueda buscar en los índices de inventario y leer el lookup de
activos. Búsquedas por defecto (todas parametrizables o sustituibles):

| Nombre | Requiere | Devuelve |
| --- | --- | --- |
| `cmdb_activos` | Lookup de activos de Splunk ES u otra CMDB (`asset_lookup`) | host, ip, mac, owner, priority |
| `software_windows` | Splunk Add-on for Microsoft Windows, `WinHostMon Type=Application` | host, product, version, vendor |
| `paquetes_unix` | Splunk Add-on for Unix and Linux, `sourcetype=package` | host, product, version, vendor |

Cualquier búsqueda extra debe devolver `host` y, si es de software, `product` (y si puede
`version`, `vendor`, `ip`, `mac`, `os`, `falcon_aid`, `serial`, `owner`, `priority`,
`last_seen`). Los valores de `params` se validan para evitar inyección de SPL.

**CrowdStrike Falcon** (OAuth2 client credentials). Scopes de solo lectura:
*Assets (Falcon Discover): Read* y *Vulnerabilities (Spotlight): Read*. En MSSP con
Flight Control, `member_cid` apunta al CID hijo del cliente.

**Fuentes públicas** (solo metadatos; lista de permitidos en `http.py`): NVD API 2.0,
CISA KEV, FIRST EPSS, índice CSV de Exploit-DB, metadatos de módulos de Metasploit y
listados JSON de PoC-in-GitHub.

## Salvaguardas

- **No se descargan ni ejecutan exploits.** `MetadataOnlyClient` solo deja salir
  peticiones a la lista de fuentes permitidas y bloquea rutas de código de exploit
  (`exploit-db.com/download`, `exploitdb/-/raw/.../exploits/...`, `metasploit-framework/.../modules/`,
  extensiones `.py/.rb/.c/.sh/.zip`...). Hay tests que lo comprueban.
- **Los datos del cliente no salen de su nube.** A las fuentes públicas solo se envían
  identificadores CVE y nombres CPE públicos (p. ej. `google:chrome`). La búsqueda de CPE
  por nombre en NVD está desactivada por defecto (`--cpe-search`) porque un nombre de
  software interno ya es información del cliente; aun activada, se omiten los productos que
  contienen el nombre o el id del cliente. El modelo es Claude en Bedrock dentro de la cuenta
  de AWS del SOC.
- **El modelo no busca CVE ni PoC**: lo hace el código, de forma trazable. El agente solo
  redacta. Si su respuesta menciona una CVE o una URL que no estaba en los datos, se descarta
  y se usa el texto por reglas.
- **Acciones consensuadas.** Cada recomendación nace con `analyst_approval` y
  `client_approval` en `pendiente`; `Recommendation.can_apply` solo es verdadero con las dos
  aprobaciones. El módulo no aplica nada.
- **Fuente de cada dato.** Activos, versiones, CVE y PoC llevan su `SourceRef`; el informe
  incluye un anexo con las consultas ejecutadas y la procedencia de cada equipo.

## Cómo decide

**Consolidación.** Los activos se fusionan por AID de Falcon, hostname corto, MAC o número
de serie (la IP sola no fusiona). Versión elegida por producto: Falcon Discover > software
de endpoint en Splunk > CMDB, y a igualdad, la más reciente. Las discrepancias quedan en
"Avisos de consolidación".

**CVE.** Producto → CPE con el mapeo curado `data/cpe_map.yaml` (ampliarlo con lo que
aparezca en "Tecnologías sin CPE"). Se descarga de NVD el histórico del producto una vez y
los rangos se evalúan en local. Los paquetes de distribución (`.el8`, `ubuntu`, `deb`...)
se comparan por versión upstream y llevan aviso de posible backport.

**Detección.** `confirmada` (inventario + Spotlight), `solo-spotlight` (Falcon la ve; falta
mapeo o producto no inventariado), `inferida` (equipo sin Falcon) y `no-confirmada`
(Spotlight cubre el equipo y no la reporta: prioridad limitada a P2 salvo KEV).

**Fiabilidad de PoC.** Alta: módulo de Metasploit con rank ≥ good o Exploit-DB verificado.
Media: Exploit-DB sin verificar, referencia NVD etiquetada "Exploit", repo de GitHub con
≥ 50 estrellas. Baja: resto de repos de GitHub (pueden ser falsos o contener malware).

**Prioridad.**

| Nivel | Regla |
| --- | --- |
| P1 | CISA KEV o explotación activa según Falcon; o CVSS ≥ 9 con PoC fiable o EPSS ≥ 0,5 |
| P2 | CVSS ≥ 7 con PoC, EPSS ≥ 0,1 o equipo expuesto |
| P3 | CVSS ≥ 7, o CVSS ≥ 4 con PoC |
| P4 | Resto |

Sube un nivel si algún equipo afectado es crítico (≥ 4) o está expuesto a Internet.

## Prompt del agente

`prompts/analista_vulnerabilidades.md`. Es el prompt de "analista de vulnerabilidades"
adaptado a que el código ya entrega inventario, CVE y PoC: el modelo redacta
recomendaciones y el resumen ejecutivo, cita solo fuentes recibidas, distingue confirmado
de inferido y no describe cómo explotar nada.

## Supuestos a validar con un entorno real

- Nombres de índice/sourcetype de los add-ons de Splunk de cada cliente (se cambian en `params`).
- Campos de `/discover/combined/applications/v1` con `facet=host_info` y tamaño de página
  máximo de `/discover/combined/hosts/v1` (se usa 100).
- `cve.is_cisa_kev` en Spotlight (si no viene, el KEV se toma igualmente del catálogo de CISA).
