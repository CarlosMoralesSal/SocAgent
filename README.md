# SocAgent

SOC agéntico modular para un SOC multicliente. Los agentes de IA hacen el trabajo
repetitivo y el analista decide. Diseño completo:
[SOC Agéntico: arquitectura modular](https://claude.ai/artifact/ChQ7i18ZmcYmTx4bSjRTcx).

Módulos disponibles:

- **M10, gestión de vulnerabilidades** (escáner Qualys → priorización → tickets).
- **Análisis de vulnerabilidades por inventario tecnológico** (`socagent techvuln`):
  inventario desde Splunk y CrowdStrike Falcon, CVE por tecnología, PoC públicos y
  mitigaciones a consensuar. Detalle en [`src/socagent/techvuln/README.md`](src/socagent/techvuln/README.md).

Y la base común que reutilizarán el resto de módulos.

## Qué hace el módulo M10

1. **Ingesta**: trae hosts y detecciones de Qualys VMDR (Host List Detection + KnowledgeBase) y
   los normaliza a un esquema común independiente del escáner.
2. **Contexto del activo**: criticidad y exposición a Internet. Con CMDB se usa la CMDB; sin ella,
   etiquetas del escáner, reglas por nombre/subred/SO y, por último, un valor por defecto que el
   cliente confirma una vez.
3. **Priorización**: puntuación determinista 0-100 con CVSS, EPSS, catálogo CISA KEV, exploit
   público, criticidad y exposición. Un KEV en un activo expuesto o crítico es siempre `critical`.
4. **Agente priorizador** (Claude en Amazon Bedrock): redacta la justificación de lo crítico, lo
   alto y los casos límite. Solo en casos límite puede proponer subir o bajar un nivel, y queda
   marcado para revisión del analista.
5. **Plan de remediación**: un ticket por corrección y propietario (no uno por CVE). El agente
   redacta los pasos y una mitigación temporal.
6. **Tickets**: Jira o ServiceNow. En **modo sombra** (por defecto) no se escribe nada en los
   sistemas del cliente: solo se genera el informe.

Si el modelo no responde o declina una petición, el módulo sigue funcionando con las
justificaciones por reglas.

## Principios

- **Los datos no salen de AWS**: Claude se usa vía Amazon Bedrock en la cuenta del SOC
  (`AnthropicBedrockMantle`). En producción, con VPC endpoint (PrivateLink).
- **Aislamiento por cliente**: todo evento lleva `tenant_id`; un hallazgo de otro cliente aborta la ejecución.
- **Datos no confiables**: lo que viene de escáneres y sistemas del cliente se pasa al modelo
  marcado como datos, nunca como instrucciones.
- **Credenciales** en AWS Secrets Manager, referenciadas desde la ficha del cliente.

## Estructura

```
src/socagent/
  common/            base común: eventos, bus, registro de clientes, secretos, LLM (Bedrock)
  vuln/
    adapters/        escáneres (qualys.py; Tenable pendiente)
    ticketing/       jira.py, servicenow.py, modo sombra
    criticality.py   criticidad y exposición de activos
    intel.py         EPSS y CISA KEV
    scoring.py       puntuación determinista y SLA
    prioritizer.py   agente priorizador
    remediation.py   agente de remediación y texto del ticket
    pipeline.py      flujo completo e informe
  techvuln/          vulnerabilidades por inventario tecnológico (Splunk + Falcon)
    sources/         splunk.py (API REST), falcon.py (Discover + Spotlight)
    consolidate.py   deduplicación de activos y elección de versión
    cpe.py, nvd.py   producto -> CPE -> CVE con rangos de versión
    exploits.py      PoC/exploits públicos (solo referencias) y su fiabilidad
    analysis.py      reconciliación con Spotlight, KEV/EPSS y prioridad
    agent.py         recomendaciones y resumen ejecutivo (Bedrock), validados
    prompts/         prompt del agente analista de vulnerabilidades
    report.py        informe Markdown y JSON
  cli.py
config/tenants.example.yaml
```

## Uso

```bash
pip install -e ".[dev]"
cp config/tenants.example.yaml config/tenants.yaml   # y ajústalo

# Credenciales de AWS con permiso para Bedrock y Secrets Manager
export SOCAGENT_AWS_REGION=eu-west-1
export SOCAGENT_BEDROCK_MODEL=anthropic.claude-opus-5-5

socagent vuln run --tenants config/tenants.yaml --tenant acme --report acme.md
socagent vuln run --tenants config/tenants.yaml --tenant acme --no-llm      # solo reglas
```

Análisis por inventario tecnológico (Splunk + Falcon):

```bash
socagent techvuln run --tenants config/tenants.yaml --tenant acme --report acme-tec.md --json acme-tec.json
```

Para crear tickets reales hay que poner `shadow_mode: false` en la ficha del cliente **y**
pasar `--live-tickets`.

Tests:

```bash
pytest
```

## Próximos pasos

- Adaptador de Tenable.
- Correlación con Splunk y Falcon NG-SIEM para detectar explotación activa (`vuln.exploitation.suspected`).
- techvuln: flujo de aprobación analista + cliente (hoy el estado viaja en el JSON) y
  envío de las recomendaciones aprobadas al módulo de tickets de M10.
- Verificación de cierre y excepciones consensuadas con el cliente.
- Bus sobre NATS JetStream y persistencia en PostgreSQL.
