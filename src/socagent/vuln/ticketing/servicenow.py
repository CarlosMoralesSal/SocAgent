"""Adaptador de ServiceNow (Table API).

Por defecto crea registros en `incident`. Si el cliente usa Vulnerability
Response, se configura la tabla correspondiente en su ficha.
"""

from __future__ import annotations

import httpx

from socagent.common.tenants import RiskTier
from socagent.vuln.models import RemediationGroup
from socagent.vuln.remediation import render_ticket

# Prioridad de ServiceNow: 1 = crítica ... 4 = baja (via urgency/impact)
_URGENCY = {RiskTier.CRITICAL: "1", RiskTier.HIGH: "1", RiskTier.MEDIUM: "2", RiskTier.LOW: "3"}
_IMPACT = {RiskTier.CRITICAL: "1", RiskTier.HIGH: "2", RiskTier.MEDIUM: "2", RiskTier.LOW: "3"}


class ServiceNowTicketing:
    name = "servicenow"

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        *,
        table: str = "incident",
        client: httpx.Client | None = None,
    ) -> None:
        self._table = table
        self._http = client or httpx.Client(
            base_url=base_url.rstrip("/"),
            auth=(username, password),
            headers={"Accept": "application/json"},
            timeout=30.0,
        )

    def create_ticket(self, group: RemediationGroup) -> str:
        body = {
            "short_description": group.title[:160],
            "description": render_ticket(group),
            "urgency": _URGENCY[group.tier],
            "impact": _IMPACT[group.tier],
            "correlation_id": f"socagent-{group.group_id}",
        }
        resp = self._http.post(f"/api/now/table/{self._table}", json=body)
        resp.raise_for_status()
        return resp.json()["result"]["sys_id"]

    def update_ticket(self, ticket_id: str, status: str, note: str) -> None:
        resp = self._http.patch(
            f"/api/now/table/{self._table}/{ticket_id}", json={"work_notes": f"[{status}] {note}"}
        )
        resp.raise_for_status()

    def get_ticket_status(self, ticket_id: str) -> str:
        resp = self._http.get(
            f"/api/now/table/{self._table}/{ticket_id}", params={"sysparm_fields": "state"}
        )
        resp.raise_for_status()
        return str(resp.json()["result"]["state"])
