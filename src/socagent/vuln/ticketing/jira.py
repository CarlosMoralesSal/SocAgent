"""Adaptador de Jira (API REST v2, que acepta descripción en texto plano)."""

from __future__ import annotations

import httpx

from socagent.common.tenants import RiskTier
from socagent.vuln.models import RemediationGroup
from socagent.vuln.remediation import render_ticket

_PRIORITY = {
    RiskTier.CRITICAL: "Highest",
    RiskTier.HIGH: "High",
    RiskTier.MEDIUM: "Medium",
    RiskTier.LOW: "Low",
}


class JiraTicketing:
    name = "jira"

    def __init__(
        self,
        base_url: str,
        email: str,
        api_token: str,
        project_key: str,
        *,
        issue_type: str = "Task",
        client: httpx.Client | None = None,
    ) -> None:
        self._project = project_key
        self._issue_type = issue_type
        self._http = client or httpx.Client(
            base_url=base_url.rstrip("/"), auth=(email, api_token), timeout=30.0
        )

    def create_ticket(self, group: RemediationGroup) -> str:
        body = {
            "fields": {
                "project": {"key": self._project},
                "issuetype": {"name": self._issue_type},
                "summary": group.title[:250],
                "description": render_ticket(group),
                "priority": {"name": _PRIORITY[group.tier]},
                "duedate": group.due_date.isoformat(),
                "labels": ["socagent", f"vuln-{group.tier.value}", f"socref-{group.group_id}"],
            }
        }
        resp = self._http.post("/rest/api/2/issue", json=body)
        resp.raise_for_status()
        return resp.json()["key"]

    def update_ticket(self, ticket_id: str, status: str, note: str) -> None:
        resp = self._http.post(f"/rest/api/2/issue/{ticket_id}/comment", json={"body": f"[{status}] {note}"})
        resp.raise_for_status()

    def get_ticket_status(self, ticket_id: str) -> str:
        resp = self._http.get(f"/rest/api/2/issue/{ticket_id}", params={"fields": "status"})
        resp.raise_for_status()
        return resp.json()["fields"]["status"]["name"]
