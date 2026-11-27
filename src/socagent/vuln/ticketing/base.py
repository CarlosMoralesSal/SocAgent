"""Interfaz común de sistemas de tickets."""

from __future__ import annotations

from typing import Protocol

from socagent.vuln.models import RemediationGroup


class TicketingAdapter(Protocol):
    name: str

    def create_ticket(self, group: RemediationGroup) -> str:
        """Crea el ticket y devuelve su clave o sys_id."""
        ...

    def update_ticket(self, ticket_id: str, status: str, note: str) -> None: ...

    def get_ticket_status(self, ticket_id: str) -> str: ...


class DryRunTicketing:
    """Modo sombra: no escribe en el sistema del cliente, solo registra lo que haría."""

    name = "dry-run"

    def __init__(self) -> None:
        self.created: list[RemediationGroup] = []

    def create_ticket(self, group: RemediationGroup) -> str:
        self.created.append(group)
        return f"DRYRUN-{group.group_id}"

    def update_ticket(self, ticket_id: str, status: str, note: str) -> None:
        return None

    def get_ticket_status(self, ticket_id: str) -> str:
        return "open"
