"""Bus de eventos.

`EventBus` es la interfaz; `InMemoryBus` sirve para desarrollo y tests. En
producción se sustituye por una implementación sobre NATS JetStream sin tocar
los módulos.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Callable, Protocol

from socagent.common.events import Envelope, EventType

Handler = Callable[[Envelope], None]


class EventBus(Protocol):
    def publish(self, event: Envelope) -> None: ...

    def subscribe(self, event_type: EventType, handler: Handler) -> None: ...


class InMemoryBus:
    """Bus síncrono en memoria. Guarda todo lo publicado para auditoría y tests."""

    def __init__(self) -> None:
        self._handlers: dict[EventType, list[Handler]] = defaultdict(list)
        self.published: list[Envelope] = []

    def publish(self, event: Envelope) -> None:
        self.published.append(event)
        for handler in self._handlers[event.type]:
            handler(event)

    def subscribe(self, event_type: EventType, handler: Handler) -> None:
        self._handlers[event_type].append(handler)

    def of_type(self, event_type: EventType) -> list[Envelope]:
        return [e for e in self.published if e.type == event_type]
