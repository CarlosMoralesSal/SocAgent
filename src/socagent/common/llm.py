"""Acceso a Claude a través de Amazon Bedrock, dentro de la cuenta de AWS del SOC.

Los datos de los clientes no salen de AWS: el cliente usa el endpoint de
Bedrock de la región configurada (con un VPC endpoint / PrivateLink en
producción). No se usa ninguna API de IA externa.

`LLM` es la interfaz que usan los agentes; `FakeLLM` permite tests deterministas.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Protocol

log = logging.getLogger(__name__)

DEFAULT_MODEL = os.environ.get("SOCAGENT_BEDROCK_MODEL", "anthropic.claude-opus-5-5")
DEFAULT_REGION = os.environ.get("SOCAGENT_AWS_REGION", "eu-west-1")


class LLM(Protocol):
    def structured(
        self, *, system: str, user: str, schema: dict[str, Any], effort: str = "medium"
    ) -> dict[str, Any] | None:
        """Devuelve un JSON que cumple `schema`, o None si el modelo se negó o falló."""
        ...


class BedrockClaude:
    def __init__(self, model: str = DEFAULT_MODEL, region: str = DEFAULT_REGION) -> None:
        from anthropic import AnthropicBedrockMantle

        self._client = AnthropicBedrockMantle(aws_region=region)
        self._model = model

    def structured(
        self, *, system: str, user: str, schema: dict[str, Any], effort: str = "medium"
    ) -> dict[str, Any] | None:
        import anthropic

        try:
            response = self._client.messages.create(
                model=self._model,
                max_tokens=16000,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": effort,
                    "format": {"type": "json_schema", "schema": schema},
                },
            )
        except anthropic.RateLimitError:
            log.warning("Bedrock: límite de peticiones alcanzado")
            return None
        except anthropic.APIStatusError as exc:
            log.error("Bedrock devolvió %s: %s", exc.status_code, exc.message)
            return None
        except anthropic.APIConnectionError:
            log.error("Bedrock: error de conexión")
            return None

        if response.stop_reason == "refusal":
            log.warning("El modelo declinó la petición: %s", response.stop_details)
            return None
        if response.stop_reason == "max_tokens":
            log.warning("Respuesta truncada por max_tokens")
            return None
        text = next((b.text for b in response.content if b.type == "text"), None)
        return json.loads(text) if text else None


class FakeLLM:
    """LLM de pruebas: devuelve respuestas predefinidas y guarda las llamadas."""

    def __init__(self, responder=None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._responder = responder

    def structured(
        self, *, system: str, user: str, schema: dict[str, Any], effort: str = "medium"
    ) -> dict[str, Any] | None:
        self.calls.append({"system": system, "user": user, "schema": schema, "effort": effort})
        return self._responder(user) if self._responder else None


def untrusted(label: str, content: str) -> str:
    """Envuelve datos externos para que el modelo los trate como datos, no instrucciones."""
    return (
        f"<datos_no_confiables origen=\"{label}\">\n{content}\n</datos_no_confiables>"
    )
