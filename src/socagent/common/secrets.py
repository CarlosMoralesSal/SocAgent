"""Acceso a credenciales por cliente.

En AWS se leen de Secrets Manager con boto3. Para desarrollo local existe
`EnvSecrets`, que lee variables de entorno.
"""

from __future__ import annotations

import json
import os
from typing import Protocol


class SecretProvider(Protocol):
    def get(self, secret_ref: str) -> dict[str, str]: ...


class AwsSecretsManager:
    def __init__(self, region: str | None = None) -> None:
        import boto3  # dependencia transitiva de anthropic[bedrock]

        self._client = boto3.client("secretsmanager", region_name=region)

    def get(self, secret_ref: str) -> dict[str, str]:
        resp = self._client.get_secret_value(SecretId=secret_ref)
        return json.loads(resp["SecretString"])


class EnvSecrets:
    """`secret_ref` = prefijo de variables. "ACME_QUALYS" lee ACME_QUALYS_USERNAME, etc."""

    def get(self, secret_ref: str) -> dict[str, str]:
        prefix = secret_ref.upper().replace("/", "_").replace("-", "_") + "_"
        return {
            k[len(prefix):].lower(): v for k, v in os.environ.items() if k.startswith(prefix)
        }
