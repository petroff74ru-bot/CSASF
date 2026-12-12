"""Extensible credential resolution for headless Control Plane services.

Production uses systemd's credential directory. Development/legacy environment
fallback is a separate, lower-priority backend and is never configured by the
production systemd unit.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol


class CredentialError(RuntimeError):
    pass


class CredentialBackend(Protocol):
    def read(self, name: str) -> str | None: ...


class SystemdCredentialBackend:
    def __init__(self, environ: dict[str, str]):
        self.environ = environ

    def read(self, name: str) -> str | None:
        directory = self.environ.get("CREDENTIALS_DIRECTORY")
        if not directory:
            return None
        path = Path(directory) / name
        try:
            if path.is_symlink() or not path.is_file():
                raise CredentialError(f"systemd credential is missing or not a regular file: {name}")
            value = path.read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise CredentialError(f"Unable to read systemd credential {name}: {exc}") from exc
        if not value:
            raise CredentialError(f"systemd credential is empty: {name}")
        return value


class EnvironmentFallbackBackend:
    """Development/legacy compatibility only; do not use in production units."""
    def __init__(self, environ: dict[str, str]):
        self.environ = environ

    def read(self, name: str) -> str | None:
        if name == "llm_api_key":
            return self.environ.get("CSASF_LLM_API_KEY") or None
        return None


class CredentialResolver:
    def __init__(self, *, environ: dict[str, str] | None = None,
                 backends: list[CredentialBackend] | None = None):
        self.environ = os.environ if environ is None else environ
        self.backends = backends or [
            SystemdCredentialBackend(self.environ),
            EnvironmentFallbackBackend(self.environ),
        ]

    def resolve(self, name: str, *, required: bool = False) -> str:
        if not name or "/" in name or name in {".", ".."}:
            raise CredentialError("Credential name must be a simple filename")
        for backend in self.backends:
            value = backend.read(name)
            if value:
                return value
        if required:
            raise CredentialError(f"Required credential is unavailable: {name}")
        return ""


def resolve_llm_api_key(environ: dict[str, str] | None = None) -> str:
    values = os.environ if environ is None else environ
    name = values.get("CSASF_LLM_CREDENTIAL_NAME", "llm_api_key")
    return CredentialResolver(environ=values).resolve(name)


def credential_available(environ: dict[str, str] | None = None) -> bool:
    values = os.environ if environ is None else environ
    name = values.get("CSASF_LLM_CREDENTIAL_NAME", "llm_api_key")
    return bool(CredentialResolver(environ=values).resolve(name))
