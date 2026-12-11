"""Model metadata and optional Layer 4 execution.

Scans can record model metadata in two ways:

* a build pipeline reports the model it used through the scan API;
* the worker runs the existing AI Auditor against a local Ollama server when
  ``SECURITY_SERVICE_LLM_ENABLED=true``.

The evidence document only keeps model identity, digest, and aggregate audit
counts. Prompts, source code, and completions are never written to evidence,
logs, or telemetry.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from ..core.ai_auditor import AIAuditor, OllamaClient
from ..types.violations import ScanContext
from .config import ServiceSettings
from .source_files import iter_python_files

logger = logging.getLogger(__name__)

NOT_INVOKED = "not-invoked"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_AI_SOURCES = frozenset({"none", "worker", "pipeline"})
_AI_STATUSES = frozenset({"not-invoked", "declared", "completed", "partial", "unavailable"})


def normalize_digest(value: Any, *, field_name: str = "digest") -> str | None:
    """Normalize an Ollama-style hex digest to ``sha256:<hex>``."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string or null")
    digest = value.strip().lower()
    if _HEX_DIGEST.match(digest):
        return f"sha256:{digest}"
    if not _DIGEST.match(digest):
        raise ValueError(f"{field_name} must be a SHA-256 digest")
    return digest


def _optional_string(value: Any, *, field_name: str, max_length: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string or null")
    text = value.strip()
    if not text:
        raise ValueError(f"{field_name} must not be empty")
    if len(text) > max_length:
        raise ValueError(f"{field_name} is too long")
    return text


@dataclass(frozen=True)
class ModelMetadata:
    """Identity of the model that produced Layer 4 results."""

    name: str = NOT_INVOKED
    digest: str | None = None
    policy_version: str | None = None
    provider: str | None = None
    family: str | None = None
    parameter_size: str | None = None
    quantization: str | None = None

    @property
    def invoked(self) -> bool:
        return self.name != NOT_INVOKED

    def as_evidence(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "digest": self.digest,
            "policy_version": self.policy_version,
            "provider": self.provider,
            "family": self.family,
            "parameter_size": self.parameter_size,
            "quantization": self.quantization,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ModelMetadata:
        if not isinstance(value, Mapping):
            raise TypeError("model must be an object")
        name = _optional_string(value.get("name"), field_name="model.name", max_length=120)
        if name is None:
            raise ValueError("model.name is required")
        digest = normalize_digest(value.get("digest"), field_name="model.digest")
        if name == NOT_INVOKED and digest is not None:
            raise ValueError("model.digest must be null when the model is not invoked")
        return cls(
            name=name,
            digest=digest,
            policy_version=_optional_string(
                value.get("policy_version"),
                field_name="model.policy_version",
                max_length=120,
            ),
            provider=_optional_string(
                value.get("provider"), field_name="model.provider", max_length=60
            ),
            family=_optional_string(value.get("family"), field_name="model.family", max_length=60),
            parameter_size=_optional_string(
                value.get("parameter_size"),
                field_name="model.parameter_size",
                max_length=40,
            ),
            quantization=_optional_string(
                value.get("quantization"),
                field_name="model.quantization",
                max_length=60,
            ),
        )


NOT_INVOKED_MODEL = ModelMetadata()


@dataclass(frozen=True)
class AIAuditSummary:
    """Aggregate Layer 4 counts; deliberately contains no source or prompts."""

    source: str = "none"
    status: str = "not-invoked"
    files_analyzed: int = 0
    invocations: int = 0
    responses: int = 0
    skipped_files: int = 0
    max_confidence: float | None = None

    def as_evidence(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status": self.status,
            "files_analyzed": self.files_analyzed,
            "invocations": self.invocations,
            "responses": self.responses,
            "skipped_files": self.skipped_files,
            "max_confidence": self.max_confidence,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> AIAuditSummary:
        if not isinstance(value, Mapping):
            raise TypeError("ai must be an object")
        source = value.get("source", "none")
        status = value.get("status", "not-invoked")
        if source not in _AI_SOURCES:
            raise ValueError(f"Unsupported ai.source: {source!r}")
        if status not in _AI_STATUSES:
            raise ValueError(f"Unsupported ai.status: {status!r}")

        def _count(key: str) -> int:
            raw = value.get(key, 0)
            if not isinstance(raw, int) or isinstance(raw, bool) or raw < 0:
                raise ValueError(f"ai.{key} must be a non-negative integer")
            return raw

        confidence = value.get("max_confidence")
        if confidence is not None:
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
                raise ValueError("ai.max_confidence must be a number or null")
            confidence = float(confidence)
            if not 0.0 <= confidence <= 1.0:
                raise ValueError("ai.max_confidence must be between 0 and 1")

        return cls(
            source=str(source),
            status=str(status),
            files_analyzed=_count("files_analyzed"),
            invocations=_count("invocations"),
            responses=_count("responses"),
            skipped_files=_count("skipped_files"),
            max_confidence=confidence,
        )


@dataclass(frozen=True)
class ResolvedModel:
    """Model identity plus aggregate audit counts for one scan."""

    model: ModelMetadata
    ai: AIAuditSummary


def _detail_string(value: Any, max_length: int) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:max_length] if text else None


def model_from_ollama_tags(
    payload: Any,
    *,
    requested_model: str,
    policy_version: str | None,
) -> ModelMetadata | None:
    if not isinstance(payload, Mapping):
        return None
    entries = payload.get("models")
    if not isinstance(entries, list):
        return None
    candidates = {requested_model, f"{requested_model}:latest"}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        name = entry.get("name") or entry.get("model")
        if not isinstance(name, str) or name not in candidates:
            continue
        details = entry.get("details")
        detail_map = details if isinstance(details, Mapping) else {}
        try:
            digest = normalize_digest(entry.get("digest"), field_name="model.digest")
        except ValueError:
            digest = None
        family = detail_map.get("family")
        parameter_size = detail_map.get("parameter_size")
        quantization = detail_map.get("quantization_level")
        return ModelMetadata(
            name=name,
            digest=digest,
            policy_version=policy_version,
            provider="ollama",
            family=_detail_string(family, 60),
            parameter_size=_detail_string(parameter_size, 40),
            quantization=_detail_string(quantization, 60),
        )
    return None


def fetch_ollama_model(settings: ServiceSettings) -> ModelMetadata | None:
    """Return metadata for the configured model, or None when unavailable."""
    url = settings.llm_base_url.rstrip("/") + "/api/tags"
    try:
        with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
            response = client.get(url)
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError):
        logger.warning("Ollama model metadata is unavailable")
        return None
    return model_from_ollama_tags(
        payload,
        requested_model=settings.llm_model,
        policy_version=settings.llm_policy_version,
    )


def _run_local_audit_sync(root: Path, settings: ServiceSettings) -> ResolvedModel:
    metadata = fetch_ollama_model(settings)
    if metadata is None:
        return ResolvedModel(
            NOT_INVOKED_MODEL,
            AIAuditSummary(source="worker", status="unavailable"),
        )

    files = iter_python_files(root, settings.max_source_file_bytes)
    selected = files[: settings.llm_max_files]
    skipped = max(0, len(files) - len(selected))
    if not selected:
        return ResolvedModel(
            NOT_INVOKED_MODEL,
            AIAuditSummary(source="worker", status="not-invoked"),
        )

    client = OllamaClient(
        model=metadata.name,
        base_url=settings.llm_base_url,
        timeout=settings.llm_timeout_seconds,
    )
    auditor = AIAuditor(ollama_client=client)
    invocations = 0
    responses = 0
    errors = 0
    confidences: list[float] = []
    try:
        if not auditor.llm_available:
            return ResolvedModel(
                NOT_INVOKED_MODEL,
                AIAuditSummary(
                    source="worker",
                    status="unavailable",
                    skipped_files=skipped,
                ),
            )
        for path in selected:
            relative = path.relative_to(root).as_posix()
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                errors += 1
                continue
            context = ScanContext(
                project_path=str(root),
                phase="service-ai",
                developer_id="security-service",
                modified_files=[relative],
            )
            invocations += 1
            try:
                result = auditor.audit(content, [], context)
            except Exception:  # noqa: BLE001 - one file must not fail the scan
                logger.warning("Model layer failed for one file: %s", relative)
                errors += 1
                continue
            if result.llm_response is not None:
                responses += 1
                confidences.append(float(result.confidence))
    finally:
        auditor.close()

    status = "completed" if responses == invocations and errors == 0 else "partial"
    return ResolvedModel(
        metadata,
        AIAuditSummary(
            source="worker",
            status=status,
            files_analyzed=invocations,
            invocations=invocations,
            responses=responses,
            skipped_files=skipped + errors,
            max_confidence=max(confidences) if confidences else None,
        ),
    )


async def resolve_scan_model(
    *,
    root: Path,
    settings: ServiceSettings,
    declared: Mapping[str, Any] | None = None,
) -> ResolvedModel:
    """Resolve declared or locally produced model metadata for one scan."""
    if declared is not None:
        model = ModelMetadata.from_mapping(declared)
        if not model.invoked:
            return ResolvedModel(
                model,
                AIAuditSummary(source="pipeline", status="not-invoked"),
            )
        return ResolvedModel(
            model,
            AIAuditSummary(source="pipeline", status="declared"),
        )

    if not settings.llm_enabled:
        return ResolvedModel(
            NOT_INVOKED_MODEL,
            AIAuditSummary(source="none", status="not-invoked"),
        )

    try:
        return await asyncio.to_thread(_run_local_audit_sync, root, settings)
    except Exception as exc:  # noqa: BLE001 - model failures must not fail a scan
        logger.warning("Local model layer failed: %s", type(exc).__name__)
        return ResolvedModel(
            NOT_INVOKED_MODEL,
            AIAuditSummary(source="worker", status="unavailable"),
        )


__all__ = [
    "NOT_INVOKED",
    "NOT_INVOKED_MODEL",
    "AIAuditSummary",
    "ModelMetadata",
    "ResolvedModel",
    "fetch_ollama_model",
    "model_from_ollama_tags",
    "normalize_digest",
    "resolve_scan_model",
]
