"""SIEM / observability export.

Turns AegisAI security events into the formats a SOC already ingests, so the
agent-security signal lands next to the rest of an organisation's telemetry:

* **CEF** (ArcSight Common Event Format) — one syslog-style line per event.
* **ECS** (Elastic Common Schema) — JSON suitable for Elasticsearch / OpenSearch,
  emitted as newline-delimited JSON (NDJSON).

Events can be rendered for a pull (an export endpoint) or pushed to a configured
HTTP collector (``SIEM_WEBHOOK_URL``) — a webhook many SIEMs and log pipelines accept.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

import httpx

from app.config import get_settings
from app.database.enums import SecuritySeverity
from app.telemetry.schemas import SecurityEventRecord

PRODUCT = "AegisAI"
VENDOR = "AegisAI"
VERSION = "1.0"

# SecuritySeverity → CEF severity (0–10) and ECS/syslog level.
_CEF_SEVERITY = {
    SecuritySeverity.INFO: 1,
    SecuritySeverity.LOW: 3,
    SecuritySeverity.MEDIUM: 5,
    SecuritySeverity.HIGH: 8,
    SecuritySeverity.CRITICAL: 10,
}
_ECS_LEVEL = {
    SecuritySeverity.INFO: "informational",
    SecuritySeverity.LOW: "low",
    SecuritySeverity.MEDIUM: "medium",
    SecuritySeverity.HIGH: "high",
    SecuritySeverity.CRITICAL: "critical",
}


def _cef_escape_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _cef_escape_ext(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def to_cef(event: SecurityEventRecord) -> str:
    """One CEF line for ``event``."""
    severity = _CEF_SEVERITY.get(event.severity, 5)
    header = (
        f"CEF:0|{VENDOR}|{PRODUCT}|{VERSION}|"
        f"{_cef_escape_header(event.event_type.value)}|"
        f"{_cef_escape_header(event.description)}|{severity}|"
    )
    ext: dict[str, str] = {
        "rt": str(int(event.created_at.timestamp() * 1000)),
        "externalId": event.id,
        "cat": event.source,
        "deviceSeverity": event.severity.value,
    }
    if event.agent:
        ext["suser"] = event.agent
    if event.session_id:
        ext["cs1Label"] = "session_id"
        ext["cs1"] = event.session_id
    for key, value in (event.details or {}).items():
        ext[f"aegis_{key}"] = json.dumps(value) if not isinstance(value, str) else value
    body = " ".join(f"{k}={_cef_escape_ext(str(v))}" for k, v in ext.items())
    return header + body


def to_ecs(event: SecurityEventRecord) -> dict:
    """An Elastic Common Schema document for ``event``."""
    return {
        "@timestamp": event.created_at.isoformat(),
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "action": event.event_type.value,
            "severity": _CEF_SEVERITY.get(event.severity, 5),
            "provider": event.source,
            "id": event.id,
        },
        "log": {"level": _ECS_LEVEL.get(event.severity, "medium")},
        "message": event.description,
        "labels": {k: str(v) for k, v in (event.details or {}).items()},
        "aegis": {
            "agent": event.agent,
            "session_id": event.session_id,
            "source": event.source,
            "severity": event.severity.value,
            "event_type": event.event_type.value,
        },
    }


def render(events: Iterable[SecurityEventRecord], fmt: str = "cef") -> str:
    """Render events as CEF lines or ECS NDJSON (one document per line)."""
    if fmt == "ecs":
        return "\n".join(json.dumps(to_ecs(e), ensure_ascii=False) for e in events)
    if fmt == "cef":
        return "\n".join(to_cef(e) for e in events)
    raise ValueError(f"unknown SIEM format '{fmt}' (use 'cef' or 'ecs').")


def content_type(fmt: str) -> str:
    return "application/x-ndjson" if fmt == "ecs" else "text/plain; charset=utf-8"


def ship(events: list[SecurityEventRecord], fmt: str | None = None) -> dict:
    """Push events to ``SIEM_WEBHOOK_URL`` if configured. Returns a small status dict.

    CEF is sent as text; ECS as an NDJSON body. A missing URL is a no-op (reported),
    so calling this is always safe.
    """
    settings = get_settings()
    url = settings.siem_webhook_url
    fmt = (fmt or settings.siem_format).lower()
    if not url:
        return {"shipped": 0, "configured": False, "detail": "SIEM_WEBHOOK_URL is not set."}
    payload = render(events, fmt)
    try:
        resp = httpx.post(url, content=payload.encode("utf-8"),
                          headers={"Content-Type": content_type(fmt)}, timeout=10.0)  # fmt: skip
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        return {"shipped": 0, "configured": True, "ok": False, "detail": str(exc)}
    return {"shipped": len(events), "configured": True, "ok": True, "status": resp.status_code}
