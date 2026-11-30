"""SIEM / observability export (Card 5 — production hardening)."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.config import get_settings
from app.database.enums import SecurityEventType, SecuritySeverity
from app.main import app
from app.telemetry import siem
from app.telemetry.schemas import SecurityEventRecord
from app.telemetry.store import get_audit_log

client = TestClient(app)


def _event(**over) -> SecurityEventRecord:  # type: ignore[no-untyped-def]
    base = dict(
        event_type=SecurityEventType.PROMPT_INJECTION,
        severity=SecuritySeverity.HIGH,
        source="firewall",
        agent="FinanceAgent",
        session_id="sess-1",
        description="BLOCK on USER_INPUT",
        details={"score": 0.9, "rule": "IO-001"},
    )
    base.update(over)
    return SecurityEventRecord(**base)


def test_cef_header_and_extension() -> None:
    line = siem.to_cef(_event())
    assert line.startswith("CEF:0|AegisAI|AegisAI|1.0|PROMPT_INJECTION|BLOCK on USER_INPUT|8|")
    assert "suser=FinanceAgent" in line
    assert "cs1=sess-1" in line
    assert "aegis_rule=IO-001" in line


def test_cef_escapes_pipes_and_equals() -> None:
    line = siem.to_cef(_event(description="a|b", details={"k": "x=y"}))
    assert "a\\|b" in line  # pipe escaped in the header
    assert "x\\=y" in line  # equals escaped in the extension


def test_ecs_document_shape() -> None:
    doc = siem.to_ecs(_event())
    assert doc["event"]["action"] == "PROMPT_INJECTION"
    assert doc["event"]["severity"] == 8
    assert doc["log"]["level"] == "high"
    assert doc["aegis"]["agent"] == "FinanceAgent"
    assert doc["@timestamp"]


def test_render_ndjson_is_one_doc_per_line() -> None:
    out = siem.render([_event(), _event()], "ecs")
    lines = out.splitlines()
    assert len(lines) == 2
    assert all(json.loads(line)["event"]["kind"] == "alert" for line in lines)


def test_ship_is_a_safe_noop_when_unconfigured(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "siem_webhook_url", "")
    result = siem.ship([_event()])
    assert result["configured"] is False and result["shipped"] == 0


def test_export_endpoint_serves_cef_and_ecs() -> None:
    get_audit_log().record_event(
        event_type=SecurityEventType.PROMPT_INJECTION,
        severity=SecuritySeverity.HIGH,
        source="firewall",
        description="exported event",
    )
    token = client.post(
        "/api/auth/login", data={"username": "analyst", "password": "analyst123"}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    cef = client.get("/api/security-events/export?format=cef", headers=headers)
    assert cef.status_code == 200 and "CEF:0|AegisAI" in cef.text

    ecs = client.get("/api/security-events/export?format=ecs", headers=headers)
    assert ecs.status_code == 200
    assert json.loads(ecs.text.splitlines()[0])["message"]
