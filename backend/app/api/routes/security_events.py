"""Security-events routes — audit log of firewall/trust/policy decisions.

Restricted to staff (ADMIN, SECURITY_ANALYST).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse

from app.api.pagination import decode_cursor, encode_cursor
from app.auth.dependencies import require_roles
from app.auth.roles import STAFF_ROLES, Role
from app.auth.schemas import User
from app.database.enums import SecurityEventType, SecuritySeverity
from app.telemetry import siem
from app.telemetry.schemas import TelemetrySummary
from app.telemetry.store import get_audit_log

router = APIRouter(prefix="/security-events", tags=["security-events"])


@router.get("")
def list_security_events(
    event_type: SecurityEventType | None = None,
    severity: SecuritySeverity | None = None,
    agent: str | None = None,
    session_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    cursor: str | None = Query(default=None, description="next_cursor from the previous page"),
    user: User = Depends(require_roles(*STAFF_ROLES)),
) -> dict:
    """List recorded security events, newest first, a page at a time."""
    events = get_audit_log().list_events(
        event_type=event_type,
        severity=severity,
        agent=agent,
        session_id=session_id,
        limit=limit + 1,  # one extra tells us whether another page exists
        before=decode_cursor(cursor),
    )
    page, more = events[:limit], len(events) > limit
    return {
        "events": [e.model_dump(mode="json") for e in page],
        "count": len(page),
        "next_cursor": encode_cursor(page[-1].created_at, page[-1].id) if more else None,
    }


@router.get("/export", response_class=PlainTextResponse)
def export_events(
    format: str = Query(default="cef", pattern="^(cef|ecs)$"),
    severity: SecuritySeverity | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
    user: User = Depends(require_roles(*STAFF_ROLES)),
) -> PlainTextResponse:
    """Export recent security events for a SIEM — CEF lines or ECS NDJSON."""
    events = get_audit_log().list_events(severity=severity, limit=limit)
    return PlainTextResponse(
        siem.render(reversed(events), format), media_type=siem.content_type(format)
    )


@router.post("/ship")
def ship_events(
    format: str | None = Query(default=None, pattern="^(cef|ecs)$"),
    severity: SecuritySeverity | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
    user: User = Depends(require_roles(Role.ADMIN)),
) -> dict:
    """Push recent events to the configured SIEM webhook (``SIEM_WEBHOOK_URL``)."""
    events = list(reversed(get_audit_log().list_events(severity=severity, limit=limit)))
    return siem.ship(events, format)


@router.get("/summary", response_model=TelemetrySummary)
def summary(
    user: User = Depends(require_roles(*STAFF_ROLES)),
) -> TelemetrySummary:
    """Aggregate event and decision counts for the dashboard."""
    return get_audit_log().summary()


@router.delete("", status_code=204)
def clear_events(user: User = Depends(require_roles(Role.ADMIN))) -> None:
    """Clear the in-memory audit buffer (ADMIN only).

    The durable (Postgres) audit log refuses: it is pruned only by retention.
    """
    try:
        get_audit_log().clear()
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
