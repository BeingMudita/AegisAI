"""Automated residual-risk report (Card 4 — full standards coverage)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.compliance.residual import _band, _effectiveness, residual_risk_report
from app.compliance.schemas import Evidence
from app.main import app

client = TestClient(app)


def _ev(status: str, label: str = "x") -> Evidence:
    return Evidence(kind="category", ref=label, label=label, status=status)  # type: ignore[arg-type]


def test_bands() -> None:
    assert _band(0.1) == "low"
    assert _band(0.3) == "medium"
    assert _band(0.6) == "high"
    assert _band(0.9) == "critical"


def test_failing_evidence_lowers_effectiveness() -> None:
    strong, _, _ = _effectiveness("mitigated", [_ev("pass"), _ev("pass")])
    weak, _, drivers = _effectiveness("mitigated", [_ev("pass"), _ev("fail")])
    assert strong > weak
    assert any(d.startswith("failing") for d in drivers)


def test_untested_evidence_is_flagged_and_penalised() -> None:
    eff, untested, drivers = _effectiveness("mitigated", [_ev("pass"), _ev("not_run")])
    full, _, _ = _effectiveness("mitigated", [_ev("pass")])
    assert untested is True
    assert eff < full  # an unproven control earns less assurance
    assert any(d.startswith("untested") for d in drivers)


def test_report_structure_and_ranking() -> None:
    report = residual_risk_report()
    assert report.risks, "the catalogue should produce residual-risk rows"
    assert 0.0 <= report.overall_residual <= 1.0
    # top_risks are the worst, in descending order.
    scores = [r.residual_score for r in report.top_risks]
    assert scores == sorted(scores, reverse=True)
    assert len(report.top_risks) <= 5
    for r in report.risks:
        assert r.recommendation
        assert r.band in ("low", "medium", "high", "critical")


def test_residual_risk_endpoint() -> None:
    token = client.post(
        "/api/auth/login", data={"username": "analyst", "password": "analyst123"}
    ).json()["access_token"]
    resp = client.get("/api/compliance/residual-risk", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    body = resp.json()
    assert "overall_residual" in body and "top_risks" in body
    assert body["posture"] in ("low", "medium", "high", "critical")
