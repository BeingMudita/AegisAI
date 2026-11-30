"""Automated residual-risk report.

The coverage report (``service.py``) says *whether* each framework threat is
mitigated and what the latest red-team run found. This turns that into a
**quantified residual risk**: for each threat, how much risk remains after the
controls and the live evidence are taken into account, ranked worst-first, with a
recommendation for each.

For a top-10 / ATLAS threat the *inherent* risk is taken as high (1.0); the
residual is ``inherent × (1 − effectiveness)``. Effectiveness blends the declared
control strength (design intent) with what the last red-team run actually measured
(reality weighted higher), and untested controls drag it down — an unproven
control earns little assurance.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from app.compliance.schemas import (
    Evidence,
    FrameworkResidual,
    ResidualReport,
    ResidualRisk,
    ThreatCoverage,
)
from app.compliance.service import coverage_report

# Declared control strength by coverage status (design intent, before evidence).
_DESIGN_STRENGTH = {"mitigated": 0.9, "partial": 0.55, "gap": 0.2}
_EVIDENCE_SCORE = {"pass": 1.0, "weak": 0.5, "fail": 0.0}


def _band(score: float) -> Literal["low", "medium", "high", "critical"]:
    if score < 0.2:
        return "low"
    if score < 0.45:
        return "medium"
    if score < 0.7:
        return "high"
    return "critical"


def _effectiveness(status: str, evidence: list[Evidence]) -> tuple[float, bool, list[str]]:
    design = _DESIGN_STRENGTH.get(status, 0.5)
    measured = [e for e in evidence if e.status in _EVIDENCE_SCORE]
    untested = [e for e in evidence if e.status == "not_run"]
    drivers: list[str] = []
    for e in evidence:
        if e.status == "fail":
            drivers.append(f"failing: {e.label}")
        elif e.status == "weak":
            drivers.append(f"weak: {e.label} ({e.detail})" if e.detail else f"weak: {e.label}")
        elif e.status == "not_run":
            drivers.append(f"untested: {e.label}")

    if not measured and not untested:  # only static (unit-test) evidence
        return design, False, drivers
    # Untested evidence counts in the denominator with zero assurance (conservative).
    assurance = sum(_EVIDENCE_SCORE[e.status] for e in measured) / (len(measured) + len(untested))
    effectiveness = 0.4 * design + 0.6 * assurance
    return round(effectiveness, 3), bool(untested), drivers


def _recommend(status: str, band: str, untested: bool, drivers: list[str]) -> str:
    if any(d.startswith("failing") for d in drivers):
        return "A control's evidence is failing — fix the defence before anything else."
    if untested:
        return "Run the red-team suite so this threat's controls are verified, not assumed."
    if status == "gap":
        return "No control covers this threat yet — design and add one."
    if status == "partial":
        return "Strengthen the partial control toward full mitigation."
    if band in ("high", "critical"):
        return "Add defence-in-depth; a single control leaves too much residual risk."
    return "Residual risk is acceptable; keep the evidence green."


def _residual(threat: ThreatCoverage, framework: str) -> ResidualRisk:
    effectiveness, untested, drivers = _effectiveness(threat.status, threat.evidence)
    score = round(1.0 * (1.0 - effectiveness), 3)  # inherent risk = 1.0 (high)
    band = _band(score)
    return ResidualRisk(
        id=threat.id,
        name=threat.name,
        framework=framework,
        status=threat.status,
        effectiveness=effectiveness,
        residual_score=score,
        band=band,
        untested=untested,
        drivers=drivers,
        recommendation=_recommend(threat.status, band, untested, drivers),
    )


def residual_risk_report() -> ResidualReport:
    coverage = coverage_report()
    all_risks: list[ResidualRisk] = []
    frameworks: list[FrameworkResidual] = []
    for fw in coverage.frameworks:
        risks = [_residual(t, fw.id) for t in fw.items]
        all_risks.extend(risks)
        bands: dict[str, int] = {}
        for r in risks:
            bands[r.band] = bands.get(r.band, 0) + 1
        mean = round(sum(r.residual_score for r in risks) / len(risks), 3) if risks else 0.0
        frameworks.append(
            FrameworkResidual(id=fw.id, name=fw.name, mean_residual=mean, bands=bands)
        )

    mean = sum(r.residual_score for r in all_risks) / len(all_risks) if all_risks else 0.0
    overall = round(mean, 3)
    overall_bands: dict[str, int] = {}
    for r in all_risks:
        overall_bands[r.band] = overall_bands.get(r.band, 0) + 1
    ranked = sorted(all_risks, key=lambda r: r.residual_score, reverse=True)
    return ResidualReport(
        generated_at=datetime.now(timezone.utc),
        overall_residual=overall,
        posture=_band(overall),
        bands=overall_bands,
        untested_threats=sum(r.untested for r in all_risks),
        evidence_run=coverage.evidence_run,
        frameworks=frameworks,
        top_risks=ranked[:5],
        risks=ranked,
    )


def render_markdown(report: ResidualReport) -> str:
    run = report.evidence_run
    lines = [
        "# AegisAI residual-risk report",
        "",
        f"_{report.generated_at:%Y-%m-%d %H:%M UTC} · overall residual "
        f"**{report.overall_residual:.2f}** ({report.posture}) · "
        f"untested threats: {report.untested_threats} · "
        f"evidence run: {run.id[:8] if run else 'none — run the red-team suite'}_",
        "",
        "| Band | Count |",
        "|---|--:|",
    ]
    for band in ("critical", "high", "medium", "low"):
        lines.append(f"| {band} | {report.bands.get(band, 0)} |")
    lines += ["", "## Top residual risks", "",
              "| Threat | Framework | Status | Effectiveness | Residual | Band | Recommendation |",
              "|---|---|---|--:|--:|---|---|"]  # fmt: skip
    for r in report.top_risks:
        lines.append(
            f"| {r.id} {r.name} | {r.framework} | {r.status} | {r.effectiveness:.0%} | "
            f"{r.residual_score:.2f} | {r.band} | {r.recommendation} |"
        )
    return "\n".join(lines) + "\n"
