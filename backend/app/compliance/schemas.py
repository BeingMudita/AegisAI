"""Schemas for the threat-coverage report."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.redteam.schemas import RunSummary

CoverageStatus = Literal["mitigated", "partial", "gap"]
EvidenceStatus = Literal["pass", "weak", "fail", "not_run", "static"]


class Control(BaseModel):
    id: str
    name: str
    description: str
    page: str | None = None  # dashboard route that shows the control in action
    code: list[str] = Field(default_factory=list)


class ThreatDef(BaseModel):
    """A threat as written in the catalog (evidence as references)."""

    id: str
    name: str
    description: str
    status: CoverageStatus
    controls: list[str]
    evidence: list[str]
    residual: str


class Evidence(BaseModel):
    kind: Literal["category", "scenario", "test"]
    ref: str
    label: str
    status: EvidenceStatus
    detail: str | None = None


class ThreatCoverage(BaseModel):
    id: str
    name: str
    description: str
    status: CoverageStatus
    controls: list[str]
    evidence: list[Evidence]
    residual: str
    verified: bool | None  # all live evidence passed in the latest run (None = no run yet)


class Framework(BaseModel):
    id: str
    name: str
    version: str
    url: str
    items: list[ThreatCoverage]
    summary: dict[str, int]


class CoverageReport(BaseModel):
    generated_at: datetime
    frameworks: list[Framework]
    controls: list[Control]
    evidence_run: RunSummary | None


RiskBand = Literal["low", "medium", "high", "critical"]


class ResidualRisk(BaseModel):
    """Quantified residual risk for one threat after controls and evidence."""

    id: str
    name: str
    framework: str
    status: CoverageStatus
    effectiveness: float  # 0..1 — control effectiveness (design + measured evidence)
    residual_score: float  # 0..1 — inherent (high) × (1 − effectiveness)
    band: RiskBand
    untested: bool  # some controls have no live evidence in the latest run
    drivers: list[str]  # what is holding the residual up (failing/weak/untested evidence)
    recommendation: str


class FrameworkResidual(BaseModel):
    id: str
    name: str
    mean_residual: float
    bands: dict[str, int]


class ResidualReport(BaseModel):
    generated_at: datetime
    overall_residual: float
    posture: RiskBand
    bands: dict[str, int]
    untested_threats: int
    evidence_run: RunSummary | None
    frameworks: list[FrameworkResidual]
    top_risks: list[ResidualRisk]
    risks: list[ResidualRisk]
