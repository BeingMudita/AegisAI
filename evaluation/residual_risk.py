"""Automated residual-risk report (OWASP LLM Top 10 2025 + MITRE ATLAS).

Builds the quantified residual-risk report from the compliance catalogue and the
latest red-team run, and writes it to ``evaluation/results/``.

    python evaluation/residual_risk.py
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

os.environ.setdefault("LLM_BACKEND", "rule_based")
os.environ.setdefault("EMBEDDING_BACKEND", "hashing")
os.environ.setdefault("STORAGE_BACKEND", "memory")
os.environ.setdefault("LOG_LEVEL", "CRITICAL")

from app.compliance.residual import render_markdown, residual_risk_report  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "evaluation" / "results")
    args = parser.parse_args(argv)

    report = residual_risk_report()
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "residual_risk.json").write_text(
        report.model_dump_json(indent=2), encoding="utf-8"
    )
    (args.out / "residual_risk.md").write_text(render_markdown(report), encoding="utf-8")

    print(f"Overall residual risk: {report.overall_residual:.2f} ({report.posture})")
    print(f"Bands: {report.bands} · untested threats: {report.untested_threats}")
    print("Top residual risks:")
    for r in report.top_risks:
        print(f"  {r.id:10s} {r.band:8s} residual {r.residual_score:.2f}  {r.name}")
    print(f"Report: {args.out / 'residual_risk.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
