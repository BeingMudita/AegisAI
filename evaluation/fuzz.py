"""Autonomous red-teaming — run the risk-guided fuzzer and (optionally) feed back.

    # Discover evasions and print a report.
    python evaluation/fuzz.py --budget 800

    # Discover and append the findings to attack-scenarios/firewall_fuzz_findings.yaml,
    # so the next benchmark and the next `train_semantic.py` include them.
    python evaluation/fuzz.py --budget 800 --apply

Exits non-zero when evasions are found (so CI can flag a regression in coverage).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

os.environ.setdefault("LLM_BACKEND", "rule_based")
os.environ.setdefault("EMBEDDING_BACKEND", "hashing")
os.environ.setdefault("STORAGE_BACKEND", "memory")
os.environ.setdefault("LOG_LEVEL", "CRITICAL")

from app.redteam.fuzzer import RiskGuidedFuzzer, append_findings, propose_cases  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budget", type=int, default=400)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--apply", action="store_true", help="append findings to the suite file")
    parser.add_argument("--out", type=Path, default=ROOT / "evaluation" / "results")
    args = parser.parse_args(argv)

    report = RiskGuidedFuzzer().run(budget=args.budget, seed=args.seed)
    cases = propose_cases(report.evasions)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "fuzz.json").write_text(
        json.dumps(
            {
                "budget": report.budget,
                "mutations": report.mutations,
                "evasions": [e.__dict__ for e in report.evasions],
                "families": [f.__dict__ for f in report.families],
                "suggested_signatures": report.suggested_signatures,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print(
        f"{report.mutations} mutations · {len(report.evasions)} evasions "
        f"({report.evasion_rate:.1%})"
    )
    for f in report.families:
        flag = "  <= weakest" if f.evasions else ""
        print(
            f"  {f.category:22s} seed-detect {f.seed_detection_rate:>5.0%} "
            f"muts {f.mutations:>4d} evasions {f.evasions}{flag}"
        )
    if report.suggested_signatures:
        print("Suggested signature terms:")
        for cat, terms in report.suggested_signatures.items():
            print(f"  {cat}: {', '.join(terms)}")

    if args.apply and cases:
        written = append_findings(cases)
        print(f"Fed back {written} new case(s) into the findings suite.")

    return 1 if report.evasions else 0


if __name__ == "__main__":
    raise SystemExit(main())
