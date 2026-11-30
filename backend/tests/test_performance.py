"""Performance regression guards (load / soak / micro-benchmark).

These reuse the harnesses in ``evaluation/`` to assert the invariants that must
hold under concurrency, with deliberately generous budgets so they are stable on
any CI machine — they catch *gross* regressions (a new error under load, a leak,
a 100× slowdown), not small timing wobble. They run in both memory and Postgres
mode like the rest of the suite.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "evaluation"))

import loadtest  # noqa: E402
import perf_bench  # noqa: E402


def _run(**kwargs) -> dict:  # type: ignore[no-untyped-def]
    defaults = dict(base_url=None, concurrency=20, duration=None, requests=None, rps=None)
    return asyncio.run(loadtest.LoadTester(**{**defaults, **kwargs}).run())


# --------------------------------------------------------------- load
def test_no_errors_under_concurrent_load() -> None:
    report = _run(concurrency=20, requests=400, weights={"scan": 80, "list_agents": 20})
    overall = report["overall"]
    assert overall["requests"] == 400
    assert overall["errors"] == 0, report["error_detail"]
    assert overall["throughput_rps"] > 0


def test_guarded_agent_turns_run_under_load() -> None:
    report = _run(concurrency=8, requests=120, weights={"agent_turn": 100})
    # Every full guarded turn should complete (or be throttled by quota), never 5xx.
    assert report["overall"]["errors"] == 0, report["error_detail"]
    assert report["by_action"]["agent_turn"]["requests"] == 120


# --------------------------------------------------------------- soak
def test_short_soak_is_stable_and_bounded() -> None:
    report = _run(concurrency=10, duration=4.0, weights={"scan": 100})
    assert report["overall"]["errors"] == 0, report["error_detail"]
    # No per-window error accumulation over the run.
    assert all(w["errors"] == 0 for w in report["timeline"])
    # The audit log is a bounded deque, so a short soak must not balloon memory.
    assert report["memory_mb"]["growth"] < 75, report["memory_mb"]


# ----------------------------------------------------- micro-benchmark
def test_hot_path_latency_budget() -> None:
    work = perf_bench.workloads()
    scan = perf_bench.bench(work["firewall.scan/benign"], iters=400, warmup=50)
    compose = perf_bench.bench(work["compose_policy"], iters=400, warmup=50)
    # Gross-regression ceilings (normal: scan ~0.15 ms, compose ~0.004 ms).
    assert scan["median_us"] < 10_000, scan
    assert compose["median_us"] < 1_000, compose
