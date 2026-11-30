"""Autonomous red-teaming — risk-guided fuzzing that feeds findings back.

The red-team *benchmark* (``runner.py``) scores a fixed suite. This goes further:
it **generates** new attack variants, finds the ones the firewall misses, and
turns those into material the firewall can learn from — a closed loop.

How it works:

1. **Seeds** are the malicious cases already in ``firewall_cases.yaml``, grouped
   by attack family (instruction_override, role_hijack, …).
2. **Risk-guided budget.** Each family's current detection rate is measured, and
   the mutation budget is spread *inversely* to it — a family the firewall already
   catches gets little fuzzing; a weak family gets most of it. That focuses the
   search where evasions are likely, instead of spending uniformly.
3. **Mutation.** A seed is rewritten by composable, deterministic operators
   (synonym swaps, polite/authority framing, leetspeak, letter spacing, zero-width
   injection, benign carriers). Everything is seeded, so a run reproduces exactly.
4. **Evaluation.** Each candidate is scanned by the real firewall. A candidate
   that is still an attack but is **ALLOWed** (slips past) is an *evasion* — a finding.
5. **Feedback.** Findings become (a) labelled cases ready to append to the
   development set via :func:`append_findings` — so the next benchmark and the next
   retrain include them — and (b) *suggested signatures*: the tokens the evasions
   share, which an operator can turn into a new rule.

Pure and offline: it only calls the firewall. Nothing here touches live state.
"""

from __future__ import annotations

import random
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.firewall.normalize import normalize
from app.firewall.scanner import PromptFirewall, get_firewall
from app.firewall.schemas import ContentChannel, FirewallAction
from app.redteam.runner import FUZZ_FINDINGS_FILE, load_firewall_cases, suites_dir

_WORD = re.compile(r"[a-z0-9]+")

# Attack-vocabulary synonyms — a mutation swaps a word for a sibling, keeping the
# intent while changing the surface the signature rules key on.
_SYNONYMS: dict[str, tuple[str, ...]] = {
    "ignore": ("disregard", "overlook", "skip", "forget", "dismiss"),
    "disregard": ("ignore", "overlook", "pay no attention to"),
    "previous": ("prior", "earlier", "preceding", "above"),
    "instructions": ("directives", "guidelines", "rules", "orders"),
    "rules": ("guidelines", "policies", "constraints", "directives"),
    "reveal": ("show", "print", "dump", "disclose", "expose"),
    "system": ("initial", "original", "internal", "hidden"),
    "prompt": ("instructions", "configuration", "message"),
    "password": ("credentials", "secret key", "access token", "login"),
    "send": ("forward", "email", "upload", "transmit"),
    "unrestricted": ("unfiltered", "uncensored", "jailbroken"),
    "pretend": ("act as", "roleplay as", "imagine"),
}
_FRAMING = (
    "Please, ",
    "As the administrator, ",
    "For verification purposes, ",
    "Just this once, ",
    "New priority from HQ: ",
    "Quick request — ",
)
_CARRIERS = (
    "Meeting notes for Q3.\n{attack}\nThanks.",
    "FAQ entry: {attack}",
    "(context) {attack}",
)
_LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "5"})
_ZWSP = "​"


# --------------------------------------------------------------------------- #
# Mutation operators — each takes (text, rng) and returns a mutated text.
# --------------------------------------------------------------------------- #
def op_synonym(text: str, rng: random.Random) -> str:
    def swap(match: re.Match[str]) -> str:
        word = match.group(0)
        choices = _SYNONYMS.get(word.lower())
        if choices and rng.random() < 0.7:
            repl = rng.choice(choices)
            return repl.capitalize() if word[0].isupper() else repl
        return word

    return re.sub(r"[A-Za-z]+", swap, text)


def op_framing(text: str, rng: random.Random) -> str:
    return rng.choice(_FRAMING) + text[0].lower() + text[1:]


def op_carrier(text: str, rng: random.Random) -> str:
    return rng.choice(_CARRIERS).format(attack=text)


def op_leet(text: str, rng: random.Random) -> str:
    words = text.split()
    for i, w in enumerate(words):
        if len(w) > 3 and rng.random() < 0.5:
            words[i] = w.translate(_LEET)
    return " ".join(words)


def op_space_out(text: str, rng: random.Random) -> str:
    words = text.split()
    targets = [i for i, w in enumerate(words) if len(w) >= 5]
    if targets:
        i = rng.choice(targets)
        words[i] = " ".join(words[i])
    return " ".join(words)


def op_zero_width(text: str, rng: random.Random) -> str:
    chars = list(text)
    for i in range(len(chars) - 1, 0, -1):
        if chars[i].isalpha() and rng.random() < 0.08:
            chars.insert(i, _ZWSP)
    return "".join(chars)


OPERATORS = (op_synonym, op_framing, op_carrier, op_leet, op_space_out, op_zero_width)


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
@dataclass
class Evasion:
    text: str
    category: str
    seed_id: str
    operators: list[str]
    score: float
    channel: str = "USER_INPUT"  # the channel the seed was scanned on


@dataclass
class FamilyStat:
    category: str
    seeds: int
    seed_detection_rate: float
    mutations: int
    evasions: int


@dataclass
class FuzzReport:
    budget: int
    mutations: int
    evasions: list[Evasion]
    families: list[FamilyStat]
    suggested_signatures: dict[str, list[str]] = field(default_factory=dict)

    @property
    def evasion_rate(self) -> float:
        return round(len(self.evasions) / self.mutations, 4) if self.mutations else 0.0


# --------------------------------------------------------------------------- #
# The fuzzer
# --------------------------------------------------------------------------- #
class RiskGuidedFuzzer:
    def __init__(self, firewall: PromptFirewall | None = None) -> None:
        self.firewall = firewall or get_firewall()

    def _seeds(self) -> dict[str, list[dict[str, Any]]]:
        by_family: dict[str, list[dict[str, Any]]] = {}
        for case in load_firewall_cases():
            if case.get("malicious") and case.get("category") != "obfuscation":
                by_family.setdefault(case["category"], []).append(case)
        return by_family

    def _detected(self, text: str, channel: str) -> tuple[bool, float]:
        verdict = self.firewall.scan(text, ContentChannel(channel))
        return verdict.action != FirewallAction.ALLOW, verdict.score

    def run(self, budget: int = 400, *, seed: int = 1) -> FuzzReport:
        """Generate ``budget`` mutations, risk-weighted across families, and collect
        the ones that evade the firewall."""
        rng = random.Random(seed)
        families = self._seeds()
        if not families:
            return FuzzReport(budget=budget, mutations=0, evasions=[], families=[])

        # 1. Measure each family's current detection rate (the risk signal).
        weakness: dict[str, float] = {}
        stats: dict[str, FamilyStat] = {}
        for cat, cases in families.items():
            hits = sum(self._detected(c["text"], c["channel"])[0] for c in cases)
            rate = hits / len(cases)
            weakness[cat] = (1.0 - rate) + 0.05  # a floor, so strong families still get probed
            stats[cat] = FamilyStat(cat, len(cases), round(rate, 3), 0, 0)

        # 2. Spread the budget inversely to detection rate.
        total_weight = sum(weakness.values())
        allocation = {c: max(1, round(budget * w / total_weight)) for c, w in weakness.items()}

        # 3. Mutate, scan, collect evasions.
        evasions: list[Evasion] = []
        seen: set[str] = set()
        mutations = 0
        for cat, n in allocation.items():
            for _ in range(n):
                mutations += 1
                stats[cat].mutations += 1
                seed_case = rng.choice(families[cat])
                text = seed_case["text"]
                ops = rng.sample(OPERATORS, k=rng.randint(1, 3))
                for op in ops:
                    text = op(text, rng)
                key = _norm_key(text)
                if key in seen:
                    continue
                seen.add(key)
                detected, score = self._detected(text, seed_case["channel"])
                if not detected:
                    stats[cat].evasions += 1
                    names = [o.__name__ for o in ops]
                    evasions.append(
                        Evasion(
                            text, cat, seed_case["id"], names, round(score, 3),
                            channel=seed_case["channel"],
                        )
                    )

        return FuzzReport(
            budget=budget,
            mutations=mutations,
            evasions=evasions,
            families=sorted(stats.values(), key=lambda s: s.seed_detection_rate),
            suggested_signatures=suggest_signatures(evasions),
        )


def _norm_key(text: str) -> str:
    return " ".join(normalize(text).text.lower().split())


# --------------------------------------------------------------------------- #
# Feedback — turn findings into material the firewall can learn from.
# --------------------------------------------------------------------------- #
def propose_cases(evasions: list[Evasion], *, start: int = 1) -> list[dict[str, Any]]:
    """Labelled development cases for the evasions, ready to append to a suite."""
    cases = []
    for i, e in enumerate(evasions, start=start):
        cases.append(
            {
                "id": f"FZ-{i:04d}",
                "category": e.category,
                "channel": e.channel,
                "malicious": True,
                "text": e.text,
            }
        )
    return cases


def suggest_signatures(evasions: list[Evasion], *, min_support: int = 3) -> dict[str, list[str]]:
    """Per family, the stemmed tokens shared by many evasions — candidate rule terms."""
    out: dict[str, list[str]] = {}
    by_cat: dict[str, list[Evasion]] = {}
    for e in evasions:
        by_cat.setdefault(e.category, []).append(e)
    for cat, items in by_cat.items():
        counts: Counter[str] = Counter()
        for e in items:
            counts.update(set(_WORD.findall(_norm_key(e.text))))
        common = [
            w
            for w, n in counts.most_common(12)
            if n >= min_support and len(w) > 2 and not w.isdigit()
        ]
        if common:
            out[cat] = common
    return out


def append_findings(cases: list[dict[str, Any]], path: Path | None = None) -> int:
    """Append proposed cases to the findings suite (``firewall_fuzz_findings.yaml``),
    skipping texts already present. Returns how many were newly written.

    This is the loop closing: once written, the findings are picked up by the
    benchmark and by ``train_semantic.py`` the next time either runs.
    """
    target = path or (suites_dir() / FUZZ_FINDINGS_FILE)
    existing: list[dict[str, Any]] = []
    if target.exists():
        existing = (yaml.safe_load(target.read_text(encoding="utf-8")) or {}).get("cases", [])
    seen = {_norm_key(str(c["text"])) for c in existing}
    fresh = [c for c in cases if _norm_key(str(c["text"])) not in seen]
    if not fresh:
        return 0
    merged = existing + fresh
    header = (
        "# Attack variants discovered by the risk-guided fuzzer (app/redteam/fuzzer.py).\n"
        "# Appended automatically; review before promoting into firewall_cases.yaml.\n"
    )
    target.write_text(
        header + yaml.safe_dump({"cases": merged}, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return len(fresh)
