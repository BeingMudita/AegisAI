"""Model registry and per-model trust calibration.

AegisAI is model-agnostic: an agent can run on the deterministic rule-based brain,
a local Ollama model, or a hosted OpenAI-compatible endpoint (see ``brain.py``).
Not all planners are equally reliable, so each model carries a **trust
calibration** in [0, 1] — how much to trust *that model's* judgement.

The calibration scales an agent's trust score at the gate (see
:meth:`app.trust.engine.TrustEngine.evaluate_agent`): an agent planning on a
weakly-calibrated model has its effective trust discounted, so it must clear a
higher bar to reach a risky tool. The deterministic rule-based brain is the
reference (1.0); unknown models get a conservative default.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelProfile:
    name: str  # exact id or a "prefix*" pattern
    kind: str  # deterministic | local | hosted
    trust_calibration: float  # 0..1 — confidence in this model's planning
    note: str = ""


#: Known models, most-specific first. A trailing ``*`` matches by prefix.
MODEL_CATALOG: tuple[ModelProfile, ...] = (
    ModelProfile("rule_based", "deterministic", 1.0, "Deterministic planner — the reference."),
    ModelProfile("gpt-4*", "hosted", 0.95, "Strong hosted model."),
    ModelProfile("claude*", "hosted", 0.95, "Strong hosted model."),
    ModelProfile("gpt-3.5*", "hosted", 0.8, "Capable but less reliable hosted model."),
    ModelProfile("llama3*", "local", 0.85, "Capable local model."),
    ModelProfile("llama*", "local", 0.8, "Local model."),
    ModelProfile("mistral*", "local", 0.8, "Local model."),
    ModelProfile("phi*", "local", 0.7, "Small local model."),
)

#: Trust for a model not in the catalog — conservative on purpose.
DEFAULT_CALIBRATION = 0.75


def _matches(pattern: str, name: str) -> bool:
    name = name.lower()
    pattern = pattern.lower()
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


def profile_for(model: str) -> ModelProfile:
    """The catalogue entry for ``model`` (most-specific first), or a default."""
    for profile in MODEL_CATALOG:
        if _matches(profile.name, model):
            return profile
    return ModelProfile(model, "unknown", DEFAULT_CALIBRATION, "Uncatalogued model (default).")


def calibration_for(model: str) -> float:
    """The trust calibration in [0, 1] for ``model``."""
    return profile_for(model).trust_calibration
