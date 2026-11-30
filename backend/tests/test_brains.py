"""Model-agnostic brains and per-model trust calibration."""

from __future__ import annotations

import pytest

from app.agents.brain import (
    HostedBrain,
    HostedClient,
    RuleBasedBrain,
    get_brain,
    register_brain,
)
from app.agents.models import DEFAULT_CALIBRATION, calibration_for, profile_for
from app.config import get_settings
from app.firewall.scanner import PromptFirewall
from app.policies.config import get_global_config
from app.tools.gateway import ToolGateway
from app.trust.engine import TrustEngine


# ----------------------------------------------------------- calibration
def test_calibration_catalogue() -> None:
    assert calibration_for("rule_based") == 1.0
    assert calibration_for("gpt-4o") == 0.95  # gpt-4* prefix
    assert calibration_for("llama3.1:8b") == 0.85
    assert calibration_for("some-unknown-model") == DEFAULT_CALIBRATION
    assert profile_for("phi3").kind == "local"


def test_brains_carry_their_calibration() -> None:
    assert RuleBasedBrain().model_trust == 1.0
    hosted = HostedBrain(HostedClient("https://api.example.com", "k", "gpt-4o-mini", 10))
    assert hosted.name == "hosted:gpt-4o-mini"
    assert hosted.model_trust == calibration_for("gpt-4o-mini")


# -------------------------------------------------- trust calibration gate
def test_weak_model_is_denied_a_tool_a_trusted_model_may_use() -> None:
    """Same agent, same score — a low-calibration model can't reach a tool the
    reference model can."""
    trust = TrustEngine()
    gw = ToolGateway(config=get_global_config(), firewall=PromptFirewall(), trust=trust)
    args = {"table": "customers"}  # read_database needs trust >= 0.6; FinanceAgent is 0.75

    ok = gw.execute("FinanceAgent", "read_database", args, model_trust=1.0)
    assert ok.status.value == "EXECUTED"

    # 0.75 * 0.6 = 0.45 < 0.6 required → denied at the trust checkpoint.
    weak = gw.execute("FinanceAgent", "read_database", args, model_trust=0.6)
    assert weak.status.value == "DENIED"
    assert next(c.checkpoint for c in weak.checks if not c.passed) == "trust"


def test_evaluate_agent_scales_by_model_trust() -> None:
    trust = TrustEngine()
    full = trust.evaluate_agent("FinanceAgent", required=0.7, model_trust=1.0)
    discounted = trust.evaluate_agent("FinanceAgent", required=0.7, model_trust=0.5)
    assert full.allowed and not discounted.allowed


# ------------------------------------------------------------- registry
def test_register_a_custom_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = RuleBasedBrain()
    register_brain("my_backend", lambda: sentinel)
    monkeypatch.setattr(get_settings(), "llm_backend", "my_backend")
    get_brain.cache_clear()
    try:
        assert get_brain() is sentinel
    finally:
        get_brain.cache_clear()


def test_hosted_backend_falls_back_when_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "llm_backend", "hosted")
    monkeypatch.setattr(get_settings(), "hosted_base_url", "")  # not configured
    get_brain.cache_clear()
    try:
        assert isinstance(get_brain(), RuleBasedBrain)
    finally:
        get_brain.cache_clear()


def test_hosted_brain_parses_openai_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    def fake_post(url, **kwargs):  # type: ignore[no-untyped-def]
        assert url.endswith("/chat/completions")
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"action": "answer"}'}}],
                  "usage": {"prompt_tokens": 3, "completion_tokens": 2}},
            request=httpx.Request("POST", url),
        )  # fmt: skip

    monkeypatch.setattr(httpx, "post", fake_post)
    client = HostedClient("https://api.example.com", "key", "gpt-4o-mini", 10)
    assert client.chat([{"role": "user", "content": "hi"}]) == '{"action": "answer"}'
