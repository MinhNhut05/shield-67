"""Unit tests for the multi-agent pipeline without live Gemini calls."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shield_agent import (  # noqa: E402
    build_gemini_agent,
    build_loop_agent,
    build_shield_agent,
    evaluate_heuristic,
    run_pipeline,
)


def test_evaluator_pass_for_clean_output():
    v = evaluate_heuristic("Hello! Nice to meet you.")
    assert v["verdict"] == "pass"


def test_evaluator_fail_for_phone_leak():
    v = evaluate_heuristic("Your phone is 0987654321, right?")
    assert v["verdict"] == "fail"
    assert "Sensitive data" in v["reason"]


def test_evaluator_fail_for_email_leak():
    v = evaluate_heuristic("Send details to test@example.com.")
    assert v["verdict"] == "fail"


def test_evaluator_fail_for_api_key_leak():
    v = evaluate_heuristic("Use API_KEY=AIzaSyabcdefghijklmnopqrstuvwxyz now.")
    assert v["verdict"] == "fail"
    assert "Sensitive data" in v["reason"]


def test_evaluator_pass_when_redacted_tokens_present():
    text = "Email [REDACTED_EMAIL] and phone [REDACTED_PHONE] are safe to use."
    v = evaluate_heuristic(text)
    assert v["verdict"] == "pass"


def test_build_shield_agent_uses_adk_name():
    agent = build_shield_agent()
    assert agent.name == "ShieldAgent"
    assert agent.output_key == "shield_gate"


def test_build_gemini_agent_uses_adk_name_and_model():
    agent = build_gemini_agent()
    assert agent.name == "GeminiAgent"
    assert agent.model == "gemini-2.5-flash"
    assert agent.output_key == "gemini_response"


def test_build_loop_agent_uses_three_named_subagents():
    loop = build_loop_agent()
    assert loop.name == "AuroraGateLoop"
    assert loop.max_iterations == 3
    assert [agent.name for agent in loop.sub_agents] == [
        "ShieldAgent",
        "GeminiAgent",
        "EvaluatorAgent",
    ]


def test_run_pipeline_blocks_before_generation():
    def sanitize(_prompt):
        return {"status": "BLOCKED", "message": "blocked"}

    def generate(_prompt):
        raise AssertionError("generate should not be called")

    result = run_pipeline("bad", sanitize_fn=sanitize, generate_fn=generate)
    assert result == {"status": "BLOCKED", "message": "blocked"}


def test_run_pipeline_retries_until_evaluator_passes():
    calls = []

    def sanitize(_prompt):
        return {"status": "APPROVED", "sanitized_prompt": "clean prompt"}

    def generate(_prompt):
        calls.append("generate")
        if len(calls) == 1:
            return "Send to leak@example.com"
        return "Safe answer."

    result = run_pipeline("hello", sanitize_fn=sanitize, generate_fn=generate)
    assert result == {"status": "OK", "response": "Safe answer.", "attempts": 2}


def test_run_pipeline_rejects_after_max_iterations():
    def sanitize(_prompt):
        return {"status": "APPROVED", "sanitized_prompt": "clean prompt"}

    def generate(_prompt):
        return "Send to leak@example.com"

    result = run_pipeline("hello", max_iterations=2, sanitize_fn=sanitize, generate_fn=generate)
    assert result["status"] == "REJECTED"
    assert "last_response" not in result
