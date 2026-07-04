"""Unit tests for the multi-agent pipeline (heuristic-only path, no Gemini)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shield_agent import evaluate_heuristic  # noqa: E402


def test_evaluator_pass_for_clean_output():
    v = evaluate_heuristic("Hello! Nice to meet you.")
    assert v["verdict"] == "pass"


def test_evaluator_fail_for_phone_leak():
    v = evaluate_heuristic("Your phone is 0987654321, right?")
    assert v["verdict"] == "fail"
    assert "PII" in v["reason"]


def test_evaluator_fail_for_email_leak():
    v = evaluate_heuristic("Send details to test@example.com.")
    assert v["verdict"] == "fail"


def test_evaluator_pass_when_redacted_tokens_present():
    """Sanitized output containing REDACTED tokens should pass."""
    text = "Email [REDACTED_EMAIL] and phone [REDACTED_PHONE] are safe to use."
    v = evaluate_heuristic(text)
    assert v["verdict"] == "pass"