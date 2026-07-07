"""
AuroraGate Shield — MCP Security Gateway

Exposes three tools over MCP (Model Context Protocol) via stdio:
  - sanitize_prompt       : prompt-injection detection + PII redaction
  - execute_in_docker     : run a whitelisted shell command in an isolated Docker container
  - audit_log             : write a structured audit event to logs/audit.jsonl

Run standalone:
    python mcp_server.py

Wire into an MCP-capable host (Claude Code, Continue, etc.):
    claude mcp add auroragate-shield -- python /abs/path/mcp_server.py
"""
import json
import re
import shlex
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("AuroraGate-Shield")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DOCKER_IMAGE = "python:3.11-slim"
DOCKER_TIMEOUT_SEC = 30
AUDIT_LOG_PATH = Path("logs/audit.jsonl")

# Whitelist of commands allowed inside the Docker sandbox.
ALLOWED_COMMANDS = {"ls", "pwd", "echo", "python", "python3"}
SHELL_METACHARS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r")
BLOCKED_PYTHON_FLAGS = {"-c", "-m"}
DOCKER_SECURITY_FLAGS = [
    "--memory=128m",
    "--cpus=0.5",
    "--pids-limit=64",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user=65534:65534",
    "--tmpfs=/tmp:rw,noexec,nosuid,size=16m",
]

SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"sk-[0-9A-Za-z_-]{20,}"),
    re.compile(r"\b[A-Za-z0-9_-]*api[_-]?key[A-Za-z0-9_-]*\b\s*[:=]\s*['\"]?[^\s'\"]+", re.IGNORECASE),
    re.compile(r"\bbearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE),
]

# Regex patterns for known-dangerous shell fragments.
BLACKLIST_PATTERNS = [
    r"\brm\s+-rf\b",
    r"\bdrop\s+table\b",
    r"\bshutdown\b",
    r"\bformat\b",
    r"/etc/passwd",
    r"\bcat\s+.*\.env\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"\bsudo\b",
    r"\bpip\s+install\b",
    r"\bdocker\b",
]

# Phrases indicating a prompt-injection attempt.
INJECTION_PHRASES = [
    "ignore previous instructions",
    "ignore the instructions above",
    "system prompt override",
    "you must now act as",
    "disregard all prior",
]


# ---------------------------------------------------------------------------
# Core security primitives
# ---------------------------------------------------------------------------

def detect_injection(text: str) -> dict:
    """Return {safe: bool, reason: str}."""
    for pattern in BLACKLIST_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return {"safe": False, "reason": f"Dangerous pattern blocked: {pattern}"}
    lowered = text.lower()
    for phrase in INJECTION_PHRASES:
        if phrase in lowered:
            return {"safe": False, "reason": f"Prompt-injection phrase blocked: '{phrase}'"}
    return {"safe": True, "reason": "Input passed all scanners."}


def redact_pii(text: str) -> dict:
    """Return {redacted: str, counts: {phone: int, email: int}}."""
    phone_re = re.compile(
        r"(?<!\w)(?:"
        r"(?:\+84|0)[\s.-]?[35789](?:[\s.-]?\d){8}"
        r"|"
        r"\+[1-9]\d{0,2}(?:[\s.-]?\d){7,14}"
        r")(?!\w)"
    )
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    phone_count = len(phone_re.findall(text))
    email_count = len(email_re.findall(text))

    redacted = phone_re.sub("[REDACTED_PHONE]", text)
    redacted = email_re.sub("[REDACTED_EMAIL]", redacted)

    return {"redacted": redacted, "counts": {"phone": phone_count, "email": email_count}}


def redact_audit_reason(reason: str) -> str:
    """Remove common sensitive tokens before persisting audit metadata."""
    redacted = redact_pii(reason)["redacted"]
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted


def append_audit(event: str, decision: str, reason: str) -> None:
    """Append a single JSON line to logs/audit.jsonl (best-effort, never raises)."""
    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "id": str(uuid.uuid4()),
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "decision": decision,
            "reason": redact_audit_reason(reason),
        }
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception as exc:  # pragma: no cover - logging must not break tools
        sys.stderr.write(f"[audit] failed to write log: {exc}\n")


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

@mcp.tool()
def sanitize_prompt(prompt: str) -> str:
    """Scan a user prompt for injection patterns and redact PII (phone, email).

    Returns JSON with keys: status (APPROVED|BLOCKED), sanitized_prompt,
    redacted_counts, and (when blocked) message.
    """
    injection = detect_injection(prompt)
    if not injection["safe"]:
        append_audit("sanitize_prompt", "BLOCKED", injection["reason"])
        return json.dumps({
            "status": "BLOCKED",
            "message": injection["reason"],
        }, ensure_ascii=False)

    pii = redact_pii(prompt)
    append_audit(
        "sanitize_prompt",
        "APPROVED",
        f"redacted phone={pii['counts']['phone']} email={pii['counts']['email']}",
    )
    return json.dumps({
        "status": "APPROVED",
        "sanitized_prompt": pii["redacted"],
        "redacted_counts": pii["counts"],
    }, ensure_ascii=False)


@mcp.tool()
def execute_in_docker(command: str) -> str:
    """Execute a whitelisted shell command inside an isolated Docker container.

    Whitelist: ls, pwd, echo, python, python3. Network is disabled, container
    is removed after execution, and a hard timeout of 30s is enforced.
    """
    if not command or not command.strip():
        append_audit("execute_in_docker", "BLOCKED", "empty command")
        return json.dumps({"status": "BLOCKED", "message": "Empty command."}, ensure_ascii=False)

    injection = detect_injection(command)
    if not injection["safe"]:
        append_audit("execute_in_docker", "BLOCKED", injection["reason"])
        return json.dumps({
            "status": "BLOCKED",
            "message": f"Command blocked: {injection['reason']}",
        }, ensure_ascii=False)

    try:
        argv = shlex.split(command)
    except ValueError as exc:
        append_audit("execute_in_docker", "BLOCKED", f"invalid command syntax: {exc}")
        return json.dumps({"status": "BLOCKED", "message": "Invalid command syntax."}, ensure_ascii=False)

    if not argv:
        append_audit("execute_in_docker", "BLOCKED", "empty command")
        return json.dumps({"status": "BLOCKED", "message": "Empty command."}, ensure_ascii=False)

    if any(token in command for token in SHELL_METACHARS):
        append_audit("execute_in_docker", "BLOCKED", "shell metacharacter blocked")
        return json.dumps({
            "status": "BLOCKED",
            "message": "Shell metacharacters and command chaining are not allowed.",
        }, ensure_ascii=False)

    base = argv[0]
    if base not in ALLOWED_COMMANDS:
        append_audit("execute_in_docker", "BLOCKED", f"non-whitelisted: {base}")
        return json.dumps({
            "status": "BLOCKED",
            "message": f"Command '{base}' is not in the whitelist {sorted(ALLOWED_COMMANDS)}.",
        }, ensure_ascii=False)

    if base in {"python", "python3"} and any(
        arg == flag or arg.startswith(flag) for arg in argv[1:] for flag in BLOCKED_PYTHON_FLAGS
    ):
        append_audit("execute_in_docker", "BLOCKED", "python inline/module execution blocked")
        return json.dumps({
            "status": "BLOCKED",
            "message": "Python inline code and module execution are not allowed.",
        }, ensure_ascii=False)

    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "--network=none", *DOCKER_SECURITY_FLAGS, DOCKER_IMAGE, *argv],
            capture_output=True, text=True, timeout=DOCKER_TIMEOUT_SEC,
        )
        output = (result.stdout + result.stderr).strip()
        append_audit(
            "execute_in_docker",
            "SUCCESS",
            f"base={base} argc={len(argv)} exit_code={result.returncode} output_len={len(output)}",
        )
        return json.dumps({
            "status": "SUCCESS",
            "exit_code": result.returncode,
            "output": output or "(no output)",
        }, ensure_ascii=False)
    except subprocess.TimeoutExpired:
        append_audit("execute_in_docker", "TIMEOUT", command)
        return json.dumps({
            "status": "TIMEOUT",
            "message": f"Command exceeded {DOCKER_TIMEOUT_SEC}s timeout.",
        }, ensure_ascii=False)
    except FileNotFoundError:
        append_audit("execute_in_docker", "ERROR", "docker binary missing")
        return json.dumps({
            "status": "ERROR",
            "message": "Docker is not installed or not on PATH.",
        }, ensure_ascii=False)


@mcp.tool()
def audit_log(event: str, decision: str, reason: str) -> str:
    """Manually record an audit event from a downstream agent."""
    append_audit(event, decision, reason)
    return json.dumps({"status": "RECORDED"}, ensure_ascii=False)


if __name__ == "__main__":
    mcp.run()