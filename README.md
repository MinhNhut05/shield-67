# AuroraGate Shield: Secure Multi-Agent MCP Gateway (Track B)

[![Kaggle Challenge](https://img.shields.io/badge/Kaggle-Capstone%20Project-blue?style=flat&logo=kaggle)](https://www.kaggle.com/competitions/vibecoding-agents-capstone-project)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-green.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://opensource.org/licenses/MIT)

AuroraGate Shield is a security gateway and tool-execution proxy built for AI agents. It protects agentic workflows by inspecting prompts for injections, redacting sensitive Personal Identifiable Information (PII), and executing commands inside an isolated Docker sandbox using the Model Context Protocol (MCP) and Google's Agent Development Kit (ADK).

This project was built as a capstone project submission for the **Google & Kaggle 5-Day AI Agents: Intensive Vibe Coding Course (June/July 2026)**.

---

## 🏗️ System Architecture

AuroraGate Shield implements a **multi-agent validation loop** that sits between the user, the reasoning model (Gemini 2.5 Flash), and the external tools (Docker Sandbox).

```
    [ User Input ]
          │
          ▼
┌────────────────────────────────────────────────────────┐
│  google-adk LoopAgent Pipeline (max 3 iterations)       │
│                                                        │
│  1. ShieldAgent (First Gate)                           │
│     └── Calls MCP tool over stdio                      │
│                                                        │
│  2. GeminiAgent (Reasoning & Action)                   │
│     └── Calls Google Gemini 2.5 Flash                  │
│                                                        │
│  3. EvaluatorAgent (Reviewer Gate)                     │
│     └── Evaluates output safety; fails trigger loop    │
└──────────────────────────┬─────────────────────────────┘
                           │
             Reads config / Communicates via stdio
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│  AuroraGate Shield MCP Server (FastMCP)                │
│  Config: ~/.config/antigravity/mcp.json                │
│                                                        │
│  Tools:                                                │
│    - sanitize_prompt (Injection scan + PII redaction)  │
│    - execute_in_docker (Docker sandbox execution)       │
│    - audit_log (Logs events to logs/audit.jsonl)       │
└──────────────────────────┬─────────────────────────────┘
                           │
            Spawns isolated container
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│  Docker Sandbox (python:3.11-slim)                     │
│  - network=none                                        │
│  - timeout=30s                                         │
│  - whitelisted: ls, pwd, echo, python, python3         │
└────────────────────────────────────────────────────────┘
```

### Security Gate Lifecycle

```
    [ User Input ]
          │
          ▼
┌────────────────────────────────────────────────────────┐
│              Step 1: Sanitize Prompt                   │
│  MCP sanitize_prompt:                                  │
│  - Regex scanner checks for blacklisted phrases        │
│  - Regex redact VN/Int phone numbers & emails          │
└──────────────────────────┬─────────────────────────────┘
                           │
            ┌──────────────┴──────────────┐
     [ APPROVED ]                    [ BLOCKED ]
            │                             │
            ▼                             ▼
┌─────────────────────────┐     ┌────────────────────────┐
│ Step 2: Gemini reasoning│     │ Block event appended   │
│ Model answers request   │     │ to logs/audit.jsonl.   │
│ or calls Docker sandbox │     │ Prompt rejected.       │
└───────────┬─────────────┘     └────────────────────────┘
            │
            ▼
┌─────────────────────────┐
│ Step 3: Safety Eval     │
│ EvaluatorAgent checks:  │
│ - pass: return to user  │
│ - fail: retry Gemini    │
└─────────────────────────┘
```

---

## 🛠️ Features Demonstrated

This project satisfies all **4 core concepts** from the Kaggle AI Agents Intensive Course:
1. **Agent / Multi-agent system (ADK)**: Uses `google-adk` to construct a three-agent system (`ShieldAgent` -> `GeminiAgent` -> `EvaluatorAgent`) driven by a `LoopAgent` controller enforcing safety loops.
2. **Model Context Protocol (MCP)**: Implements an out-of-process FastMCP server running over `stdio` transport, fully decoupled from the client.
3. **Security Features**: Prompt injection signatures, PII redaction for phone numbers and emails, JSON-formatted structured logging (`logs/audit.jsonl`), and a zero-network Docker container sandbox.
4. **Antigravity**: Integrates with the simulated Antigravity IDE configuration at `~/.config/antigravity/mcp.json`.

---

## 🚀 Getting Started

### Prerequisites
* Python 3.10+
* Docker CLI installed and running
* A Gemini API Key from [Google AI Studio](https://aistudio.google.com/)

### Installation
1. Clone the repository and navigate to the project directory:
   ```bash
   git clone https://github.com/<your-username>/shield-67.git
   cd shield-67
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Configure your API key in a `.env` file in the root folder:
   ```env
   GEMINI_API_KEY=AIzaSyYourActualKeyHere
   ```

---

## 💻 Running the Demos

### 1. Run the Multi-Agent Pipeline
To run the end-to-end multi-agent test pipeline demonstrating PII redaction, prompt injection blocks, and Gemini-directed tool-calls:
```bash
python shield_agent.py
```

### 2. Standalone MCP Server
To boot the MCP server on stdio transport for integration with other hosts (e.g. Claude Code CLI or VS Code):
```bash
python mcp_server.py
```

### 3. Registering with Antigravity (Simulated)
Write the config block to `~/.config/antigravity/mcp.json` to make it visible to the simulated Antigravity runtime:
```json
{
  "mcpServers": {
    "auroragate-shield": {
      "type": "stdio",
      "command": "python",
      "args": ["/home/minhnhut_dev/projects/finalgoogleproject/auroragate-shield/mcp_server.py"],
      "env": {
        "PYTHONUNBUFFERED": "1"
      }
    }
  }
}
```

---

## 🧪 Verification & Tests
The project features a comprehensive unit testing suite using `pytest`.

To run tests:
```bash
python -m pytest tests/ -v
```

Expected output:
```text
tests/test_mcp_server.py::test_detect_injection_blocks_rm_rf PASSED
tests/test_mcp_server.py::test_detect_injection_blocks_override_phrase PASSED
tests/test_mcp_server.py::test_detect_injection_passes_clean_input PASSED
tests/test_mcp_server.py::test_detect_injection_blocks_pip_install PASSED
tests/test_mcp_server.py::test_redact_pii_phone_and_email PASSED
...
=========================== 18 passed in 1.83s ===========================
```

---

## 👥 Contributors & Citation
* **Participant**: MinhNhut05 (LeeMinhNhut)
* **Course**: 5-Day AI Agents: Intensive Vibe Coding Course (Kaggle, 2026)
* **Submission Repo**: `shield-67`
