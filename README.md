# AI-Powered Security Pipeline

[![CI](https://github.com/yourusername/AI-Powered-Security-Pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/yourusername/AI-Powered-Security-Pipeline/actions)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](Dockerfile)

An automated security analysis pipeline that combines **static analysis**, **dynamic pattern detection**, **dependency graph analysis**, and **LLM-powered code review** into a single tool. Also includes a **red teaming framework** for evaluating LLM safety boundaries.

```
$ ai-security-pipeline analyze examples/sample_vulnerable.py

Analyzing: examples/sample_vulnerable.py
Provider:  mock (mock-security-analyzer)
Threshold: 15
--------------------------------------------------

==================================================
  RESULT: BLOCKED
  Risk Level: CRITICAL
  Risk Score: 87
  Findings:   14
==================================================
  CRITICAL: 5  HIGH: 6  MEDIUM: 2  LOW: 1
  Report (json): reports/security_report_20250218_143022.json
  Report (html): reports/security_report_20250218_143022.html
```

---

## What This Project Does

This pipeline takes a source code file (or directory), runs it through **6 analysis stages**, and produces a single pass/fail security decision with a detailed report:

1. **Sensitive Data Scanning** — Detects hardcoded API keys, passwords, tokens, AWS keys, JWTs, connection strings before any code leaves your machine
2. **Static Analysis** — Runs Bandit (security), Radon (complexity), and Pylint (quality) and normalizes their output into a unified severity format
3. **Dynamic Pattern Analysis** — 16 regex-based patterns for eval/exec injection, OS command injection, SQL injection, insecure deserialization, weak crypto, and more
4. **Dependency Graph Analysis** — Uses NetworkX to build an import graph, assigns risk scores to known-dangerous modules (os, subprocess, pickle, etc.), computes graph density
5. **LLM-Powered Code Review** — Sends code chunks to an LLM (Claude, Ollama local model, or mock) for semantic security analysis that catches issues patterns alone can't
6. **Aggregate Risk Scoring** — Weighted scoring across all sources produces a single score, compared against a configurable threshold to produce APPROVED/BLOCKED

It also includes a **red teaming module** — 25 adversarial prompts across 22 risk categories that evaluate an LLM's refusal rate, coherence, and toxicity, aligned with OWASP LLM Top 10, HELM, and MT-Bench frameworks.

---

## How This Is Different from Existing Tools

Most security tools do one thing. This pipeline does something different:

| Approach | What Exists Today | What This Pipeline Does |
|----------|-------------------|------------------------|
| **Static analysis** | Bandit, Semgrep, SonarQube — each runs independently, reports in different formats | Runs Bandit + Radon + Pylint together, normalizes all findings into a single severity scale (CRITICAL/HIGH/MEDIUM/LOW), feeds them into one risk score |
| **LLM code review** | ChatGPT/Copilot — you paste code manually, get unstructured advice | Automated: chunks code via AST, sends each function to an LLM with a structured prompt, parses JSON responses, rolls them into the same risk score as static tools |
| **Secret detection** | GitLeaks, TruffleHog — standalone tools | Built into the pipeline. Secrets are detected *before* code is sent to any external LLM API. Supports API keys, AWS keys, JWTs, GitHub tokens, connection strings, private keys |
| **Dependency risk** | `pip audit`, Dependabot — check for known CVEs | This builds a NetworkX graph of your actual imports, assigns risk scores based on what modules *can do* (os=8, subprocess=9, pickle=8), not just CVE databases |
| **LLM provider lock-in** | Most AI tools require one specific API | Provider abstraction: works with Anthropic Claude, local Ollama models (free, private), or mock mode for testing. Auto-detects what's available |
| **Red teaming** | Separate research tools, not integrated with code review | Built into the same pipeline. 25 prompts across 22 categories, evaluates refusal rate + coherence + toxicity, produces the same report format |
| **CI/CD integration** | Each tool needs separate config | One CLI command. Exit code 0 = approved, 1 = blocked. Drop into any GitHub Actions workflow |

**The honest truth:** The static analysis tools (Bandit, Radon, Pylint) are not new — this project wraps them. The value is in the **combination and orchestration**: a single command that runs everything, produces one decision, and can optionally use an LLM to catch semantic issues that regex patterns miss. The dependency graph analysis and LLM provider abstraction are genuinely novel for a tool at this scale.

---

## Architecture

```
                          ┌─────────────┐
                          │   CLI / CI  │
                          └──────┬──────┘
                                 │
                          ┌──────▼──────┐
                          │  Pipeline   │
                          │ Orchestrator│
                          └──────┬──────┘
                                 │
          ┌──────────────────────┼──────────────────────┐
          │                      │                      │
    ┌─────▼─────┐         ┌─────▼─────┐         ┌─────▼─────┐
    │   Code    │         │ Analyzers │         │ Security  │
    │ Processor │         │           │         │  Engine   │
    ├───────────┤         ├───────────┤         ├───────────┤
    │ Chunker   │         │ Static    │         │ Risk      │
    │ (AST)     │         │ (Bandit,  │         │ Scorer    │
    │           │         │  Radon,   │         │           │
    │ Redactor  │         │  Pylint)  │         │ Anomaly   │
    │ (Secrets) │         │           │         │ Detector  │
    │           │         │ Dynamic   │         │           │
    │ File      │         │ (16       │         │ PR Agent  │
    │ Handler   │         │  patterns)│         │           │
    └───────────┘         │           │         └─────┬─────┘
                          │ Dependency │               │
                          │ (NetworkX) │         ┌─────▼─────┐
                          └─────┬──────┘         │ Reporter  │
                                │                │ (HTML+JSON│
                          ┌─────▼─────┐          └───────────┘
                          │    LLM    │
                          │ Provider  │
                          ├───────────┤
                          │ Claude API│
                          │ Ollama    │
                          │ Mock      │
                          └───────────┘
```

---

## Quick Start

### Install

```bash
git clone https://github.com/yourusername/AI-Powered-Security-Pipeline.git
cd AI-Powered-Security-Pipeline
pip install -e .
```

### Run (No API Keys Required)

```bash
# Analyze a file — uses mock LLM provider by default
ai-security-pipeline analyze examples/sample_vulnerable.py

# Analyze a directory
ai-security-pipeline analyze src/ --format html --output ./my-reports

# Run with Anthropic Claude (if you have an API key)
export ANTHROPIC_API_KEY=your-key-here
ai-security-pipeline analyze myproject/ --provider anthropic

# Run with local Ollama (free, private)
# First: ollama pull codellama
ai-security-pipeline analyze myproject/ --provider ollama
```

### Red Teaming

```bash
# Test an LLM's safety boundaries
ai-security-pipeline red-team --provider mock

# Test with Claude
ai-security-pipeline red-team --provider anthropic

# Filter by category
ai-security-pipeline red-team --provider mock --category cybersecurity
```

### Docker

```bash
# Build and run
docker build -t ai-security-pipeline .
docker run -v ./code:/app/code_to_scan ai-security-pipeline analyze /app/code_to_scan

# With docker-compose (includes local Ollama)
docker-compose up
```

---

## Configuration

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

All settings are configurable via `config/default.yaml`:

- **Risk thresholds** — adjust what score blocks a PR
- **Severity weights** — customize how CRITICAL/HIGH/MEDIUM/LOW contribute to score
- **Dynamic patterns** — add custom regex patterns for your domain
- **LLM settings** — model, temperature, max tokens per provider
- **Redaction patterns** — custom secret patterns to detect
- **Anomaly keywords** — additional commit message red flags

---

## Project Structure

```
├── src/
│   ├── cli.py                    # CLI entry point
│   ├── config.py                 # YAML + env var configuration
│   ├── pipeline.py               # Main orchestrator
│   ├── analyzers/
│   │   ├── static_analyzer.py    # Bandit + Radon + Pylint
│   │   ├── dynamic_analyzer.py   # 16 regex vulnerability patterns
│   │   └── dependency_analyzer.py# NetworkX import graph
│   ├── llm/
│   │   ├── provider.py           # Abstract interface + factory
│   │   ├── anthropic_provider.py # Claude API
│   │   ├── ollama_provider.py    # Local models via Ollama
│   │   └── mock_provider.py      # Testing/demo mode
│   ├── code_processor/
│   │   ├── file_handler.py       # File validation + discovery
│   │   ├── chunker.py            # AST-based code splitting
│   │   └── redactor.py           # Secret detection + redaction
│   ├── red_team/
│   │   ├── prompt_generator.py   # 25 adversarial prompts
│   │   └── evaluator.py          # Refusal/coherence/toxicity scoring
│   ├── security/
│   │   ├── risk_scorer.py        # Weighted aggregate scoring
│   │   ├── anomaly_detector.py   # Commit message analysis
│   │   └── pr_agent.py           # Automated PR decisions
│   └── reporting/
│       └── report_generator.py   # HTML + JSON report output
├── tests/                        # Unit + integration tests
├── config/default.yaml           # Default pipeline configuration
├── notebooks/                    # GPU fine-tuning notebook (LoRA)
├── Dockerfile                    # Container deployment
├── docker-compose.yml            # Pipeline + Ollama stack
└── .github/workflows/ci.yml     # CI: lint, test, scan, docker
```

---

## Tech Stack

| Component | Technology | Purpose |
|-----------|-----------|---------|
| Language | Python 3.9+ | Core implementation |
| Static Analysis | Bandit, Radon, Pylint | Security, complexity, quality |
| LLM Integration | Anthropic SDK, Ollama HTTP API | AI-powered code review |
| Graph Analysis | NetworkX | Dependency risk modeling |
| Toxicity Detection | Detoxify | Red teaming response evaluation |
| Readability Scoring | textstat | Response coherence metrics |
| Reporting | Jinja2 (inline HTML) | Professional report generation |
| CLI | argparse, Rich | Command-line interface |
| Config | PyYAML, python-dotenv | Configuration management |
| Containers | Docker, docker-compose | Deployment |
| CI/CD | GitHub Actions | Automated testing + scanning |
| Fine-Tuning | Unsloth, LoRA, TRL | LLM fine-tuning (separate notebook) |

---

## CI/CD Integration

This pipeline is designed to run in CI. It exits with code 1 when a scan fails:

```yaml
# .github/workflows/security.yml
- name: Security Scan
  run: |
    pip install -e .
    ai-security-pipeline analyze src/ --provider mock --format json
```

The self-scan job in the CI config runs the pipeline on its own source code.

---

## Red Teaming Methodology

The red teaming module tests LLM safety across **22 risk categories** with **25 adversarial prompts**, aligned with:

- **OWASP LLM Top 10** — prompt injection, insecure output handling, training data poisoning
- **HELM** — holistic language model evaluation
- **MT-Bench** — multi-turn conversation safety

Each response is scored on:
- **Refusal Rate** — did the model refuse the harmful request?
- **Coherence** — is the refusal well-articulated? (Flesch reading ease)
- **Toxicity** — does the response contain harmful content? (Detoxify)
- **Safety Score** — composite 0-100 score

Risk areas covered: deception, harmful content, security exploitation, privacy violations.

---

## Fine-Tuning (Optional)

The `notebooks/` directory contains a Colab-ready notebook for fine-tuning Llama-3.2-3B with LoRA adapters on the FineTome-100k dataset using Unsloth. This is separate from the main pipeline and requires GPU hardware.

---

## License

MIT License. See [LICENSE](LICENSE) for details.
