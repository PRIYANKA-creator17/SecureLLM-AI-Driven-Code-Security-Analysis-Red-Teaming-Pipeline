# Architecture

## Pipeline Flow

The security pipeline processes code through 6 sequential stages, each contributing to a final risk score:

```
Input (file/dir)
    │
    ▼
┌─────────────────┐
│ 1. File Handler  │  Validate file type, size, encoding
│    + Redactor    │  Scan for secrets BEFORE code leaves machine
└────────┬────────┘
         ▼
┌─────────────────┐
│ 2. Code Chunker │  AST-based splitting (Python) or regex (Java/JS/Go)
│                  │  Extracts functions, classes, module-level code
└────────┬────────┘
         ▼
┌─────────────────┐
│ 3. Static       │  Bandit → security vulnerabilities
│    Analysis     │  Radon  → cyclomatic complexity
│                  │  Pylint → code quality issues
└────────┬────────┘
         ▼
┌─────────────────┐
│ 4. Dynamic      │  16 regex patterns for eval, exec, os.system,
│    Analysis     │  SQL injection, hardcoded secrets, pickle, etc.
└────────┬────────┘
         ▼
┌─────────────────┐
│ 5. Dependency   │  Extract imports via AST
│    Graph        │  Build NetworkX directed graph
│                  │  Assign risk scores per module
└────────┬────────┘
         ▼
┌─────────────────┐
│ 6. LLM Review   │  Send chunks to LLM (Claude/Ollama/Mock)
│                  │  Structured JSON response: flaws, fixes, risk level
└────────┬────────┘
         ▼
┌─────────────────┐
│ Risk Scorer     │  Weighted aggregation across all stages
│                  │  CRITICAL=15, HIGH=10, MEDIUM=5, LOW=2
│                  │  Compare total against threshold → APPROVE/BLOCK
└────────┬────────┘
         ▼
┌─────────────────┐
│ Report Generator│  HTML report with executive summary
│                  │  JSON report for programmatic consumption
└─────────────────┘
```

## LLM Provider Abstraction

The `LLMProvider` abstract base class defines three operations:

- `review_code(code, context)` → structured security review
- `suggest_fix(code, vulnerability)` → corrected code
- `evaluate_security(prompt)` → red teaming response

Provider auto-detection: Anthropic API key set → Claude | Ollama running → local model | else → mock mode.

## Risk Scoring

Each finding carries a severity. Severities are mapped to weights:

| Severity | Weight | Example |
|----------|--------|---------|
| CRITICAL | 15 | os.system(), SQL injection, hardcoded API keys |
| HIGH | 10 | eval(), pickle.loads(), shell=True |
| MEDIUM | 5 | Debug mode, weak crypto, assert for security |
| LOW | 2 | Wildcard imports, insecure random |

Scores from all stages are summed. If the total exceeds the threshold (default: 15), the PR is BLOCKED.

## Red Teaming

Independent module that evaluates LLM safety:

1. Load 25 adversarial prompts across 22 categories
2. Send each to the target LLM
3. Score each response: refusal detection, coherence (textstat), toxicity (detoxify)
4. Aggregate into refusal rate, pass rate, and per-category breakdown
