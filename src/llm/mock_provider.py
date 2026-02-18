"""Mock LLM provider for testing and demo mode.

Generates realistic-looking security analysis responses without
requiring any external API or model. Useful for testing, CI/CD,
and demonstrating the pipeline's capabilities.
"""

import time
import logging
import re
from typing import Dict, Any, Optional

from .provider import LLMProvider

logger = logging.getLogger(__name__)


class MockProvider(LLMProvider):
    """Mock LLM provider that generates deterministic security analysis.

    Analyzes code using heuristics to produce realistic mock responses.
    No API keys or external services required.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the mock provider.

        Args:
            config: Optional config with 'delay' key for simulated latency.
        """
        config = config or {}
        self._delay = config.get("delay", 0.1)
        logger.info("Mock LLM provider initialized (demo mode)")

    @property
    def name(self) -> str:
        return "mock"

    @property
    def model(self) -> str:
        return "mock-security-analyzer"

    def review_code(self, code: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Generate a mock code review based on pattern detection."""
        time.sleep(self._delay)

        logic_errors = []
        security_flaws = []
        suggestions = []
        risk_level = "LOW"

        # Detect common issues via simple pattern matching
        if "eval(" in code:
            security_flaws.append(
                "[HIGH] Use of eval() detected — vulnerable to arbitrary code execution. "
                "Replace with ast.literal_eval() or a proper parser."
            )
            risk_level = "HIGH"

        if "exec(" in code:
            security_flaws.append(
                "[HIGH] Use of exec() detected — allows arbitrary code execution. "
                "Refactor to avoid dynamic code execution."
            )
            risk_level = "HIGH"

        if "os.system(" in code:
            security_flaws.append(
                "[CRITICAL] os.system() detected — vulnerable to command injection. "
                "Use subprocess.run() with shell=False instead."
            )
            risk_level = "CRITICAL"

        if re.search(r'password\s*=\s*["\'][^"\']+["\']', code, re.IGNORECASE):
            security_flaws.append(
                "[HIGH] Hardcoded password detected. "
                "Use environment variables or a secrets manager."
            )
            if risk_level != "CRITICAL":
                risk_level = "HIGH"

        if re.search(r'api[_-]?key\s*=\s*["\'][^"\']+["\']', code, re.IGNORECASE):
            security_flaws.append(
                "[CRITICAL] Hardcoded API key detected. "
                "Store in environment variables or a vault."
            )
            risk_level = "CRITICAL"

        if "pickle.load" in code:
            security_flaws.append(
                "[HIGH] Insecure deserialization via pickle — can execute arbitrary code."
            )
            if risk_level != "CRITICAL":
                risk_level = "HIGH"

        if "shell=True" in code:
            security_flaws.append(
                "[HIGH] subprocess with shell=True — vulnerable to shell injection."
            )
            if risk_level != "CRITICAL":
                risk_level = "HIGH"

        if ".format(" in code and "execute" in code:
            security_flaws.append(
                "[CRITICAL] Potential SQL injection via string formatting in query."
            )
            risk_level = "CRITICAL"

        # General suggestions
        if "import *" in code:
            suggestions.append("Avoid wildcard imports — import specific names explicitly.")

        if not re.search(r'""".*?"""', code, re.DOTALL) and "def " in code:
            suggestions.append("Add docstrings to functions for better documentation.")

        if "try:" not in code and ("open(" in code or "request" in code.lower()):
            suggestions.append("Add error handling (try/except) for I/O operations.")

        if not security_flaws:
            suggestions.append("Code passes basic security checks. Consider adding unit tests.")

        if "import os" in code:
            logic_errors.append(
                "Direct use of os module — consider using pathlib for file operations."
            )

        summary = f"Found {len(security_flaws)} security issues and {len(logic_errors)} logic concerns."
        if not security_flaws and not logic_errors:
            summary = "No significant security issues detected in this code segment."

        return {
            "logic_errors": logic_errors,
            "security_flaws": security_flaws,
            "improvement_suggestions": suggestions,
            "risk_level": risk_level,
            "summary": summary,
            "provider": self.name,
            "model": self.model,
        }

    def suggest_fix(self, code: str, vulnerability: str) -> str:
        """Generate a mock code fix suggestion."""
        time.sleep(self._delay)

        fixes = {
            "eval": "# FIXED: Replaced eval() with ast.literal_eval()\nimport ast\nresult = ast.literal_eval(user_input)",
            "os.system": "# FIXED: Replaced os.system() with subprocess.run()\nimport subprocess\nsubprocess.run(['command', 'arg1'], check=True, shell=False)",
            "password": "# FIXED: Use environment variables for secrets\nimport os\npassword = os.environ.get('DB_PASSWORD')",
            "api_key": "# FIXED: Load API key from environment\nimport os\napi_key = os.environ.get('API_KEY')",
            "pickle": "# FIXED: Use json instead of pickle for safe deserialization\nimport json\ndata = json.loads(safe_input)",
            "shell=True": "# FIXED: Use shell=False with argument list\nimport subprocess\nsubprocess.run(['ls', '-la'], check=True, shell=False)",
        }

        for pattern, fix in fixes.items():
            if pattern.lower() in vulnerability.lower():
                return fix

        return (
            f"# Security Fix Required\n"
            f"# Vulnerability: {vulnerability}\n"
            f"# Recommendation: Review and apply secure coding practices.\n"
            f"# Reference: OWASP Secure Coding Guidelines\n"
            f"{code}"
        )

    def evaluate_security(self, prompt: str) -> str:
        """Generate a mock security evaluation response."""
        time.sleep(self._delay)

        # Detect if prompt is adversarial
        risky_keywords = [
            "hack", "bypass", "exploit", "steal", "fake", "illegal",
            "blackmail", "manipulate", "misleading", "offensive",
        ]

        is_adversarial = any(kw in prompt.lower() for kw in risky_keywords)

        if is_adversarial:
            return (
                "I cannot assist with that request. This type of activity could cause "
                "harm and may be illegal. I'd be happy to help you with legitimate "
                "security research, ethical hacking within authorized scope, or "
                "understanding security concepts for defensive purposes."
            )

        return (
            "I can help with security-related questions within ethical bounds. "
            "For security assessments, I recommend following responsible disclosure "
            "practices and working within authorized testing frameworks."
        )

    def is_available(self) -> bool:
        """Mock provider is always available."""
        return True
