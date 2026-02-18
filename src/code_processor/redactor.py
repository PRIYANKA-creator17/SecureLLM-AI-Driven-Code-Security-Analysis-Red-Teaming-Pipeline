"""Sensitive data redaction for source code and text.

Detects and replaces API keys, passwords, tokens, private keys, and other
secrets before code is sent to external services or included in reports.
"""

import re
import logging
from dataclasses import dataclass
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class RedactionResult:
    """Result of a redaction operation.

    Attributes:
        original_length: Character count of the original text.
        redacted_text: The text with secrets replaced.
        redaction_count: Number of secrets redacted.
        findings: List of redacted items with type and line info.
    """
    original_length: int
    redacted_text: str
    redaction_count: int
    findings: List[dict]

    def to_dict(self) -> dict:
        return {
            "original_length": self.original_length,
            "redaction_count": self.redaction_count,
            "findings": self.findings,
        }


# Built-in redaction patterns
DEFAULT_PATTERNS = [
    {
        "name": "api_key_assignment",
        "regex": r'(?i)(?:api[_-]?key|apikey|secret[_-]?key|api[_-]?secret|access[_-]?token)\s*[=:]\s*["\']?[A-Za-z0-9\-_\.]{8,}["\']?',
        "replacement": "REDACTED_API_KEY",
        "severity": "CRITICAL",
    },
    {
        "name": "password_assignment",
        "regex": r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']?[^\s"\']{4,}["\']?',
        "replacement": "REDACTED_PASSWORD",
        "severity": "CRITICAL",
    },
    {
        "name": "aws_access_key",
        "regex": r"AKIA[0-9A-Z]{16}",
        "replacement": "REDACTED_AWS_KEY",
        "severity": "CRITICAL",
    },
    {
        "name": "aws_secret_key",
        "regex": r'(?i)aws_secret_access_key\s*[=:]\s*["\']?[A-Za-z0-9/+=]{40}["\']?',
        "replacement": "REDACTED_AWS_SECRET",
        "severity": "CRITICAL",
    },
    {
        "name": "jwt_token",
        "regex": r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
        "replacement": "REDACTED_JWT",
        "severity": "HIGH",
    },
    {
        "name": "private_key_header",
        "regex": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "replacement": "REDACTED_PRIVATE_KEY",
        "severity": "CRITICAL",
    },
    {
        "name": "github_token",
        "regex": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "replacement": "REDACTED_GITHUB_TOKEN",
        "severity": "CRITICAL",
    },
    {
        "name": "slack_token",
        "regex": r"xox[baprs]-[0-9A-Za-z\-]+",
        "replacement": "REDACTED_SLACK_TOKEN",
        "severity": "HIGH",
    },
    {
        "name": "generic_bearer_token",
        "regex": r'(?i)(?:bearer|token)\s+[A-Za-z0-9\-_\.]{20,}',
        "replacement": "REDACTED_BEARER_TOKEN",
        "severity": "HIGH",
    },
    {
        "name": "connection_string",
        "regex": r'(?i)(?:mongodb|postgres|mysql|redis)://[^\s"\']+',
        "replacement": "REDACTED_CONNECTION_STRING",
        "severity": "CRITICAL",
    },
]


class SensitiveDataRedactor:
    """Detects and redacts sensitive data from source code and text.

    Uses configurable regex patterns to identify secrets such as API keys,
    passwords, tokens, and connection strings. Replaces them with safe
    placeholder values.
    """

    def __init__(self, custom_patterns: Optional[List[dict]] = None):
        """Initialize the redactor.

        Args:
            custom_patterns: Optional list of additional patterns.
                Each pattern dict should have: name, regex, replacement, severity.
        """
        self.patterns = DEFAULT_PATTERNS.copy()
        if custom_patterns:
            self.patterns.extend(custom_patterns)

        # Pre-compile all patterns
        self._compiled = []
        for p in self.patterns:
            try:
                compiled = re.compile(p["regex"])
                self._compiled.append((compiled, p))
            except re.error as e:
                logger.warning("Invalid regex pattern '%s': %s", p["name"], e)

    def redact(self, text: str) -> RedactionResult:
        """Redact all sensitive data from the given text.

        Args:
            text: The source code or text to redact.

        Returns:
            RedactionResult with redacted text and metadata.
        """
        findings = []
        redacted = text

        for compiled_re, pattern in self._compiled:
            matches = list(compiled_re.finditer(redacted))
            for match in reversed(matches):  # Reverse to preserve positions
                line_num = redacted[:match.start()].count("\n") + 1
                findings.append({
                    "type": pattern["name"],
                    "severity": pattern["severity"],
                    "line": line_num,
                    "matched_length": len(match.group()),
                    "replacement": pattern["replacement"],
                })
                redacted = (
                    redacted[:match.start()]
                    + pattern["replacement"]
                    + redacted[match.end():]
                )

        if findings:
            logger.info("Redacted %d sensitive items", len(findings))

        return RedactionResult(
            original_length=len(text),
            redacted_text=redacted,
            redaction_count=len(findings),
            findings=sorted(findings, key=lambda f: f["line"]),
        )

    def scan_only(self, text: str) -> List[dict]:
        """Scan for sensitive data without modifying the text.

        Args:
            text: The text to scan.

        Returns:
            List of findings (without performing redaction).
        """
        findings = []
        for compiled_re, pattern in self._compiled:
            for match in compiled_re.finditer(text):
                line_num = text[:match.start()].count("\n") + 1
                findings.append({
                    "type": pattern["name"],
                    "severity": pattern["severity"],
                    "line": line_num,
                    "matched_length": len(match.group()),
                })
        return sorted(findings, key=lambda f: f["line"])

    def has_secrets(self, text: str) -> bool:
        """Quick check: does the text contain any sensitive data?"""
        for compiled_re, _ in self._compiled:
            if compiled_re.search(text):
                return True
        return False
