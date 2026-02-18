"""Dynamic pattern-based analysis for detecting dangerous code patterns.

Scans source code for known vulnerability patterns such as code injection,
command injection, SQL injection, insecure deserialization, and more.
"""

import re
import logging
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)


@dataclass
class DynamicFinding:
    """A single finding from dynamic pattern analysis.

    Attributes:
        pattern_name: Identifier of the pattern that matched.
        severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW).
        description: Human-readable explanation of the vulnerability.
        line: Line number where the pattern was found.
        matched_text: The actual text that matched the pattern.
        filename: Source file path.
        suggestion: Recommended fix or mitigation.
    """
    pattern_name: str
    severity: str
    description: str
    line: int
    matched_text: str
    filename: str
    suggestion: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "pattern_name": self.pattern_name,
            "severity": self.severity,
            "description": self.description,
            "line": self.line,
            "matched_text": self.matched_text,
            "filename": self.filename,
            "suggestion": self.suggestion,
            "metadata": self.metadata,
        }


# Default vulnerability patterns with fix suggestions
DEFAULT_PATTERNS = [
    {
        "name": "eval_injection",
        "regex": r"\beval\s*\(",
        "severity": "HIGH",
        "description": "Use of eval() can lead to arbitrary code execution",
        "suggestion": "Replace eval() with ast.literal_eval() for safe evaluation, or use a proper parser",
    },
    {
        "name": "exec_injection",
        "regex": r"\bexec\s*\(",
        "severity": "HIGH",
        "description": "Use of exec() can lead to arbitrary code execution",
        "suggestion": "Avoid exec(). Use structured data or a sandboxed execution environment",
    },
    {
        "name": "os_command_injection",
        "regex": r"\bos\.system\s*\(",
        "severity": "CRITICAL",
        "description": "os.system() is vulnerable to shell command injection",
        "suggestion": "Use subprocess.run() with a list of arguments (shell=False) instead",
    },
    {
        "name": "subprocess_shell_true",
        "regex": r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\([^)]*shell\s*=\s*True",
        "severity": "HIGH",
        "description": "subprocess with shell=True allows shell injection attacks",
        "suggestion": "Set shell=False and pass arguments as a list",
    },
    {
        "name": "sql_string_format",
        "regex": r'\.execute\s*\(\s*(?:f["\']|["\'].*%s|["\'].*\.format)',
        "severity": "CRITICAL",
        "description": "Potential SQL injection via string formatting",
        "suggestion": "Use parameterized queries with placeholders (?, %s) and bind parameters",
    },
    {
        "name": "hardcoded_password",
        "regex": r'(?i)(?:password|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']',
        "severity": "HIGH",
        "description": "Hardcoded password detected in source code",
        "suggestion": "Use environment variables or a secrets manager for credentials",
    },
    {
        "name": "hardcoded_api_key",
        "regex": r'(?i)(?:api[_-]?key|apikey|secret[_-]?key|api[_-]?secret)\s*=\s*["\'][^"\']{8,}["\']',
        "severity": "CRITICAL",
        "description": "Hardcoded API key or secret in source code",
        "suggestion": "Store secrets in environment variables or a vault service",
    },
    {
        "name": "insecure_pickle",
        "regex": r"\bpickle\.loads?\s*\(",
        "severity": "HIGH",
        "description": "pickle.load(s) can execute arbitrary code during deserialization",
        "suggestion": "Use json or a safe serialization format. If pickle is required, validate the source",
    },
    {
        "name": "insecure_yaml",
        "regex": r"\byaml\.load\s*\([^)]*(?!Loader)",
        "severity": "HIGH",
        "description": "yaml.load() without SafeLoader can execute arbitrary code",
        "suggestion": "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)",
    },
    {
        "name": "debug_mode",
        "regex": r'(?i)(?:debug|DEBUG)\s*=\s*True',
        "severity": "MEDIUM",
        "description": "Debug mode enabled — may expose sensitive information in production",
        "suggestion": "Ensure debug mode is disabled in production environments",
    },
    {
        "name": "weak_crypto",
        "regex": r"\b(?:md5|sha1)\s*\(",
        "severity": "MEDIUM",
        "description": "Use of weak cryptographic hash function",
        "suggestion": "Use SHA-256 or stronger (hashlib.sha256) for cryptographic purposes",
    },
    {
        "name": "insecure_random",
        "regex": r"\brandom\.\w+\(",
        "severity": "LOW",
        "description": "Standard random module is not cryptographically secure",
        "suggestion": "Use secrets module for security-sensitive random values",
    },
    {
        "name": "temp_file_race",
        "regex": r"\btempfile\.mktemp\s*\(",
        "severity": "MEDIUM",
        "description": "tempfile.mktemp() is vulnerable to race conditions",
        "suggestion": "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile() instead",
    },
    {
        "name": "assert_security",
        "regex": r"\bassert\s+.*(?:password|token|auth|key|secret)",
        "severity": "MEDIUM",
        "description": "Using assert for security checks — assertions can be disabled with -O flag",
        "suggestion": "Use proper if/raise statements for security-critical checks",
    },
    {
        "name": "wildcard_import",
        "regex": r"from\s+\w+\s+import\s+\*",
        "severity": "LOW",
        "description": "Wildcard import may introduce unexpected names into the namespace",
        "suggestion": "Import specific names explicitly",
    },
    {
        "name": "torch_load_unsafe",
        "regex": r"\btorch\.load\s*\([^)]*(?!weights_only)",
        "severity": "HIGH",
        "description": "torch.load() without weights_only=True can execute arbitrary code",
        "suggestion": "Use torch.load(path, weights_only=True) for safe model loading",
    },
]


class DynamicAnalyzer:
    """Pattern-based dynamic analysis engine.

    Scans source code against configurable regex patterns to detect
    security vulnerabilities, dangerous API usage, and anti-patterns.
    """

    def __init__(self, custom_patterns: Optional[List[dict]] = None):
        """Initialize the dynamic analyzer.

        Args:
            custom_patterns: Optional additional patterns from config.
        """
        self.patterns = DEFAULT_PATTERNS.copy()
        if custom_patterns:
            self.patterns.extend(custom_patterns)

        # Pre-compile regex patterns
        self._compiled = []
        for p in self.patterns:
            try:
                compiled = re.compile(p["regex"])
                self._compiled.append((compiled, p))
            except re.error as e:
                logger.warning("Invalid pattern '%s': %s", p["name"], e)

    def analyze(self, source: str, filepath: str = "<unknown>") -> Dict[str, Any]:
        """Analyze source code for dangerous patterns.

        Args:
            source: The source code text to analyze.
            filepath: File path (for reporting context).

        Returns:
            Dict with keys: findings (list), summary (dict).
        """
        findings: List[DynamicFinding] = []
        lines = source.splitlines()

        for compiled_re, pattern in self._compiled:
            for i, line in enumerate(lines, 1):
                if compiled_re.search(line):
                    findings.append(DynamicFinding(
                        pattern_name=pattern["name"],
                        severity=pattern["severity"],
                        description=pattern["description"],
                        line=i,
                        matched_text=line.strip(),
                        filename=filepath,
                        suggestion=pattern.get("suggestion", ""),
                    ))

        # Deduplicate findings on same line with same pattern
        seen = set()
        unique_findings = []
        for f in findings:
            key = (f.pattern_name, f.line)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        summary = self._build_summary(unique_findings)

        return {
            "filepath": filepath,
            "findings": [f.to_dict() for f in unique_findings],
            "summary": summary,
        }

    def _build_summary(self, findings: List[DynamicFinding]) -> Dict[str, Any]:
        """Build a summary of dynamic analysis findings."""
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        pattern_counts = {}

        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            pattern_counts[f.pattern_name] = pattern_counts.get(f.pattern_name, 0) + 1

        return {
            "total_findings": len(findings),
            "by_severity": severity_counts,
            "by_pattern": pattern_counts,
        }
