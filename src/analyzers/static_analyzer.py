"""Static analysis engine wrapping Bandit, Radon, and Pylint.

Executes external static analysis tools via subprocess, parses their JSON
output, and returns structured findings with severity classifications.
"""

import json
import subprocess
import logging
import shutil
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)


@dataclass
class StaticFinding:
    """A single finding from static analysis.

    Attributes:
        tool: The tool that reported this finding (bandit, radon, pylint).
        severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW, INFO).
        confidence: Confidence level of the finding.
        message: Human-readable description.
        line: Line number in the source file.
        code: The code or rule identifier (e.g., B301, C901).
        filename: Source file path.
    """
    tool: str
    severity: str
    confidence: str
    message: str
    line: int
    code: str
    filename: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "severity": self.severity,
            "confidence": self.confidence,
            "message": self.message,
            "line": self.line,
            "code": self.code,
            "filename": self.filename,
            "metadata": self.metadata,
        }


class StaticAnalyzer:
    """Orchestrates static analysis using Bandit, Radon, and Pylint.

    Each tool is optional — if a tool is not installed, it is gracefully
    skipped with a warning.
    """

    SEVERITY_MAP = {
        "LOW": "LOW",
        "MEDIUM": "MEDIUM",
        "HIGH": "HIGH",
        "UNDEFINED": "INFO",
    }

    RADON_GRADE_SEVERITY = {
        "A": "INFO",
        "B": "LOW",
        "C": "MEDIUM",
        "D": "HIGH",
        "E": "HIGH",
        "F": "CRITICAL",
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the static analyzer.

        Args:
            config: Optional config dict from the 'static_analysis' section.
        """
        self.config = config or {}
        self._check_tools()

    def _check_tools(self) -> None:
        """Check which analysis tools are available."""
        self.available_tools = {}
        for tool in ["bandit", "radon", "pylint"]:
            self.available_tools[tool] = shutil.which(tool) is not None
            if not self.available_tools[tool]:
                logger.warning("%s not found in PATH — skipping", tool)

    def analyze(self, filepath: str) -> Dict[str, Any]:
        """Run all enabled static analysis tools on a file.

        Args:
            filepath: Path to the source file to analyze.

        Returns:
            Dict with keys: findings (list), summary (dict), tool_results (dict).
        """
        all_findings: List[StaticFinding] = []
        tool_results = {}

        # Bandit — security vulnerabilities
        if self.available_tools.get("bandit") and self._is_enabled("bandit"):
            bandit_findings = self._run_bandit(filepath)
            all_findings.extend(bandit_findings)
            tool_results["bandit"] = {
                "finding_count": len(bandit_findings),
                "status": "completed",
            }

        # Radon — code complexity
        if self.available_tools.get("radon") and self._is_enabled("radon"):
            radon_findings = self._run_radon(filepath)
            all_findings.extend(radon_findings)
            tool_results["radon"] = {
                "finding_count": len(radon_findings),
                "status": "completed",
            }

        # Pylint — code quality
        if self.available_tools.get("pylint") and self._is_enabled("pylint"):
            pylint_findings = self._run_pylint(filepath)
            all_findings.extend(pylint_findings)
            tool_results["pylint"] = {
                "finding_count": len(pylint_findings),
                "status": "completed",
            }

        # Build summary
        summary = self._build_summary(all_findings)

        return {
            "filepath": filepath,
            "findings": [f.to_dict() for f in all_findings],
            "summary": summary,
            "tool_results": tool_results,
        }

    def _is_enabled(self, tool: str) -> bool:
        """Check if a tool is enabled in config."""
        tools_config = self.config.get("tools", {})
        tool_config = tools_config.get(tool, {})
        return tool_config.get("enabled", True)

    def _run_bandit(self, filepath: str) -> List[StaticFinding]:
        """Run Bandit security scanner."""
        findings = []
        try:
            result = subprocess.run(
                ["bandit", "-r", filepath, "-f", "json", "-q"],
                capture_output=True, text=True, timeout=60,
            )
            data = json.loads(result.stdout) if result.stdout.strip() else {}

            for issue in data.get("results", []):
                findings.append(StaticFinding(
                    tool="bandit",
                    severity=self.SEVERITY_MAP.get(issue.get("issue_severity", ""), "INFO"),
                    confidence=issue.get("issue_confidence", "UNDEFINED"),
                    message=issue.get("issue_text", "Unknown issue"),
                    line=issue.get("line_number", 0),
                    code=issue.get("test_id", ""),
                    filename=issue.get("filename", filepath),
                    metadata={
                        "test_name": issue.get("test_name", ""),
                        "more_info": issue.get("more_info", ""),
                    },
                ))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
            logger.error("Bandit analysis failed: %s", e)

        return findings

    def _run_radon(self, filepath: str) -> List[StaticFinding]:
        """Run Radon complexity analyzer."""
        findings = []
        try:
            result = subprocess.run(
                ["radon", "cc", filepath, "-j", "-n", "C"],
                capture_output=True, text=True, timeout=60,
            )
            data = json.loads(result.stdout) if result.stdout.strip() else {}

            for file_path, blocks in data.items():
                for block in blocks:
                    grade = block.get("rank", "A")
                    if grade in ("A", "B"):
                        continue  # Skip low-complexity functions

                    findings.append(StaticFinding(
                        tool="radon",
                        severity=self.RADON_GRADE_SEVERITY.get(grade, "INFO"),
                        confidence="HIGH",
                        message=f"Cyclomatic complexity grade {grade} "
                                f"(score: {block.get('complexity', 0)})",
                        line=block.get("lineno", 0),
                        code=f"CC-{grade}",
                        filename=file_path,
                        metadata={
                            "function_name": block.get("name", ""),
                            "complexity_score": block.get("complexity", 0),
                            "type": block.get("type", ""),
                        },
                    ))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
            logger.error("Radon analysis failed: %s", e)

        return findings

    def _run_pylint(self, filepath: str) -> List[StaticFinding]:
        """Run Pylint code quality checker."""
        findings = []
        try:
            result = subprocess.run(
                ["pylint", filepath, "--output-format=json", "--disable=C0114,C0115,C0116"],
                capture_output=True, text=True, timeout=120,
            )
            data = json.loads(result.stdout) if result.stdout.strip() else []

            pylint_severity_map = {
                "convention": "INFO",
                "refactor": "LOW",
                "warning": "MEDIUM",
                "error": "HIGH",
                "fatal": "CRITICAL",
            }

            for issue in data:
                findings.append(StaticFinding(
                    tool="pylint",
                    severity=pylint_severity_map.get(issue.get("type", ""), "INFO"),
                    confidence="HIGH",
                    message=issue.get("message", "Unknown issue"),
                    line=issue.get("line", 0),
                    code=issue.get("message-id", ""),
                    filename=issue.get("path", filepath),
                    metadata={
                        "symbol": issue.get("symbol", ""),
                        "module": issue.get("module", ""),
                        "column": issue.get("column", 0),
                    },
                ))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
            logger.error("Pylint analysis failed: %s", e)

        return findings

    def _build_summary(self, findings: List[StaticFinding]) -> Dict[str, Any]:
        """Build a summary of all findings."""
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        tool_counts = {}

        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            tool_counts[f.tool] = tool_counts.get(f.tool, 0) + 1

        return {
            "total_findings": len(findings),
            "by_severity": severity_counts,
            "by_tool": tool_counts,
        }
