"""Commit message and code change anomaly detection.

Scans commit messages and code diffs for suspicious keywords, patterns,
and anomalous changes that may indicate security risks.
"""

import re
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

DEFAULT_RISKY_KEYWORDS = [
    "backdoor", "hardcoded", "bypass", "secret", "hack", "exploit",
    "disable_auth", "no_verify", "skip_validation", "temp_fix",
    "todo_remove", "debug_only", "workaround", "hotfix",
]

SUSPICIOUS_PATTERNS = [
    {
        "name": "base64_encoded_secret",
        "regex": r"[A-Za-z0-9+/]{40,}={0,2}",
        "description": "Possible base64-encoded secret in commit message",
        "severity": "HIGH",
    },
    {
        "name": "url_with_credentials",
        "regex": r"https?://\w+:\w+@",
        "description": "URL with embedded credentials in commit message",
        "severity": "CRITICAL",
    },
    {
        "name": "ip_address",
        "regex": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        "description": "IP address found in commit message",
        "severity": "MEDIUM",
    },
    {
        "name": "force_push_mention",
        "regex": r"(?i)force[\s-]?push",
        "description": "Force push mentioned — may overwrite history",
        "severity": "HIGH",
    },
    {
        "name": "credential_mention",
        "regex": r"(?i)(?:password|credential|token|api.?key)\s*(?:is|=|:)\s*\S+",
        "description": "Credential value possibly included in commit message",
        "severity": "CRITICAL",
    },
]


class AnomalyDetector:
    """Detects anomalies in commit messages and code changes.

    Scans for:
    - Risky keywords (backdoor, bypass, exploit, etc.)
    - Suspicious patterns (encoded secrets, credentials in messages)
    - Unusual commit characteristics (large changes, sensitive file modifications)
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the anomaly detector.

        Args:
            config: Optional config with 'risky_keywords' list and custom patterns.
        """
        config = config or {}
        self.risky_keywords = config.get("risky_keywords", DEFAULT_RISKY_KEYWORDS)
        self.patterns = SUSPICIOUS_PATTERNS.copy()

    def analyze_commit(
        self,
        commit_message: str,
        changed_files: Optional[List[str]] = None,
        diff_stats: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        """Analyze a commit for anomalies.

        Args:
            commit_message: The commit message text.
            changed_files: Optional list of changed file paths.
            diff_stats: Optional dict with 'additions', 'deletions' counts.

        Returns:
            Dict with anomalies found, risk assessment, and details.
        """
        anomalies = []

        # Check for risky keywords
        keyword_hits = self._check_keywords(commit_message)
        anomalies.extend(keyword_hits)

        # Check for suspicious patterns
        pattern_hits = self._check_patterns(commit_message)
        anomalies.extend(pattern_hits)

        # Check changed files for sensitive paths
        if changed_files:
            file_anomalies = self._check_sensitive_files(changed_files)
            anomalies.extend(file_anomalies)

        # Check diff stats for unusual changes
        if diff_stats:
            stat_anomalies = self._check_diff_stats(diff_stats)
            anomalies.extend(stat_anomalies)

        # Determine overall risk
        has_critical = any(a["severity"] == "CRITICAL" for a in anomalies)
        has_high = any(a["severity"] == "HIGH" for a in anomalies)

        if has_critical:
            risk_level = "CRITICAL"
        elif has_high:
            risk_level = "HIGH"
        elif anomalies:
            risk_level = "MEDIUM"
        else:
            risk_level = "SAFE"

        return {
            "commit_message": commit_message,
            "anomaly_detected": len(anomalies) > 0,
            "anomaly_count": len(anomalies),
            "anomalies": anomalies,
            "risk_level": risk_level,
            "timestamp": datetime.now().isoformat(),
        }

    def _check_keywords(self, message: str) -> List[Dict[str, Any]]:
        """Check commit message for risky keywords."""
        anomalies = []
        message_lower = message.lower()

        for keyword in self.risky_keywords:
            if keyword.lower() in message_lower:
                anomalies.append({
                    "type": "risky_keyword",
                    "severity": "HIGH",
                    "keyword": keyword,
                    "description": f"Risky keyword '{keyword}' found in commit message",
                })

        return anomalies

    def _check_patterns(self, message: str) -> List[Dict[str, Any]]:
        """Check commit message for suspicious regex patterns."""
        anomalies = []

        for pattern in self.patterns:
            if re.search(pattern["regex"], message):
                anomalies.append({
                    "type": "suspicious_pattern",
                    "severity": pattern["severity"],
                    "pattern_name": pattern["name"],
                    "description": pattern["description"],
                })

        return anomalies

    def _check_sensitive_files(self, changed_files: List[str]) -> List[Dict[str, Any]]:
        """Check if sensitive files were modified."""
        anomalies = []

        sensitive_patterns = {
            r"\.env": ("Environment file modified", "HIGH"),
            r"(?:credentials|secrets|keys)\.\w+": ("Credentials file modified", "CRITICAL"),
            r"(?:auth|authentication|login)\.\w+": ("Authentication code modified", "MEDIUM"),
            r"docker-compose\.ya?ml": ("Docker config modified", "MEDIUM"),
            r"Dockerfile": ("Dockerfile modified", "MEDIUM"),
            r"\.github/workflows": ("CI/CD workflow modified", "HIGH"),
            r"(?:requirements|package|go\.mod|Cargo\.toml)": ("Dependency file modified", "MEDIUM"),
            r"(?:nginx|apache|server)\.conf": ("Server config modified", "HIGH"),
        }

        for filepath in changed_files:
            for pattern, (desc, severity) in sensitive_patterns.items():
                if re.search(pattern, filepath, re.IGNORECASE):
                    anomalies.append({
                        "type": "sensitive_file",
                        "severity": severity,
                        "file": filepath,
                        "description": desc,
                    })

        return anomalies

    def _check_diff_stats(self, stats: Dict[str, int]) -> List[Dict[str, Any]]:
        """Check for unusually large changes."""
        anomalies = []
        additions = stats.get("additions", 0)
        deletions = stats.get("deletions", 0)

        if additions > 1000:
            anomalies.append({
                "type": "large_addition",
                "severity": "MEDIUM",
                "description": f"Unusually large commit: {additions} lines added",
                "additions": additions,
            })

        if deletions > 500:
            anomalies.append({
                "type": "large_deletion",
                "severity": "MEDIUM",
                "description": f"Large deletion: {deletions} lines removed",
                "deletions": deletions,
            })

        return anomalies
