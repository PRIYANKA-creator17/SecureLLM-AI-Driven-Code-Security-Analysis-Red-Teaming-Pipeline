"""Real-time PR Security Agent for automated code review decisions.

Orchestrates the full security pipeline: code processing, static analysis,
dynamic analysis, dependency analysis, LLM review, anomaly detection,
and risk scoring to produce an approve/block decision.
"""

import logging
from typing import Dict, Any, Optional, List

from ..code_processor.redactor import SensitiveDataRedactor
from ..analyzers.static_analyzer import StaticAnalyzer
from ..analyzers.dynamic_analyzer import DynamicAnalyzer
from ..analyzers.dependency_analyzer import DependencyAnalyzer
from ..llm.provider import LLMProvider
from .risk_scorer import RiskScorer
from .anomaly_detector import AnomalyDetector

logger = logging.getLogger(__name__)


class PRSecurityAgent:
    """Automated PR security review agent.

    Runs the complete security pipeline on code changes and produces
    a structured approve/block decision with detailed reasoning.
    Designed for integration with GitHub Actions and CI/CD workflows.
    """

    def __init__(
        self,
        llm_provider: LLMProvider,
        config: Optional[Dict[str, Any]] = None,
    ):
        """Initialize the PR security agent.

        Args:
            llm_provider: The LLM provider instance for AI-powered analysis.
            config: Pipeline configuration dict.
        """
        config = config or {}

        self.llm = llm_provider
        self.redactor = SensitiveDataRedactor()
        self.static_analyzer = StaticAnalyzer(config.get("static_analysis", {}))
        self.dynamic_analyzer = DynamicAnalyzer()
        self.dependency_analyzer = DependencyAnalyzer()
        self.risk_scorer = RiskScorer(config.get("security", {}))
        self.anomaly_detector = AnomalyDetector(config.get("anomaly_detection", {}))

    def review_pr(
        self,
        code: str,
        filepath: str = "<unknown>",
        commit_message: str = "",
        changed_files: Optional[List[str]] = None,
        language: str = "python",
    ) -> Dict[str, Any]:
        """Perform a full security review of a PR.

        This is the main entry point that orchestrates all analysis stages:
        1. Sensitive data redaction
        2. Static analysis (Bandit, Radon, Pylint)
        3. Dynamic pattern analysis
        4. Dependency graph analysis
        5. LLM-powered code review
        6. Commit anomaly detection
        7. Aggregate risk scoring

        Args:
            code: The source code to review.
            filepath: File path for context.
            commit_message: The associated commit message.
            changed_files: List of files changed in the PR.
            language: Programming language of the code.

        Returns:
            Comprehensive review result with decision, score, and findings.
        """
        logger.info("Starting PR security review for: %s", filepath)
        results = {"filepath": filepath, "stages": {}}

        # Stage 1: Redaction scan (detect but don't modify for analysis)
        redaction_scan = self.redactor.scan_only(code)
        results["stages"]["redaction"] = {
            "secrets_found": len(redaction_scan),
            "findings": redaction_scan,
        }
        if redaction_scan:
            logger.warning("Found %d potential secrets in %s", len(redaction_scan), filepath)

        # Stage 2: Static analysis (only for Python files with filepath on disk)
        static_results = None
        try:
            import os
            if os.path.isfile(filepath) and filepath.endswith(".py"):
                static_results = self.static_analyzer.analyze(filepath)
                results["stages"]["static_analysis"] = static_results.get("summary", {})
        except Exception as e:
            logger.warning("Static analysis skipped: %s", e)
            results["stages"]["static_analysis"] = {"status": "skipped", "reason": str(e)}

        # Stage 3: Dynamic analysis
        dynamic_results = self.dynamic_analyzer.analyze(code, filepath)
        results["stages"]["dynamic_analysis"] = dynamic_results.get("summary", {})

        # Stage 4: Dependency analysis
        dependency_results = self.dependency_analyzer.analyze(code, filepath)
        results["stages"]["dependency_analysis"] = dependency_results.get("summary", {})

        # Stage 5: LLM code review
        llm_review = None
        try:
            llm_review = self.llm.review_code(
                code,
                context={"language": language, "filename": filepath},
            )
            results["stages"]["llm_review"] = {
                "risk_level": llm_review.get("risk_level", "UNKNOWN"),
                "summary": llm_review.get("summary", ""),
                "provider": llm_review.get("provider", "unknown"),
                "security_flaw_count": len(llm_review.get("security_flaws", [])),
            }
        except Exception as e:
            logger.warning("LLM review failed: %s", e)
            results["stages"]["llm_review"] = {"status": "failed", "reason": str(e)}

        # Stage 6: Commit anomaly detection
        anomaly_results = {}
        if commit_message:
            anomaly_results = self.anomaly_detector.analyze_commit(
                commit_message,
                changed_files=changed_files,
            )
            results["stages"]["anomaly_detection"] = {
                "anomaly_detected": anomaly_results.get("anomaly_detected", False),
                "anomaly_count": anomaly_results.get("anomaly_count", 0),
                "risk_level": anomaly_results.get("risk_level", "SAFE"),
            }

        # Stage 7: Aggregate risk scoring
        risk_result = self.risk_scorer.score(
            static_results=static_results,
            dynamic_results=dynamic_results,
            dependency_results=dependency_results,
            llm_review=llm_review,
            redaction_results={"redaction_count": len(redaction_scan)},
        )

        # Factor in anomaly detection
        if anomaly_results.get("anomaly_detected"):
            risk_result["total_score"] += 10
            if risk_result["total_score"] >= risk_result["risk_threshold"]:
                risk_result["passed"] = False
                risk_result["decision"] = "BLOCKED"

        results["risk_assessment"] = risk_result
        results["decision"] = risk_result["decision"]
        results["risk_score"] = risk_result["total_score"]
        results["risk_level"] = risk_result["risk_level"]

        logger.info(
            "PR review complete: %s (score=%d, decision=%s)",
            filepath, risk_result["total_score"], risk_result["decision"],
        )

        return results

    def generate_fix_suggestions(self, review_results: Dict) -> List[Dict[str, Any]]:
        """Generate fix suggestions for findings in a review.

        Args:
            review_results: Output from review_pr().

        Returns:
            List of fix suggestions with code patches.
        """
        suggestions = []

        # Get dynamic analysis findings
        for finding in review_results.get("stages", {}).get(
            "dynamic_analysis", {}
        ).get("findings", []):
            if finding.get("suggestion"):
                suggestions.append({
                    "finding": finding.get("description", ""),
                    "severity": finding.get("severity", "INFO"),
                    "suggestion": finding.get("suggestion"),
                    "line": finding.get("line", 0),
                })

        return suggestions
