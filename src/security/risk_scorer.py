"""Risk scoring engine for security assessment.

Aggregates findings from static analysis, dynamic analysis, dependency
analysis, and LLM reviews into a single weighted risk score with
severity classification.
"""

import logging
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

DEFAULT_SEVERITY_WEIGHTS = {
    "CRITICAL": 15,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 1,
}


class RiskScorer:
    """Computes aggregate risk scores from multiple analysis sources.

    Combines findings from static analysis, dynamic analysis, dependency
    analysis, and LLM reviews using configurable severity weights.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the risk scorer.

        Args:
            config: Security config section with severity_weights and risk_threshold.
        """
        config = config or {}
        self.severity_weights = config.get("severity_weights", DEFAULT_SEVERITY_WEIGHTS)
        self.risk_threshold = config.get("risk_threshold", 15)

    def score(
        self,
        static_results: Optional[Dict] = None,
        dynamic_results: Optional[Dict] = None,
        dependency_results: Optional[Dict] = None,
        llm_review: Optional[Dict] = None,
        redaction_results: Optional[Dict] = None,
    ) -> Dict[str, Any]:
        """Compute the aggregate risk score.

        Args:
            static_results: Output from StaticAnalyzer.analyze()
            dynamic_results: Output from DynamicAnalyzer.analyze()
            dependency_results: Output from DependencyAnalyzer.analyze()
            llm_review: Output from LLMProvider.review_code()
            redaction_results: Output from SensitiveDataRedactor.redact()

        Returns:
            Dict with total score, breakdown by source, pass/fail, and details.
        """
        breakdown = {}
        total_score = 0
        all_findings = []

        # Static analysis findings
        if static_results:
            static_score, static_findings = self._score_findings(
                static_results.get("findings", []),
                source="static_analysis",
            )
            breakdown["static_analysis"] = {
                "score": static_score,
                "finding_count": len(static_findings),
            }
            total_score += static_score
            all_findings.extend(static_findings)

        # Dynamic analysis findings
        if dynamic_results:
            dynamic_score, dynamic_findings = self._score_findings(
                dynamic_results.get("findings", []),
                source="dynamic_analysis",
            )
            breakdown["dynamic_analysis"] = {
                "score": dynamic_score,
                "finding_count": len(dynamic_findings),
            }
            total_score += dynamic_score
            all_findings.extend(dynamic_findings)

        # Dependency risk
        if dependency_results:
            dep_score = dependency_results.get("summary", {}).get("total_risk_score", 0)
            dep_level = dependency_results.get("summary", {}).get("risk_level", "SAFE")
            breakdown["dependency_analysis"] = {
                "score": dep_score,
                "risk_level": dep_level,
            }
            total_score += dep_score

        # LLM review risk
        if llm_review:
            llm_score = self._score_llm_review(llm_review)
            breakdown["llm_review"] = {
                "score": llm_score,
                "risk_level": llm_review.get("risk_level", "LOW"),
            }
            total_score += llm_score

        # Redaction findings (secrets in code)
        if redaction_results:
            redaction_count = redaction_results.get("redaction_count", 0)
            redaction_score = redaction_count * self.severity_weights.get("CRITICAL", 15)
            breakdown["secrets_detected"] = {
                "score": redaction_score,
                "count": redaction_count,
            }
            total_score += redaction_score

        # Determine pass/fail
        passed = total_score < self.risk_threshold
        risk_level = self._classify_risk(total_score)

        return {
            "total_score": total_score,
            "risk_threshold": self.risk_threshold,
            "passed": passed,
            "risk_level": risk_level,
            "decision": "APPROVED" if passed else "BLOCKED",
            "breakdown": breakdown,
            "finding_count": len(all_findings),
            "top_findings": sorted(
                all_findings,
                key=lambda f: self.severity_weights.get(f.get("severity", "INFO"), 0),
                reverse=True,
            )[:10],
        }

    def _score_findings(
        self, findings: List[Dict], source: str
    ) -> tuple:
        """Score a list of findings by severity.

        Returns:
            (score, annotated_findings) tuple.
        """
        score = 0
        annotated = []

        for finding in findings:
            severity = finding.get("severity", "INFO")
            weight = self.severity_weights.get(severity, 1)
            score += weight
            annotated.append({
                **finding,
                "source": source,
                "weight": weight,
            })

        return score, annotated

    def _score_llm_review(self, review: Dict) -> int:
        """Score an LLM review result."""
        risk_level = review.get("risk_level", "LOW").upper()

        risk_scores = {
            "CRITICAL": 20,
            "HIGH": 12,
            "MEDIUM": 6,
            "LOW": 2,
        }

        base_score = risk_scores.get(risk_level, 0)

        # Add score for each security flaw found
        flaws = review.get("security_flaws", [])
        base_score += len(flaws) * 3

        return base_score

    def _classify_risk(self, score: int) -> str:
        """Classify the overall risk level based on total score."""
        if score >= 50:
            return "CRITICAL"
        elif score >= 30:
            return "HIGH"
        elif score >= 15:
            return "MEDIUM"
        elif score >= 5:
            return "LOW"
        else:
            return "SAFE"

    def format_decision(self, result: Dict) -> str:
        """Format the risk score result as a human-readable string."""
        lines = [
            f"{'=' * 60}",
            f"  SECURITY RISK ASSESSMENT",
            f"{'=' * 60}",
            f"  Decision:    {result['decision']}",
            f"  Risk Level:  {result['risk_level']}",
            f"  Risk Score:  {result['total_score']} / {result['risk_threshold']} (threshold)",
            f"  Findings:    {result['finding_count']} total",
            f"{'=' * 60}",
        ]

        if result["breakdown"]:
            lines.append("  Breakdown:")
            for source, info in result["breakdown"].items():
                lines.append(f"    - {source}: score={info.get('score', 0)}")

        if result["top_findings"]:
            lines.append(f"\n  Top Findings:")
            for i, f in enumerate(result["top_findings"][:5], 1):
                severity = f.get("severity", "INFO")
                msg = f.get("message", f.get("description", ""))[:80]
                lines.append(f"    {i}. [{severity}] {msg}")

        lines.append(f"{'=' * 60}")
        return "\n".join(lines)
