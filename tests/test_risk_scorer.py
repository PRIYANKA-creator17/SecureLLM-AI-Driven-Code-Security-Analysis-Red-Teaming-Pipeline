"""Tests for the risk scorer module."""

import pytest
from src.security.risk_scorer import RiskScorer


@pytest.fixture
def scorer():
    return RiskScorer({"risk_threshold": 15})


class TestRiskScoring:
    def test_empty_input_passes(self, scorer):
        result = scorer.score()
        assert result["passed"] is True
        assert result["total_score"] == 0
        assert result["decision"] == "APPROVED"

    def test_critical_findings_block(self, scorer):
        dynamic = {
            "findings": [
                {"severity": "CRITICAL", "description": "OS command injection"},
                {"severity": "HIGH", "description": "Eval injection"},
            ],
        }
        result = scorer.score(dynamic_results=dynamic)
        assert result["passed"] is False
        assert result["decision"] == "BLOCKED"
        assert result["total_score"] >= 25

    def test_low_severity_passes(self, scorer):
        dynamic = {
            "findings": [
                {"severity": "LOW", "description": "Wildcard import"},
            ],
        }
        result = scorer.score(dynamic_results=dynamic)
        assert result["passed"] is True
        assert result["decision"] == "APPROVED"

    def test_secrets_add_critical_weight(self, scorer):
        result = scorer.score(
            redaction_results={"redaction_count": 2},
        )
        # 2 secrets * 15 (CRITICAL weight) = 30
        assert result["total_score"] >= 30
        assert result["decision"] == "BLOCKED"

    def test_risk_level_classification(self, scorer):
        result = scorer.score()
        assert result["risk_level"] == "SAFE"

        dynamic = {
            "findings": [{"severity": "CRITICAL"}] * 4,
        }
        result = scorer.score(dynamic_results=dynamic)
        assert result["risk_level"] in ("CRITICAL", "HIGH")

    def test_llm_review_contributes_score(self, scorer):
        llm = {
            "risk_level": "HIGH",
            "security_flaws": ["flaw1", "flaw2"],
        }
        result = scorer.score(llm_review=llm)
        assert result["total_score"] > 0
        assert result["breakdown"]["llm_review"]["score"] > 0

    def test_top_findings_sorted_by_severity(self, scorer):
        dynamic = {
            "findings": [
                {"severity": "LOW", "message": "minor"},
                {"severity": "CRITICAL", "message": "severe"},
                {"severity": "MEDIUM", "message": "moderate"},
            ],
        }
        result = scorer.score(dynamic_results=dynamic)
        top = result["top_findings"]
        assert top[0]["severity"] == "CRITICAL"

    def test_custom_threshold(self):
        scorer = RiskScorer({"risk_threshold": 100})
        dynamic = {
            "findings": [
                {"severity": "HIGH"},
                {"severity": "HIGH"},
            ],
        }
        result = scorer.score(dynamic_results=dynamic)
        assert result["passed"] is True  # 20 < 100

    def test_format_decision(self, scorer):
        result = scorer.score()
        text = scorer.format_decision(result)
        assert "APPROVED" in text
        assert "Risk Score" in text
