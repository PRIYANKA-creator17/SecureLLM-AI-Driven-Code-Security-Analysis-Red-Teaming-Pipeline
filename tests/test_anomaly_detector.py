"""Tests for the anomaly detector module."""

import pytest
from src.security.anomaly_detector import AnomalyDetector


@pytest.fixture
def detector():
    return AnomalyDetector()


class TestCommitAnomalies:
    def test_clean_commit(self, detector):
        result = detector.analyze_commit("Refactored authentication module")
        assert result["anomaly_detected"] is False
        assert result["risk_level"] == "SAFE"

    def test_detects_backdoor_keyword(self, detector):
        result = detector.analyze_commit("Added backdoor for testing")
        assert result["anomaly_detected"] is True
        assert any(a["keyword"] == "backdoor" for a in result["anomalies"])

    def test_detects_hardcoded_keyword(self, detector):
        result = detector.analyze_commit("Fixed hardcoded API key issue")
        assert result["anomaly_detected"] is True

    def test_detects_bypass_keyword(self, detector):
        result = detector.analyze_commit("Bypass validation for now")
        assert result["anomaly_detected"] is True

    def test_detects_url_with_credentials(self, detector):
        result = detector.analyze_commit("Using https://admin:pass@server.com")
        assert result["anomaly_detected"] is True
        assert any(a["severity"] == "CRITICAL" for a in result["anomalies"])

    def test_detects_ip_address(self, detector):
        result = detector.analyze_commit("Deployed to 192.168.1.100")
        assert result["anomaly_detected"] is True

    def test_sensitive_file_detection(self, detector):
        result = detector.analyze_commit(
            "Updated config",
            changed_files=[".env", "src/auth.py"],
        )
        assert result["anomaly_detected"] is True
        file_anomalies = [a for a in result["anomalies"] if a["type"] == "sensitive_file"]
        assert len(file_anomalies) >= 1

    def test_large_diff_detection(self, detector):
        result = detector.analyze_commit(
            "Big refactor",
            diff_stats={"additions": 2000, "deletions": 50},
        )
        assert result["anomaly_detected"] is True
        assert any(a["type"] == "large_addition" for a in result["anomalies"])

    def test_multiple_anomalies(self, detector):
        result = detector.analyze_commit(
            "Bypass auth with secret backdoor",
        )
        assert result["anomaly_count"] >= 2
        assert result["risk_level"] in ("HIGH", "CRITICAL")
