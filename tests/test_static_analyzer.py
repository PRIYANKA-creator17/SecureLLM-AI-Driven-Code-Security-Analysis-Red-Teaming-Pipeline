"""Tests for the static analyzer module."""

import pytest
from src.analyzers.static_analyzer import StaticAnalyzer


@pytest.fixture
def analyzer():
    return StaticAnalyzer()


class TestStaticAnalyzer:
    def test_initialization(self, analyzer):
        assert isinstance(analyzer.available_tools, dict)
        assert "bandit" in analyzer.available_tools

    def test_analyze_returns_structure(self, analyzer, tmp_path):
        code = 'import os\nos.system("echo hello")\n'
        test_file = tmp_path / "test.py"
        test_file.write_text(code)

        result = analyzer.analyze(str(test_file))
        assert "findings" in result
        assert "summary" in result
        assert "tool_results" in result

    def test_summary_has_severity_counts(self, analyzer, tmp_path):
        code = "print('safe code')\n"
        test_file = tmp_path / "safe.py"
        test_file.write_text(code)

        result = analyzer.analyze(str(test_file))
        summary = result["summary"]
        assert "total_findings" in summary
        assert "by_severity" in summary

    def test_is_enabled_check(self, analyzer):
        assert analyzer._is_enabled("bandit") is True
        # With config that disables bandit
        analyzer2 = StaticAnalyzer({"tools": {"bandit": {"enabled": False}}})
        assert analyzer2._is_enabled("bandit") is False
