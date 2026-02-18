"""Integration tests for the full security pipeline."""

import pytest
from pathlib import Path
from src.pipeline import SecurityPipeline
from src.config import PipelineConfig


VULNERABLE_CODE = '''
import os
import pickle

API_KEY = "sk-test-key-1234567890"
password = "admin123"

def dangerous_function():
    eval("print('hello')")
    os.system("rm -rf /tmp/test")

def load_data(filepath):
    with open(filepath, "rb") as f:
        return pickle.loads(f.read())

class UserManager:
    def __init__(self):
        self.db_url = "postgres://admin:secret@localhost/db"

    def delete_user(self, user_id):
        query = "DELETE FROM users WHERE id = %s" % user_id
        return query
'''


@pytest.fixture
def pipeline():
    config = PipelineConfig()
    config._set_nested(("llm", "provider"), "mock")
    return SecurityPipeline(config)


@pytest.fixture
def vulnerable_file(tmp_path):
    f = tmp_path / "vulnerable.py"
    f.write_text(VULNERABLE_CODE)
    return f


class TestPipelineIntegration:
    def test_analyze_vulnerable_file(self, pipeline, vulnerable_file):
        result = pipeline.analyze_file(str(vulnerable_file))
        assert result["status"] == "completed"
        assert result["language"] == "python"
        assert len(result["all_findings"]) > 0

    def test_detects_secrets(self, pipeline, vulnerable_file):
        result = pipeline.analyze_file(str(vulnerable_file))
        redaction = result["stages"]["redaction"]
        assert redaction["secrets_found"] > 0

    def test_dynamic_analysis_findings(self, pipeline, vulnerable_file):
        result = pipeline.analyze_file(str(vulnerable_file))
        dynamic = result["stages"]["dynamic_analysis"]
        assert dynamic["total_findings"] > 0

    def test_risk_assessment_blocks(self, pipeline, vulnerable_file):
        result = pipeline.analyze_file(str(vulnerable_file))
        ra = result["risk_assessment"]
        assert ra["total_score"] > 0
        # This code is so bad it should be blocked
        assert ra["decision"] == "BLOCKED"

    def test_llm_review_runs(self, pipeline, vulnerable_file):
        result = pipeline.analyze_file(str(vulnerable_file))
        llm = result["stages"]["llm_review"]
        assert llm["provider"] == "mock"

    def test_analyze_directory(self, pipeline, tmp_path):
        (tmp_path / "a.py").write_text("print('hello')\n")
        (tmp_path / "b.py").write_text("import os\nos.system('ls')\n")
        result = pipeline.analyze_directory(str(tmp_path))
        assert result["status"] == "completed"
        assert len(result["files_analyzed"]) == 2

    def test_analyze_safe_file(self, pipeline, tmp_path):
        safe = tmp_path / "safe.py"
        safe.write_text('def add(a, b):\n    return a + b\n')
        result = pipeline.analyze_file(str(safe))
        assert result["status"] == "completed"
        ra = result["risk_assessment"]
        assert ra["decision"] == "APPROVED"

    def test_invalid_file_skipped(self, pipeline):
        result = pipeline.analyze_file("/nonexistent/file.py")
        assert result["status"] == "skipped"

    def test_analyze_and_report(self, pipeline, vulnerable_file, tmp_path):
        pipeline.report_generator.output_dir = tmp_path
        result = pipeline.analyze_and_report(str(vulnerable_file), "both")
        assert "report_paths" in result
        assert "json" in result["report_paths"]
        assert "html" in result["report_paths"]
        assert Path(result["report_paths"]["html"]).exists()
        assert Path(result["report_paths"]["json"]).exists()
