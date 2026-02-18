"""Tests for the sensitive data redactor module."""

import pytest
from src.code_processor.redactor import SensitiveDataRedactor


@pytest.fixture
def redactor():
    return SensitiveDataRedactor()


class TestRedaction:
    def test_redacts_api_key(self, redactor):
        code = 'API_KEY = "sk-abc123def456ghi789"'
        result = redactor.redact(code)
        assert "sk-abc123def456ghi789" not in result.redacted_text
        assert result.redaction_count >= 1

    def test_redacts_password(self, redactor):
        code = 'password = "supersecret123"'
        result = redactor.redact(code)
        assert "supersecret123" not in result.redacted_text
        assert result.redaction_count >= 1

    def test_redacts_aws_key(self, redactor):
        code = 'key = "AKIAIOSFODNN7EXAMPLE"'
        result = redactor.redact(code)
        assert "AKIAIOSFODNN7EXAMPLE" not in result.redacted_text

    def test_redacts_jwt(self, redactor):
        code = 'token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456"'
        result = redactor.redact(code)
        assert result.redaction_count >= 1

    def test_redacts_github_token(self, redactor):
        code = 'token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"'
        result = redactor.redact(code)
        assert "ghp_" not in result.redacted_text

    def test_redacts_connection_string(self, redactor):
        code = 'db = "mongodb://user:pass@host:27017/db"'
        result = redactor.redact(code)
        assert "mongodb://" not in result.redacted_text

    def test_no_false_positives_on_normal_code(self, redactor):
        code = '''
def hello():
    print("Hello, world!")
    x = 42
    return x
'''
        result = redactor.redact(code)
        assert result.redaction_count == 0

    def test_scan_only_does_not_modify(self, redactor):
        code = 'API_KEY = "test1234567890"'
        findings = redactor.scan_only(code)
        assert len(findings) >= 1
        # Original code is not modified
        assert "test1234567890" in code

    def test_has_secrets(self, redactor):
        assert redactor.has_secrets('password = "hunter2"')
        assert not redactor.has_secrets('print("hello")')

    def test_findings_have_line_numbers(self, redactor):
        code = 'line1\nAPI_KEY = "secretkey12345"\nline3'
        result = redactor.redact(code)
        assert result.findings[0]["line"] == 2

    def test_custom_patterns(self):
        custom = [{
            "name": "custom_token",
            "regex": r"CUSTOM_\w{10,}",
            "replacement": "REDACTED_CUSTOM",
            "severity": "HIGH",
        }]
        redactor = SensitiveDataRedactor(custom_patterns=custom)
        code = "token = CUSTOM_ABCDEFGHIJKLMN"
        result = redactor.redact(code)
        assert "CUSTOM_ABCDEFGHIJKLMN" not in result.redacted_text
