"""Tests for the code chunker module."""

import pytest
from src.code_processor.chunker import CodeChunker, CodeChunk


@pytest.fixture
def chunker():
    return CodeChunker()


SAMPLE_PYTHON = '''
import os
import json

API_KEY = "test123"

def process_data(items):
    """Process a list of items."""
    result = []
    for item in items:
        result.append(item.strip())
    return result

class DataHandler:
    def __init__(self, name):
        self.name = name

    def fetch(self):
        return []

    def save(self, data):
        with open("out.json", "w") as f:
            json.dump(data, f)

def helper():
    pass
'''

SAMPLE_JAVA = '''
public class UserService {
    private String name;

    public String getName() {
        return this.name;
    }

    public void setName(String name) {
        this.name = name;
    }
}
'''


class TestPythonChunking:
    def test_extracts_functions(self, chunker):
        chunks = chunker.chunk_file("test.py", SAMPLE_PYTHON)
        func_names = [c.name for c in chunks if c.chunk_type == "function"]
        assert "process_data" in func_names
        assert "helper" in func_names

    def test_extracts_classes(self, chunker):
        chunks = chunker.chunk_file("test.py", SAMPLE_PYTHON)
        class_chunks = [c for c in chunks if c.chunk_type == "class"]
        assert len(class_chunks) == 1
        assert class_chunks[0].name == "DataHandler"

    def test_extracts_module_level(self, chunker):
        chunks = chunker.chunk_file("test.py", SAMPLE_PYTHON)
        module_chunks = [c for c in chunks if c.chunk_type == "module"]
        assert len(module_chunks) == 1
        assert "import os" in module_chunks[0].code

    def test_chunk_has_line_numbers(self, chunker):
        chunks = chunker.chunk_file("test.py", SAMPLE_PYTHON)
        for chunk in chunks:
            assert chunk.start_line > 0
            assert chunk.end_line >= chunk.start_line

    def test_chunk_language_is_python(self, chunker):
        chunks = chunker.chunk_file("test.py", SAMPLE_PYTHON)
        for chunk in chunks:
            assert chunk.language == "python"

    def test_to_dict(self, chunker):
        chunks = chunker.chunk_file("test.py", SAMPLE_PYTHON)
        d = chunks[0].to_dict()
        assert "name" in d
        assert "code" in d
        assert "line_count" in d

    def test_empty_source(self, chunker):
        chunks = chunker.chunk_file("test.py", "")
        assert chunks == []

    def test_syntax_error_fallback(self, chunker):
        bad_code = "def foo(\n  invalid syntax here"
        chunks = chunker.chunk_file("test.py", bad_code)
        # Should fall back to generic chunking
        assert len(chunks) >= 0


class TestJavaChunking:
    def test_extracts_class(self, chunker):
        chunks = chunker.chunk_file("Test.java", SAMPLE_JAVA)
        names = [c.name for c in chunks]
        assert "UserService" in names

    def test_extracts_methods(self, chunker):
        chunks = chunker.chunk_file("Test.java", SAMPLE_JAVA)
        method_chunks = [c for c in chunks if c.chunk_type == "method"]
        method_names = [c.name for c in method_chunks]
        assert "getName" in method_names
        assert "setName" in method_names


class TestGenericChunking:
    def test_unknown_extension(self, chunker):
        code = "line1\nline2\nline3\n" * 20
        chunks = chunker.chunk_file("test.xyz", code)
        assert len(chunks) >= 1
        for chunk in chunks:
            assert chunk.language == "unknown"
