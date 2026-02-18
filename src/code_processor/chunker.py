"""Code chunking: splits source files into analyzable segments.

Uses AST parsing for Python files and regex-based splitting for other languages.
Each chunk represents a logical unit (function, class, method) for focused analysis.
"""

import ast
import re
import logging
from dataclasses import dataclass, field
from typing import List, Optional

logger = logging.getLogger(__name__)


@dataclass
class CodeChunk:
    """Represents a logical chunk of source code.

    Attributes:
        name: Name of the code unit (function/class name or 'module-level').
        chunk_type: Type of code unit (function, class, method, module).
        code: The actual source code text.
        start_line: Starting line number in the original file.
        end_line: Ending line number in the original file.
        language: Programming language of the chunk.
        metadata: Additional metadata (decorators, docstring, etc.).
    """
    name: str
    chunk_type: str
    code: str
    start_line: int
    end_line: int
    language: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "name": self.name,
            "chunk_type": self.chunk_type,
            "code": self.code,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "language": self.language,
            "metadata": self.metadata,
            "line_count": self.end_line - self.start_line + 1,
        }


class CodeChunker:
    """Splits source code files into logical, analyzable chunks.

    Supports:
    - Python: AST-based parsing (functions, classes, methods)
    - Java: Regex-based class/method extraction
    - JavaScript/TypeScript: Regex-based function extraction
    - Go: Regex-based func extraction
    """

    LANGUAGE_MAP = {
        ".py": "python",
        ".java": "java",
        ".js": "javascript",
        ".ts": "typescript",
        ".go": "go",
    }

    def chunk_file(self, filepath: str, source: Optional[str] = None) -> List[CodeChunk]:
        """Chunk a source file into logical code units.

        Args:
            filepath: Path to the source file (used to detect language).
            source: Optional source code string. If not provided, reads from filepath.

        Returns:
            List of CodeChunk objects.
        """
        ext = "." + filepath.rsplit(".", 1)[-1].lower() if "." in filepath else ""
        language = self.LANGUAGE_MAP.get(ext, "unknown")

        if source is None:
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    source = f.read()
            except (FileNotFoundError, UnicodeDecodeError) as e:
                logger.error("Failed to read %s: %s", filepath, e)
                return []

        if not source.strip():
            return []

        dispatch = {
            "python": self._chunk_python,
            "java": self._chunk_java,
            "javascript": self._chunk_javascript,
            "typescript": self._chunk_javascript,
            "go": self._chunk_go,
        }

        chunker_fn = dispatch.get(language, self._chunk_generic)
        chunks = chunker_fn(source, language)

        logger.info("Chunked %s into %d segments (%s)", filepath, len(chunks), language)
        return chunks

    def _chunk_python(self, source: str, language: str) -> List[CodeChunk]:
        """Parse Python source using AST for accurate function/class extraction."""
        chunks = []
        lines = source.splitlines()

        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            logger.warning("AST parse failed, falling back to generic chunking: %s", e)
            return self._chunk_generic(source, language)

        for node in ast.iter_child_nodes(tree):
            if isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef):
                end_line = getattr(node, "end_lineno", node.lineno)
                code = "\n".join(lines[node.lineno - 1:end_line])
                metadata = {
                    "decorators": [
                        ast.dump(d) for d in node.decorator_list
                    ] if node.decorator_list else [],
                    "args": [arg.arg for arg in node.args.args],
                    "is_async": isinstance(node, ast.AsyncFunctionDef),
                }
                # Extract docstring
                if (node.body and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and isinstance(node.body[0].value.value, str)):
                    metadata["docstring"] = node.body[0].value.value

                chunks.append(CodeChunk(
                    name=node.name,
                    chunk_type="async_function" if metadata["is_async"] else "function",
                    code=code,
                    start_line=node.lineno,
                    end_line=end_line,
                    language=language,
                    metadata=metadata,
                ))

            elif isinstance(node, ast.ClassDef):
                end_line = getattr(node, "end_lineno", node.lineno)
                code = "\n".join(lines[node.lineno - 1:end_line])
                methods = []
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        methods.append(item.name)

                metadata = {
                    "bases": [ast.dump(b) for b in node.bases] if node.bases else [],
                    "methods": methods,
                    "method_count": len(methods),
                }

                chunks.append(CodeChunk(
                    name=node.name,
                    chunk_type="class",
                    code=code,
                    start_line=node.lineno,
                    end_line=end_line,
                    language=language,
                    metadata=metadata,
                ))

        # Capture module-level code (imports, globals, etc.)
        top_level_lines = set()
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                end = getattr(node, "end_lineno", node.lineno)
                for ln in range(node.lineno, end + 1):
                    top_level_lines.add(ln)

        module_lines = []
        for i, line in enumerate(lines, 1):
            if i not in top_level_lines and line.strip():
                module_lines.append((i, line))

        if module_lines:
            code = "\n".join(line for _, line in module_lines)
            chunks.insert(0, CodeChunk(
                name="module-level",
                chunk_type="module",
                code=code,
                start_line=module_lines[0][0],
                end_line=module_lines[-1][0],
                language=language,
                metadata={"type": "top-level code, imports, and globals"},
            ))

        return chunks

    def _chunk_java(self, source: str, language: str) -> List[CodeChunk]:
        """Extract Java classes and methods using regex patterns."""
        chunks = []
        lines = source.splitlines()

        # Match class declarations
        class_pattern = re.compile(
            r"(?:public|private|protected)?\s*(?:static\s+)?(?:abstract\s+)?"
            r"class\s+(\w+)"
        )
        # Match method declarations
        method_pattern = re.compile(
            r"(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+(\w+)\s*\("
        )

        for match in class_pattern.finditer(source):
            line_num = source[:match.start()].count("\n") + 1
            # Find the matching closing brace
            brace_count = 0
            end_line = line_num
            started = False
            for i, line in enumerate(lines[line_num - 1:], line_num):
                brace_count += line.count("{") - line.count("}")
                if "{" in line:
                    started = True
                if started and brace_count <= 0:
                    end_line = i
                    break

            code = "\n".join(lines[line_num - 1:end_line])
            chunks.append(CodeChunk(
                name=match.group(1),
                chunk_type="class",
                code=code,
                start_line=line_num,
                end_line=end_line,
                language=language,
            ))

        for match in method_pattern.finditer(source):
            line_num = source[:match.start()].count("\n") + 1
            brace_count = 0
            end_line = line_num
            started = False
            for i, line in enumerate(lines[line_num - 1:], line_num):
                brace_count += line.count("{") - line.count("}")
                if "{" in line:
                    started = True
                if started and brace_count <= 0:
                    end_line = i
                    break

            code = "\n".join(lines[line_num - 1:end_line])
            chunks.append(CodeChunk(
                name=match.group(1),
                chunk_type="method",
                code=code,
                start_line=line_num,
                end_line=end_line,
                language=language,
            ))

        return chunks if chunks else self._chunk_generic(source, language)

    def _chunk_javascript(self, source: str, language: str) -> List[CodeChunk]:
        """Extract JavaScript/TypeScript functions using regex patterns."""
        chunks = []
        lines = source.splitlines()

        patterns = [
            (re.compile(r"(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\("), "function"),
            (re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\("), "arrow_function"),
            (re.compile(r"class\s+(\w+)"), "class"),
        ]

        for pattern, chunk_type in patterns:
            for match in pattern.finditer(source):
                line_num = source[:match.start()].count("\n") + 1
                brace_count = 0
                end_line = line_num
                started = False
                for i, line in enumerate(lines[line_num - 1:], line_num):
                    brace_count += line.count("{") - line.count("}")
                    if "{" in line:
                        started = True
                    if started and brace_count <= 0:
                        end_line = i
                        break

                code = "\n".join(lines[line_num - 1:end_line])
                chunks.append(CodeChunk(
                    name=match.group(1),
                    chunk_type=chunk_type,
                    code=code,
                    start_line=line_num,
                    end_line=end_line,
                    language=language,
                ))

        return chunks if chunks else self._chunk_generic(source, language)

    def _chunk_go(self, source: str, language: str) -> List[CodeChunk]:
        """Extract Go functions and structs using regex patterns."""
        chunks = []
        lines = source.splitlines()

        func_pattern = re.compile(r"func\s+(?:\(\w+\s+\*?\w+\)\s+)?(\w+)\s*\(")
        for match in func_pattern.finditer(source):
            line_num = source[:match.start()].count("\n") + 1
            brace_count = 0
            end_line = line_num
            started = False
            for i, line in enumerate(lines[line_num - 1:], line_num):
                brace_count += line.count("{") - line.count("}")
                if "{" in line:
                    started = True
                if started and brace_count <= 0:
                    end_line = i
                    break

            code = "\n".join(lines[line_num - 1:end_line])
            chunks.append(CodeChunk(
                name=match.group(1),
                chunk_type="function",
                code=code,
                start_line=line_num,
                end_line=end_line,
                language=language,
            ))

        return chunks if chunks else self._chunk_generic(source, language)

    def _chunk_generic(self, source: str, language: str) -> List[CodeChunk]:
        """Fallback: split source into fixed-size chunks."""
        chunks = []
        lines = source.splitlines()
        chunk_size = 50  # lines per chunk

        for i in range(0, len(lines), chunk_size):
            segment = lines[i:i + chunk_size]
            code = "\n".join(segment)
            if code.strip():
                chunks.append(CodeChunk(
                    name=f"block_{i // chunk_size + 1}",
                    chunk_type="block",
                    code=code,
                    start_line=i + 1,
                    end_line=min(i + chunk_size, len(lines)),
                    language=language,
                ))

        return chunks
