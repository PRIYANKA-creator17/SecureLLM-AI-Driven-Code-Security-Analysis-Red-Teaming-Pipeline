"""Dependency and import graph analysis using NetworkX.

Builds a knowledge graph of module dependencies, assigns risk scores
based on known dangerous modules, and detects risky dependency patterns.
"""

import ast
import re
import logging
from typing import Dict, Any, List, Optional, Set

logger = logging.getLogger(__name__)

try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False
    logger.warning("networkx not installed — dependency graph features disabled")


# Modules with elevated security risk
HIGH_RISK_MODULES = {
    "os": {"risk": 8, "reason": "System-level operations, command execution"},
    "sys": {"risk": 6, "reason": "System-level access and manipulation"},
    "subprocess": {"risk": 9, "reason": "External command execution"},
    "pickle": {"risk": 8, "reason": "Arbitrary code execution via deserialization"},
    "eval": {"risk": 10, "reason": "Arbitrary code execution"},
    "exec": {"risk": 10, "reason": "Arbitrary code execution"},
    "ctypes": {"risk": 7, "reason": "Low-level memory access"},
    "socket": {"risk": 6, "reason": "Network operations"},
    "http": {"risk": 5, "reason": "HTTP operations"},
    "urllib": {"risk": 5, "reason": "URL operations"},
    "requests": {"risk": 4, "reason": "HTTP client"},
    "sqlite3": {"risk": 5, "reason": "Database operations — SQL injection risk"},
    "shutil": {"risk": 5, "reason": "File system operations"},
    "tempfile": {"risk": 4, "reason": "Temporary file operations"},
    "xml": {"risk": 6, "reason": "XML parsing — XXE vulnerability risk"},
    "marshal": {"risk": 7, "reason": "Code serialization"},
    "importlib": {"risk": 6, "reason": "Dynamic imports"},
    "webbrowser": {"risk": 4, "reason": "Opens external URLs"},
}

SAFE_MODULES = {
    "json", "math", "datetime", "collections", "itertools", "functools",
    "dataclasses", "typing", "enum", "abc", "pathlib", "logging",
    "re", "string", "textwrap", "copy", "pprint",
}


class DependencyAnalyzer:
    """Analyzes code dependencies and builds risk-aware dependency graphs.

    Features:
    - Extracts imports from Python source using AST
    - Builds a NetworkX dependency graph with risk attributes
    - Identifies high-risk dependency chains
    - Detects unusual import patterns
    """

    def __init__(self, high_risk_modules: Optional[Dict] = None):
        """Initialize the dependency analyzer.

        Args:
            high_risk_modules: Optional custom high-risk module map.
        """
        self.risk_map = high_risk_modules or HIGH_RISK_MODULES

    def analyze(self, source: str, filepath: str = "<unknown>") -> Dict[str, Any]:
        """Analyze dependencies in source code.

        Args:
            source: Python source code string.
            filepath: File path for context.

        Returns:
            Dict with imports, risk analysis, and dependency graph info.
        """
        imports = self._extract_imports(source)
        risk_analysis = self._assess_risk(imports)
        graph_data = self._build_graph(imports, filepath) if HAS_NETWORKX else {}

        return {
            "filepath": filepath,
            "imports": imports,
            "risk_analysis": risk_analysis,
            "graph": graph_data,
            "summary": {
                "total_imports": len(imports),
                "high_risk_count": risk_analysis["high_risk_count"],
                "total_risk_score": risk_analysis["total_risk_score"],
                "risk_level": risk_analysis["risk_level"],
            },
        }

    def _extract_imports(self, source: str) -> List[Dict[str, Any]]:
        """Extract all imports from Python source code using AST."""
        imports = []

        try:
            tree = ast.parse(source)
        except SyntaxError:
            # Fallback to regex for non-Python or invalid files
            return self._extract_imports_regex(source)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    module = alias.name.split(".")[0]
                    imports.append({
                        "module": alias.name,
                        "root_module": module,
                        "alias": alias.asname,
                        "line": node.lineno,
                        "type": "import",
                    })

            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    module = node.module.split(".")[0]
                    names = [a.name for a in node.names]
                    imports.append({
                        "module": node.module,
                        "root_module": module,
                        "names": names,
                        "line": node.lineno,
                        "type": "from_import",
                    })

        return imports

    def _extract_imports_regex(self, source: str) -> List[Dict[str, Any]]:
        """Fallback: extract imports using regex for non-Python files."""
        imports = []
        lines = source.splitlines()

        import_pattern = re.compile(r"^\s*import\s+([\w.]+)")
        from_pattern = re.compile(r"^\s*from\s+([\w.]+)\s+import")

        for i, line in enumerate(lines, 1):
            match = import_pattern.match(line)
            if match:
                module = match.group(1).split(".")[0]
                imports.append({
                    "module": match.group(1),
                    "root_module": module,
                    "line": i,
                    "type": "import",
                })
            match = from_pattern.match(line)
            if match:
                module = match.group(1).split(".")[0]
                imports.append({
                    "module": match.group(1),
                    "root_module": module,
                    "line": i,
                    "type": "from_import",
                })

        return imports

    def _assess_risk(self, imports: List[Dict]) -> Dict[str, Any]:
        """Assess security risk of imported modules."""
        high_risk = []
        safe = []
        unknown = []
        total_score = 0

        seen_modules: Set[str] = set()
        for imp in imports:
            root = imp["root_module"]
            if root in seen_modules:
                continue
            seen_modules.add(root)

            if root in self.risk_map:
                info = self.risk_map[root]
                score = info["risk"]
                total_score += score
                high_risk.append({
                    "module": root,
                    "risk_score": score,
                    "reason": info["reason"],
                    "line": imp["line"],
                })
            elif root in SAFE_MODULES:
                safe.append(root)
            else:
                unknown.append(root)

        # Determine overall risk level
        if total_score >= 25:
            risk_level = "CRITICAL"
        elif total_score >= 15:
            risk_level = "HIGH"
        elif total_score >= 8:
            risk_level = "MEDIUM"
        elif total_score > 0:
            risk_level = "LOW"
        else:
            risk_level = "SAFE"

        return {
            "high_risk_imports": sorted(high_risk, key=lambda x: -x["risk_score"]),
            "safe_imports": sorted(safe),
            "unknown_imports": sorted(unknown),
            "high_risk_count": len(high_risk),
            "total_risk_score": total_score,
            "risk_level": risk_level,
        }

    def _build_graph(self, imports: List[Dict], filepath: str) -> Dict[str, Any]:
        """Build a NetworkX dependency graph with risk attributes."""
        if not HAS_NETWORKX:
            return {"error": "networkx not available"}

        G = nx.DiGraph()

        # Add the source file as central node
        file_node = filepath.split("/")[-1] if "/" in filepath else filepath
        G.add_node(file_node, type="source", risk=0)

        seen_modules: Set[str] = set()
        for imp in imports:
            root = imp["root_module"]
            if root in seen_modules:
                continue
            seen_modules.add(root)

            risk_info = self.risk_map.get(root, {})
            risk_score = risk_info.get("risk", 0)
            risk_reason = risk_info.get("reason", "")

            G.add_node(root, type="dependency", risk=risk_score, reason=risk_reason)
            G.add_edge(file_node, root)

        # Connect related dependencies
        risky_nodes = [n for n, d in G.nodes(data=True) if d.get("risk", 0) >= 5]
        for i in range(len(risky_nodes)):
            for j in range(i + 1, len(risky_nodes)):
                G.add_edge(risky_nodes[i], risky_nodes[j], relation="co-dependency")

        return {
            "nodes": [
                {"id": n, **d} for n, d in G.nodes(data=True)
            ],
            "edges": [
                {"source": u, "target": v, **d} for u, v, d in G.edges(data=True)
            ],
            "node_count": G.number_of_nodes(),
            "edge_count": G.number_of_edges(),
            "density": round(nx.density(G), 4) if G.number_of_nodes() > 1 else 0,
        }
