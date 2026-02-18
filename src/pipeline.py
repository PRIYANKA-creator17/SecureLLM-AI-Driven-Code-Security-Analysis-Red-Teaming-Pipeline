"""Main pipeline orchestrator for the AI-Powered Security Pipeline.

Connects all modules: file processing, code chunking, static analysis,
dynamic analysis, dependency analysis, LLM review, risk scoring,
and report generation into a single end-to-end workflow.
"""

import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional

from .config import PipelineConfig
from .code_processor.file_handler import FileHandler
from .code_processor.chunker import CodeChunker
from .code_processor.redactor import SensitiveDataRedactor
from .analyzers.static_analyzer import StaticAnalyzer
from .analyzers.dynamic_analyzer import DynamicAnalyzer
from .analyzers.dependency_analyzer import DependencyAnalyzer
from .llm.provider import get_provider, LLMProvider
from .security.risk_scorer import RiskScorer
from .security.anomaly_detector import AnomalyDetector
from .reporting.report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class SecurityPipeline:
    """End-to-end security analysis pipeline.

    Orchestrates all analysis stages and produces a unified report.

    Stages:
        1. File discovery and validation
        2. Code chunking (AST-based for Python)
        3. Sensitive data scanning
        4. Static analysis (Bandit, Radon, Pylint)
        5. Dynamic pattern analysis
        6. Dependency graph analysis
        7. LLM-powered code review
        8. Aggregate risk scoring
        9. Report generation (HTML + JSON)
    """

    def __init__(self, config: Optional[PipelineConfig] = None):
        """Initialize the pipeline with all components.

        Args:
            config: Pipeline configuration. Uses defaults if not provided.
        """
        self.config = config or PipelineConfig()

        # Initialize components
        self.file_handler = FileHandler(
            supported_extensions=set(
                self.config.get("file_processing.supported_extensions",
                                [".py", ".java", ".js", ".ts", ".go"])
            ),
        )
        self.chunker = CodeChunker()
        self.redactor = SensitiveDataRedactor()
        self.static_analyzer = StaticAnalyzer(
            self.config.get_section("static_analysis")
        )
        self.dynamic_analyzer = DynamicAnalyzer()
        self.dependency_analyzer = DependencyAnalyzer()
        self.risk_scorer = RiskScorer(
            self.config.get_section("security")
        )
        self.anomaly_detector = AnomalyDetector(
            self.config.get_section("anomaly_detection")
        )
        self.report_generator = ReportGenerator(
            str(self.config.output_dir)
        )

        # LLM provider (auto-detected or explicit)
        self.llm = get_provider(
            self.config.llm_provider,
            self.config.get_section("llm"),
        )
        logger.info("Pipeline initialized with LLM provider: %s (%s)",
                     self.llm.name, self.llm.model)

    def analyze_file(self, filepath: str) -> Dict[str, Any]:
        """Run the full analysis pipeline on a single file.

        Args:
            filepath: Path to the source file.

        Returns:
            Complete analysis results for the file.
        """
        path = Path(filepath)
        logger.info("Analyzing: %s", path)

        # Validate file
        validation = self.file_handler.validate_file(str(path))
        if not validation["valid"]:
            return {
                "filepath": str(path),
                "status": "skipped",
                "errors": validation["errors"],
            }

        # Read source code
        source = self.file_handler.read_file(str(path))
        if source is None:
            return {"filepath": str(path), "status": "error", "errors": ["Failed to read file"]}

        file_info = validation["info"]
        language = self.chunker.LANGUAGE_MAP.get(file_info.get("extension", ""), "unknown")

        # Stage 1: Sensitive data scan
        redaction_result = self.redactor.scan_only(source)

        # Stage 2: Code chunking
        chunks = self.chunker.chunk_file(str(path), source)

        # Stage 3: Static analysis
        static_results = None
        if path.suffix == ".py":
            try:
                static_results = self.static_analyzer.analyze(str(path))
            except Exception as e:
                logger.warning("Static analysis failed for %s: %s", path, e)

        # Stage 4: Dynamic analysis
        dynamic_results = self.dynamic_analyzer.analyze(source, str(path))

        # Stage 5: Dependency analysis
        dependency_results = self.dependency_analyzer.analyze(source, str(path))

        # Stage 6: LLM review (on chunks)
        llm_reviews = []
        for chunk in chunks[:5]:  # Limit to first 5 chunks to control costs
            try:
                review = self.llm.review_code(
                    chunk.code,
                    context={"language": language, "filename": str(path),
                             "chunk_name": chunk.name, "chunk_type": chunk.chunk_type},
                )
                llm_reviews.append({
                    "chunk_name": chunk.name,
                    "chunk_type": chunk.chunk_type,
                    "review": review,
                })
            except Exception as e:
                logger.warning("LLM review failed for chunk %s: %s", chunk.name, e)

        # Aggregate LLM review into a single result
        llm_aggregate = self._aggregate_llm_reviews(llm_reviews)

        # Stage 7: Risk scoring
        risk_result = self.risk_scorer.score(
            static_results=static_results,
            dynamic_results=dynamic_results,
            dependency_results=dependency_results,
            llm_review=llm_aggregate,
            redaction_results={"redaction_count": len(redaction_result)},
        )

        # Collect all findings into a flat list
        all_findings = []
        if static_results:
            all_findings.extend(static_results.get("findings", []))
        all_findings.extend(dynamic_results.get("findings", []))
        for f in redaction_result:
            all_findings.append({
                "tool": "redactor",
                "severity": f.get("severity", "HIGH"),
                "message": f"Secret detected: {f.get('type', 'unknown')}",
                "line": f.get("line", 0),
            })

        return {
            "filepath": str(path),
            "status": "completed",
            "file_info": file_info,
            "language": language,
            "chunks": len(chunks),
            "stages": {
                "redaction": {"secrets_found": len(redaction_result), "findings": redaction_result},
                "static_analysis": static_results.get("summary", {}) if static_results else {"status": "skipped"},
                "dynamic_analysis": dynamic_results.get("summary", {}),
                "dependency_analysis": dependency_results.get("summary", {}),
                "llm_review": llm_aggregate,
            },
            "all_findings": all_findings,
            "risk_assessment": risk_result,
        }

    def analyze_directory(self, directory: str) -> Dict[str, Any]:
        """Run the pipeline on all supported files in a directory.

        Args:
            directory: Path to the directory to scan.

        Returns:
            Complete results for all files, with overall assessment.
        """
        files = self.file_handler.discover_files(directory)
        if not files:
            return {
                "directory": directory,
                "status": "no_files",
                "message": "No supported files found",
            }

        logger.info("Found %d files to analyze in %s", len(files), directory)

        file_results = []
        for filepath in files:
            result = self.analyze_file(str(filepath))
            file_results.append(result)

        # Overall assessment
        overall = self._compute_overall(file_results)

        return {
            "directory": directory,
            "status": "completed",
            "files_analyzed": file_results,
            "overall_assessment": overall,
            "pipeline_config": {
                "llm_provider": self.llm.name,
                "llm_model": self.llm.model,
                "risk_threshold": self.risk_scorer.risk_threshold,
            },
        }

    def analyze_and_report(
        self,
        target: str,
        output_format: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Analyze a file or directory and generate reports.

        Args:
            target: File or directory path.
            output_format: Override config output format.

        Returns:
            Results dict with report file paths.
        """
        target_path = Path(target)
        fmt = output_format or self.config.output_format

        if target_path.is_dir():
            results = self.analyze_directory(str(target_path))
        elif target_path.is_file():
            file_result = self.analyze_file(str(target_path))
            results = {
                "files_analyzed": [file_result],
                "overall_assessment": self._compute_overall([file_result]),
                "pipeline_config": {
                    "llm_provider": self.llm.name,
                    "llm_model": self.llm.model,
                    "risk_threshold": self.risk_scorer.risk_threshold,
                },
            }
        else:
            return {"error": f"Target not found: {target}"}

        # Generate reports
        report_paths = self.report_generator.generate(results, fmt)
        results["report_paths"] = report_paths

        return results

    def _aggregate_llm_reviews(self, reviews: List[Dict]) -> Dict[str, Any]:
        """Aggregate multiple chunk reviews into one result."""
        if not reviews:
            return {
                "risk_level": "LOW",
                "summary": "No LLM review performed.",
                "security_flaws": [],
                "logic_errors": [],
                "improvement_suggestions": [],
                "provider": self.llm.name,
                "model": self.llm.model,
            }

        all_flaws = []
        all_errors = []
        all_suggestions = []
        risk_levels = []

        for r in reviews:
            review = r.get("review", {})
            all_flaws.extend(review.get("security_flaws", []))
            all_errors.extend(review.get("logic_errors", []))
            all_suggestions.extend(review.get("improvement_suggestions", []))
            risk_levels.append(review.get("risk_level", "LOW"))

        # Highest risk level wins
        priority = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_risk = max(risk_levels, key=lambda r: priority.get(r.upper(), 0))

        return {
            "risk_level": max_risk,
            "summary": f"Reviewed {len(reviews)} code chunks. Found {len(all_flaws)} security issues.",
            "security_flaws": all_flaws,
            "logic_errors": all_errors,
            "improvement_suggestions": all_suggestions,
            "chunks_reviewed": len(reviews),
            "provider": self.llm.name,
            "model": self.llm.model,
        }

    def _compute_overall(self, file_results: List[Dict]) -> Dict[str, Any]:
        """Compute overall assessment from all file results."""
        total_score = 0
        total_findings = 0
        severity_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        decisions = []

        for fr in file_results:
            ra = fr.get("risk_assessment", {})
            total_score += ra.get("total_score", 0)
            total_findings += ra.get("finding_count", 0)
            decisions.append(ra.get("decision", "N/A"))

            for finding in fr.get("all_findings", []):
                sev = finding.get("severity", "INFO")
                severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        blocked = "BLOCKED" in decisions
        overall_decision = "BLOCKED" if blocked else "APPROVED"

        priority = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "SAFE": 0}
        risk_levels = [fr.get("risk_assessment", {}).get("risk_level", "SAFE") for fr in file_results]
        overall_risk = max(risk_levels, key=lambda r: priority.get(r, 0)) if risk_levels else "SAFE"

        return {
            "files_count": len(file_results),
            "total_score": total_score,
            "total_findings": total_findings,
            "severity_breakdown": severity_breakdown,
            "decision": overall_decision,
            "risk_level": overall_risk,
        }
