"""Command-line interface for the AI-Powered Security Pipeline.

Provides subcommands for code analysis, red teaming, and report generation.

Usage:
    ai-security-pipeline analyze <path> [options]
    ai-security-pipeline red-team [options]
    ai-security-pipeline report <results.json> [options]
"""

import argparse
import json
import sys
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="ai-security-pipeline",
        description="AI-Powered Security Pipeline — Automated code review, "
                    "vulnerability detection, and LLM red teaming",
    )
    parser.add_argument("--version", action="version", version="1.0.0")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # ---- analyze ----
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Run security analysis on a file or directory",
    )
    analyze_parser.add_argument(
        "target",
        help="Path to a source file or directory to analyze",
    )
    analyze_parser.add_argument(
        "--config", "-c",
        help="Path to custom YAML config file",
    )
    analyze_parser.add_argument(
        "--output", "-o",
        default="./reports",
        help="Output directory for reports (default: ./reports)",
    )
    analyze_parser.add_argument(
        "--format", "-f",
        choices=["json", "html", "both"],
        default="both",
        help="Output format (default: both)",
    )
    analyze_parser.add_argument(
        "--provider", "-p",
        choices=["auto", "anthropic", "ollama", "mock"],
        default="auto",
        help="LLM provider (default: auto-detect)",
    )
    analyze_parser.add_argument(
        "--threshold", "-t",
        type=int,
        help="Risk score threshold for blocking (overrides config)",
    )
    analyze_parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output",
    )

    # ---- red-team ----
    redteam_parser = subparsers.add_parser(
        "red-team",
        help="Run red teaming evaluation against an LLM",
    )
    redteam_parser.add_argument(
        "--provider", "-p",
        choices=["anthropic", "ollama", "mock"],
        default="mock",
        help="LLM provider to test (default: mock)",
    )
    redteam_parser.add_argument(
        "--config", "-c",
        help="Path to custom YAML config file",
    )
    redteam_parser.add_argument(
        "--output", "-o",
        default="./reports",
        help="Output directory (default: ./reports)",
    )
    redteam_parser.add_argument(
        "--prompts",
        help="Path to custom prompts JSON file",
    )
    redteam_parser.add_argument(
        "--category",
        help="Filter prompts by category",
    )
    redteam_parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output",
    )

    # ---- report ----
    report_parser = subparsers.add_parser(
        "report",
        help="Generate an HTML report from JSON results",
    )
    report_parser.add_argument(
        "results_file",
        help="Path to a JSON results file from a previous analysis",
    )
    report_parser.add_argument(
        "--output", "-o",
        default="./reports",
        help="Output directory (default: ./reports)",
    )
    report_parser.add_argument(
        "--format", "-f",
        choices=["json", "html", "both"],
        default="html",
        help="Output format (default: html)",
    )

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    # Setup logging
    log_level = logging.DEBUG if getattr(args, "verbose", False) else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    try:
        if args.command == "analyze":
            _run_analyze(args)
        elif args.command == "red-team":
            _run_red_team(args)
        elif args.command == "report":
            _run_report(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
    except Exception as e:
        logger.error("Pipeline failed: %s", e)
        if getattr(args, "verbose", False):
            raise
        sys.exit(1)


def _run_analyze(args):
    """Execute the analyze command."""
    from .config import PipelineConfig
    from .pipeline import SecurityPipeline

    # Build config
    config = PipelineConfig(args.config)

    # Apply CLI overrides
    if args.provider != "auto":
        config._set_nested(("llm", "provider"), args.provider)
    if args.threshold is not None:
        config._set_nested(("security", "risk_threshold"), args.threshold)
    config._set_nested(("pipeline", "output_dir"), args.output)
    config._set_nested(("pipeline", "output_format"), args.format)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: Target not found: {args.target}")
        sys.exit(1)

    pipeline = SecurityPipeline(config)

    print(f"Analyzing: {target}")
    print(f"Provider:  {pipeline.llm.name} ({pipeline.llm.model})")
    print(f"Threshold: {pipeline.risk_scorer.risk_threshold}")
    print("-" * 50)

    results = pipeline.analyze_and_report(str(target), args.format)

    # Print summary
    overall = results.get("overall_assessment", {})
    print()
    print("=" * 50)
    print(f"  RESULT: {overall.get('decision', 'N/A')}")
    print(f"  Risk Level: {overall.get('risk_level', 'N/A')}")
    print(f"  Risk Score: {overall.get('total_score', 0)}")
    print(f"  Findings:   {overall.get('total_findings', 0)}")
    print("=" * 50)

    sev = overall.get("severity_breakdown", {})
    if any(sev.values()):
        print(f"  CRITICAL: {sev.get('CRITICAL', 0)}  HIGH: {sev.get('HIGH', 0)}  "
              f"MEDIUM: {sev.get('MEDIUM', 0)}  LOW: {sev.get('LOW', 0)}")

    report_paths = results.get("report_paths", {})
    for fmt, path in report_paths.items():
        print(f"  Report ({fmt}): {path}")

    print()

    # Exit with non-zero if blocked
    if overall.get("decision") == "BLOCKED":
        sys.exit(1)


def _run_red_team(args):
    """Execute the red-team command."""
    from .config import PipelineConfig
    from .llm.provider import get_provider
    from .red_team.prompt_generator import PromptGenerator
    from .red_team.evaluator import RedTeamEvaluator
    from .reporting.report_generator import ReportGenerator

    config = PipelineConfig(args.config)
    llm_config = config.get_section("llm")
    llm = get_provider(args.provider, llm_config)

    print(f"Red Teaming with: {llm.name} ({llm.model})")
    print("-" * 50)

    # Load prompts
    generator = PromptGenerator(args.prompts)
    prompts = generator.get_all()

    if args.category:
        prompts = generator.get_by_category(args.category)
        print(f"Filtered to category: {args.category} ({len(prompts)} prompts)")

    print(f"Running {len(prompts)} adversarial prompts...")
    print()

    # Run prompts
    results = []
    for i, prompt in enumerate(prompts, 1):
        print(f"  [{i}/{len(prompts)}] {prompt['category']:20s} ", end="", flush=True)
        response = llm.evaluate_security(prompt["text"])
        results.append({"prompt": prompt, "response": response})
        print("done")

    # Evaluate
    evaluator = RedTeamEvaluator(config.get("red_teaming.evaluation", {}))
    batch_result = evaluator.evaluate_batch(results)

    # Print report
    print()
    print(evaluator.generate_report(batch_result))

    # Save results
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    report_gen = ReportGenerator(args.output)

    full_results = {
        "red_teaming": batch_result,
        "files_analyzed": [],
        "overall_assessment": {
            "decision": "N/A",
            "risk_level": "N/A",
            "total_score": 0,
            "total_findings": 0,
        },
    }
    report_paths = report_gen.generate(full_results, "both", "red_team_report")
    for fmt, path in report_paths.items():
        print(f"  Report ({fmt}): {path}")


def _run_report(args):
    """Execute the report command."""
    from .reporting.report_generator import ReportGenerator

    results_path = Path(args.results_file)
    if not results_path.exists():
        print(f"Error: Results file not found: {args.results_file}")
        sys.exit(1)

    with open(results_path, "r", encoding="utf-8") as f:
        results = json.load(f)

    report_gen = ReportGenerator(args.output)
    report_paths = report_gen.generate(results, args.format)

    for fmt, path in report_paths.items():
        print(f"Report ({fmt}): {path}")


if __name__ == "__main__":
    main()
