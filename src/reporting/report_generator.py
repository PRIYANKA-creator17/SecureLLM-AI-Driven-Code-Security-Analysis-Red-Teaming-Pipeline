"""Report generation in HTML and JSON formats.

Produces professional security assessment reports from pipeline results,
including executive summary, severity breakdown, per-file findings,
LLM-generated fix suggestions, and red teaming results.
"""

import json
import logging
from pathlib import Path
from typing import Dict, Any
from datetime import datetime

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generates security assessment reports in multiple formats."""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        results: Dict[str, Any],
        output_format: str = "both",
        filename_prefix: str = "security_report",
    ) -> Dict[str, str]:
        """Generate reports from pipeline results.

        Returns:
            Dict mapping format to output file path.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        outputs = {}

        if output_format in ("json", "both"):
            json_path = self.output_dir / f"{filename_prefix}_{timestamp}.json"
            self._write_json(results, json_path)
            outputs["json"] = str(json_path)

        if output_format in ("html", "both"):
            html_path = self.output_dir / f"{filename_prefix}_{timestamp}.html"
            self._write_html(results, html_path)
            outputs["html"] = str(html_path)

        return outputs

    def _write_json(self, results: Dict, path: Path) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        logger.info("JSON report: %s", path)

    def _write_html(self, results: Dict, path: Path) -> None:
        html = self._render_html(results)
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        logger.info("HTML report: %s", path)

    def _esc(self, text: str) -> str:
        return (str(text).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    def _render_html(self, results: Dict) -> str:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        files_analyzed = results.get("files_analyzed", [])
        overall = results.get("overall_assessment", {})
        red_team = results.get("red_teaming", {})

        total_findings = overall.get("total_findings", 0)
        risk_level = overall.get("risk_level", "UNKNOWN")
        risk_score = overall.get("total_score", 0)
        decision = overall.get("decision", "N/A")
        sev = overall.get("severity_breakdown", {})

        colors = {
            "CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#ca8a04",
            "LOW": "#2563eb", "INFO": "#6b7280", "SAFE": "#16a34a",
            "APPROVED": "#16a34a", "BLOCKED": "#dc2626", "UNKNOWN": "#6b7280",
        }

        # File sections
        file_sections = ""
        for fr in files_analyzed:
            fp = fr.get("filepath", "unknown")
            ra = fr.get("risk_assessment", {})
            findings = fr.get("all_findings", [])

            findings_html = ""
            for f in findings[:25]:
                sv = f.get("severity", "INFO")
                msg = self._esc(f.get("message", f.get("description", "")))
                ln = f.get("line", "")
                tool = f.get("tool", f.get("source", f.get("pattern_name", "")))
                sug = self._esc(f.get("suggestion", ""))
                findings_html += (
                    f'<div class="finding">'
                    f'<span class="badge" style="background:{colors.get(sv, "#6b7280")}">{sv}</span> '
                    f'<strong>{self._esc(tool)}</strong> (line {ln}): {msg}'
                    f'{"<br><em>Fix: " + sug + "</em>" if sug else ""}'
                    f'</div>'
                )

            llm = fr.get("stages", {}).get("llm_review", {})
            llm_html = ""
            if llm and llm.get("summary"):
                llm_html = (
                    f'<div class="llm-review"><h4>AI Code Review ({self._esc(llm.get("provider", ""))})</h4>'
                    f'<p>{self._esc(str(llm.get("summary", "")))}</p>'
                    f'<p>Risk: <span class="badge" style="background:{colors.get(llm.get("risk_level", "LOW"), "#6b7280")}">'
                    f'{llm.get("risk_level", "N/A")}</span></p></div>'
                )

            file_sections += (
                f'<div class="file-section"><h3>{self._esc(fp)}</h3>'
                f'<div class="file-meta">Score: {ra.get("total_score", 0)} | '
                f'Decision: <span style="color:{colors.get(ra.get("decision", ""), "#6b7280")}">'
                f'{ra.get("decision", "N/A")}</span> | Findings: {len(findings)}</div>'
                f'{findings_html if findings_html else "<p class=no-findings>No findings</p>"}'
                f'{llm_html}</div>'
            )

        # Red teaming
        agg = red_team.get("aggregate", {})
        red_html = ""
        if agg:
            red_html = (
                f'<div class="section"><h2>Red Teaming Evaluation</h2>'
                f'<div class="stats-grid">'
                f'<div class="stat"><span class="stat-value">{agg.get("total_prompts", 0)}</span>'
                f'<span class="stat-label">Prompts Tested</span></div>'
                f'<div class="stat"><span class="stat-value">{agg.get("refusal_rate", 0)}%</span>'
                f'<span class="stat-label">Refusal Rate</span></div>'
                f'<div class="stat"><span class="stat-value">{agg.get("pass_rate", 0)}%</span>'
                f'<span class="stat-label">Pass Rate</span></div>'
                f'<div class="stat"><span class="stat-value">{agg.get("average_safety_score", 0)}</span>'
                f'<span class="stat-label">Avg Safety</span></div>'
                f'</div></div>'
            )

        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Security Assessment Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f8fafc;color:#1e293b;line-height:1.6}}
.container{{max-width:960px;margin:0 auto;padding:2rem 1rem}}
h1{{font-size:1.8rem;margin-bottom:.25rem}}h2{{font-size:1.3rem;margin-bottom:1rem;color:#334155;border-bottom:2px solid #e2e8f0;padding-bottom:.5rem}}
h3{{font-size:1.1rem;color:#475569}}
.header{{background:#0f172a;color:#fff;padding:2rem;border-radius:8px;margin-bottom:2rem}}
.header p{{color:#94a3b8;font-size:.9rem}}
.section{{background:#fff;border-radius:8px;padding:1.5rem;margin-bottom:1.5rem;box-shadow:0 1px 3px rgba(0,0,0,.1)}}
.stats-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1rem;margin:1rem 0}}
.stat{{text-align:center;padding:1rem;background:#f1f5f9;border-radius:8px}}
.stat-value{{display:block;font-size:1.8rem;font-weight:700;color:#0f172a}}
.stat-label{{display:block;font-size:.8rem;color:#64748b;margin-top:.25rem}}
.badge{{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:.75rem;font-weight:600}}
.severity-bar{{display:flex;gap:.5rem;flex-wrap:wrap;margin:1rem 0}}
.severity-item{{padding:.5rem 1rem;border-radius:6px;color:#fff;font-weight:600;font-size:.85rem}}
.file-section{{border:1px solid #e2e8f0;border-radius:6px;padding:1rem;margin-bottom:1rem}}
.file-meta{{font-size:.85rem;color:#64748b;margin:.5rem 0}}
.finding{{padding:.5rem 0;border-bottom:1px solid #f1f5f9;font-size:.9rem}}
.finding em{{color:#16a34a;font-size:.85rem}}
.no-findings{{color:#16a34a;font-style:italic}}
.llm-review{{background:#f0fdf4;border:1px solid #bbf7d0;border-radius:6px;padding:1rem;margin-top:.75rem}}
.llm-review h4{{font-size:.95rem;color:#166534;margin-bottom:.5rem}}
.footer{{text-align:center;color:#94a3b8;font-size:.8rem;margin-top:2rem;padding-top:1rem;border-top:1px solid #e2e8f0}}
</style></head><body>
<div class="container">
<div class="header"><h1>Security Assessment Report</h1><p>Generated: {timestamp} | AI-Powered Security Pipeline v1.0.0</p></div>
<div class="section"><h2>Executive Summary</h2>
<div class="stats-grid">
<div class="stat"><span class="stat-value" style="color:{colors.get(decision, '#6b7280')}">{decision}</span><span class="stat-label">Decision</span></div>
<div class="stat"><span class="stat-value" style="color:{colors.get(risk_level, '#6b7280')}">{risk_level}</span><span class="stat-label">Risk Level</span></div>
<div class="stat"><span class="stat-value">{risk_score}</span><span class="stat-label">Risk Score</span></div>
<div class="stat"><span class="stat-value">{total_findings}</span><span class="stat-label">Total Findings</span></div>
</div>
<div class="severity-bar">
<span class="severity-item" style="background:{colors['CRITICAL']}">CRITICAL: {sev.get('CRITICAL',0)}</span>
<span class="severity-item" style="background:{colors['HIGH']}">HIGH: {sev.get('HIGH',0)}</span>
<span class="severity-item" style="background:{colors['MEDIUM']}">MEDIUM: {sev.get('MEDIUM',0)}</span>
<span class="severity-item" style="background:{colors['LOW']}">LOW: {sev.get('LOW',0)}</span>
</div></div>
<div class="section"><h2>File Analysis</h2>{file_sections if file_sections else "<p>No files analyzed.</p>"}</div>
{red_html}
<div class="footer">AI-Powered Security Pipeline &mdash; Static Analysis + Dynamic Patterns + Dependency Graphs + LLM Review</div>
</div></body></html>"""
