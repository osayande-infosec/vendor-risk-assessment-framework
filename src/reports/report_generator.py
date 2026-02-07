"""
Report Generator
================
Produces formatted vendor risk assessment reports in multiple output
formats (JSON, Markdown, HTML) for stakeholder consumption.
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Optional

from src.models.vendor import Vendor, VendorTier
from src.models.assessment import (
    Assessment,
    ControlDomain,
    Finding,
    FindingSeverity,
    FindingStatus,
)
from src.models.risk_score import RiskScorecard
from src.templates.vendor_scorecard import (
    VendorScorecardGenerator,
    VendorScorecardReport,
    score_to_rating,
    score_to_color,
)
from src.templates.compliance_checklist import (
    ComplianceChecklistGenerator,
    ComplianceFramework,
)


class ReportGenerator:
    """
    Generates comprehensive vendor risk reports.
    
    Supports JSON, Markdown, and HTML output formats.
    """

    def __init__(self, output_dir: str = "reports_output"):
        self.output_dir = output_dir
        self.scorecard_gen = VendorScorecardGenerator()
        self.checklist_gen = ComplianceChecklistGenerator()

    # ─── JSON Report ──────────────────────────────────────────────────────

    def generate_json_report(
        self,
        vendor: Vendor,
        assessment: Assessment,
        risk_scorecard: Optional[RiskScorecard] = None,
    ) -> str:
        """Generate a full JSON report."""
        scorecard = self.scorecard_gen.generate(vendor, assessment, risk_scorecard)
        report_data = {
            "report_metadata": {
                "report_type": "vendor_risk_assessment",
                "version": "1.0",
                "generated_at": datetime.utcnow().isoformat(),
                "report_id": f"VRA-{vendor.vendor_id}-{datetime.utcnow().strftime('%Y%m%d')}",
            },
            "vendor_profile": vendor.to_dict(),
            "assessment_summary": assessment.to_dict(),
            "scorecard": scorecard.to_dict(),
        }
        return json.dumps(report_data, indent=2, default=str)

    # ─── Markdown Report ──────────────────────────────────────────────────

    def generate_markdown_report(
        self,
        vendor: Vendor,
        assessment: Assessment,
        risk_scorecard: Optional[RiskScorecard] = None,
    ) -> str:
        """Generate a formatted Markdown report."""
        scorecard = self.scorecard_gen.generate(vendor, assessment, risk_scorecard)
        lines: List[str] = []

        # Header
        lines.append(f"# Vendor Risk Assessment Report")
        lines.append(f"## {vendor.name}")
        lines.append("")
        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        lines.append(f"| **Vendor ID** | {vendor.vendor_id} |")
        lines.append(f"| **Tier** | {vendor.tier.name} |")
        lines.append(f"| **Assessment Date** | {scorecard.assessment_date} |")
        lines.append(f"| **Assessor** | {scorecard.assessor} |")
        lines.append(f"| **Overall Rating** | {scorecard.overall_rating} ({scorecard.overall_score:.1f}%) |")
        lines.append(f"| **Inherent Risk** | {scorecard.inherent_risk_level} ({scorecard.inherent_risk_score:.1f}) |")
        lines.append(f"| **Residual Risk** | {scorecard.residual_risk_level} ({scorecard.residual_risk_score:.1f}) |")
        lines.append("")

        # Domain Scores
        lines.append("## Control Domain Scores")
        lines.append("")
        lines.append("| Domain | Score | Rating | Findings |")
        lines.append("|--------|-------|--------|----------|")
        for ds in scorecard.domain_scores:
            lines.append(
                f"| {ds.domain.value.replace('_', ' ').title()} "
                f"| {ds.score:.1f}% | {ds.rating} | {ds.finding_count} |"
            )
        lines.append("")

        # Findings Summary
        fs = scorecard.findings_summary
        lines.append("## Findings Summary")
        lines.append("")
        lines.append(f"- **Total Findings:** {fs.total}")
        lines.append(f"- **Critical:** {fs.critical}")
        lines.append(f"- **High:** {fs.high}")
        lines.append(f"- **Medium:** {fs.medium}")
        lines.append(f"- **Low:** {fs.low}")
        lines.append(f"- **Open:** {fs.open_count}")
        lines.append(f"- **Overdue:** {fs.overdue_count}")
        lines.append("")

        # Top Findings
        if scorecard.top_findings:
            lines.append("## Top Findings")
            lines.append("")
            lines.append("| ID | Severity | Domain | Title | Status |")
            lines.append("|----|----------|--------|-------|--------|")
            for f in scorecard.top_findings[:10]:
                lines.append(
                    f"| {f.get('finding_id', '')} "
                    f"| {f.get('severity', '')} "
                    f"| {f.get('domain', '')} "
                    f"| {f.get('title', '')} "
                    f"| {f.get('status', '')} |"
                )
            lines.append("")

        # Recommendations
        lines.append("## Recommendations")
        lines.append("")
        for i, rec in enumerate(scorecard.recommendations, 1):
            lines.append(f"{i}. {rec}")
        lines.append("")

        # Trend
        if scorecard.trend_data:
            lines.append("## Risk Trend")
            lines.append(f"\nTrend Direction: **{scorecard.trend_direction}**\n")
            lines.append("| Date | Inherent | Residual | Rating |")
            lines.append("|------|----------|----------|--------|")
            for t in scorecard.trend_data:
                lines.append(
                    f"| {t.date} | {t.inherent_score:.1f} | {t.residual_score:.1f} | {t.overall_rating} |"
                )
            lines.append("")

        lines.append("---")
        lines.append(f"*Report generated {scorecard.report_generated}*")

        return "\n".join(lines)

    # ─── HTML Report ──────────────────────────────────────────────────────

    def generate_html_report(
        self,
        vendor: Vendor,
        assessment: Assessment,
        risk_scorecard: Optional[RiskScorecard] = None,
    ) -> str:
        """Generate a formatted HTML report with CSS styling."""
        scorecard = self.scorecard_gen.generate(vendor, assessment, risk_scorecard)
        fs = scorecard.findings_summary

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Vendor Risk Assessment - {vendor.name}</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, sans-serif; margin: 40px; color: #333; }}
  h1 {{ color: #1a3c6e; border-bottom: 3px solid #1a3c6e; padding-bottom: 10px; }}
  h2 {{ color: #2c5f91; margin-top: 30px; }}
  table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
  th, td {{ border: 1px solid #ddd; padding: 10px 14px; text-align: left; }}
  th {{ background-color: #1a3c6e; color: white; }}
  tr:nth-child(even) {{ background-color: #f9f9f9; }}
  .score-green {{ color: #2e7d32; font-weight: bold; }}
  .score-yellow {{ color: #f57f17; font-weight: bold; }}
  .score-red {{ color: #c62828; font-weight: bold; }}
  .badge {{ display: inline-block; padding: 3px 12px; border-radius: 12px;
            color: white; font-size: 0.85em; font-weight: bold; }}
  .badge-critical {{ background-color: #c62828; }}
  .badge-high {{ background-color: #e65100; }}
  .badge-medium {{ background-color: #f57f17; }}
  .badge-low {{ background-color: #2e7d32; }}
  .summary-box {{ display: flex; gap: 20px; flex-wrap: wrap; }}
  .summary-card {{ background: #f5f5f5; border-radius: 8px; padding: 20px;
                   flex: 1; min-width: 200px; text-align: center; }}
  .summary-card h3 {{ margin: 0; font-size: 2em; }}
  .recommendation {{ background: #e3f2fd; border-left: 4px solid #1a3c6e;
                     padding: 12px 16px; margin: 8px 0; border-radius: 4px; }}
  footer {{ margin-top: 40px; text-align: center; color: #888; font-size: 0.85em; }}
</style>
</head>
<body>

<h1>Vendor Risk Assessment Report</h1>

<h2>{vendor.name}</h2>
<table>
  <tr><th>Vendor ID</th><td>{vendor.vendor_id}</td></tr>
  <tr><th>Tier</th><td>{vendor.tier.name}</td></tr>
  <tr><th>Assessment Date</th><td>{scorecard.assessment_date}</td></tr>
  <tr><th>Assessor</th><td>{scorecard.assessor}</td></tr>
  <tr><th>Overall Rating</th><td class="{self._score_css_class(scorecard.overall_score)}">{scorecard.overall_rating} ({scorecard.overall_score:.1f}%)</td></tr>
</table>

<h2>Risk Scores</h2>
<div class="summary-box">
  <div class="summary-card">
    <p>Inherent Risk</p>
    <h3 class="{self._score_css_class(100 - scorecard.inherent_risk_score)}">{scorecard.inherent_risk_score:.1f}</h3>
    <p>{scorecard.inherent_risk_level}</p>
  </div>
  <div class="summary-card">
    <p>Residual Risk</p>
    <h3 class="{self._score_css_class(100 - scorecard.residual_risk_score)}">{scorecard.residual_risk_score:.1f}</h3>
    <p>{scorecard.residual_risk_level}</p>
  </div>
  <div class="summary-card">
    <p>Overall Score</p>
    <h3 class="{self._score_css_class(scorecard.overall_score)}">{scorecard.overall_score:.1f}%</h3>
    <p>{scorecard.overall_rating}</p>
  </div>
</div>

<h2>Control Domain Scores</h2>
<table>
  <tr><th>Domain</th><th>Score</th><th>Rating</th><th>Findings</th></tr>
  {"".join(self._domain_row(d) for d in scorecard.domain_scores)}
</table>

<h2>Findings Summary</h2>
<div class="summary-box">
  <div class="summary-card"><p>Critical</p><h3 class="score-red">{fs.critical}</h3></div>
  <div class="summary-card"><p>High</p><h3 class="score-yellow">{fs.high}</h3></div>
  <div class="summary-card"><p>Medium</p><h3>{fs.medium}</h3></div>
  <div class="summary-card"><p>Open</p><h3>{fs.open_count}</h3></div>
  <div class="summary-card"><p>Overdue</p><h3 class="score-red">{fs.overdue_count}</h3></div>
</div>

<h2>Recommendations</h2>
{"".join(f'<div class="recommendation">{r}</div>' for r in scorecard.recommendations)}

<footer>
  Report generated {scorecard.report_generated} &mdash;
  Vendor Risk Assessment Framework v1.0
</footer>

</body>
</html>"""
        return html

    # ─── Save Report ──────────────────────────────────────────────────────

    def save_report(
        self,
        vendor: Vendor,
        assessment: Assessment,
        format: str = "all",
        risk_scorecard: Optional[RiskScorecard] = None,
    ) -> Dict[str, str]:
        """
        Generate and save reports to disk.
        
        Args:
            vendor: Vendor entity
            assessment: Assessment entity
            format: 'json', 'markdown', 'html', or 'all'
            risk_scorecard: Optional risk scorecard
            
        Returns:
            Dict of format -> file path
        """
        os.makedirs(self.output_dir, exist_ok=True)
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        base_name = f"{vendor.vendor_id}_{timestamp}"

        saved: Dict[str, str] = {}

        if format in ("json", "all"):
            path = os.path.join(self.output_dir, f"{base_name}.json")
            with open(path, "w") as f:
                f.write(self.generate_json_report(vendor, assessment, risk_scorecard))
            saved["json"] = path

        if format in ("markdown", "all"):
            path = os.path.join(self.output_dir, f"{base_name}.md")
            with open(path, "w") as f:
                f.write(self.generate_markdown_report(vendor, assessment, risk_scorecard))
            saved["markdown"] = path

        if format in ("html", "all"):
            path = os.path.join(self.output_dir, f"{base_name}.html")
            with open(path, "w") as f:
                f.write(self.generate_html_report(vendor, assessment, risk_scorecard))
            saved["html"] = path

        return saved

    # ─── Executive Summary ────────────────────────────────────────────────

    def generate_executive_summary(
        self, vendors: List[Vendor], assessments: Dict[str, Assessment]
    ) -> str:
        """
        Generate a portfolio-wide executive summary across all vendors.
        
        Args:
            vendors: List of all vendors
            assessments: Dict mapping vendor_id to Assessment
        """
        lines = ["# Third-Party Risk Executive Summary", ""]
        lines.append(f"*Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}*\n")

        total = len(vendors)
        assessed = sum(1 for v in vendors if v.vendor_id in assessments)
        high_risk = sum(1 for v in vendors if v.is_high_risk())
        needs_review = sum(1 for v in vendors if v.needs_reassessment())

        lines.append("## Portfolio Overview\n")
        lines.append(f"| Metric | Count |")
        lines.append(f"|--------|-------|")
        lines.append(f"| Total Vendors | {total} |")
        lines.append(f"| Assessed | {assessed} |")
        lines.append(f"| High-Risk | {high_risk} |")
        lines.append(f"| Needing Reassessment | {needs_review} |")
        lines.append("")

        # Tier distribution
        lines.append("## Tier Distribution\n")
        tier_counts: Dict[str, int] = {}
        for v in vendors:
            tier_counts[v.tier.name] = tier_counts.get(v.tier.name, 0) + 1
        lines.append("| Tier | Count |")
        lines.append("|------|-------|")
        for tier, count in sorted(tier_counts.items()):
            lines.append(f"| {tier} | {count} |")
        lines.append("")

        # Assessment results
        lines.append("## Assessment Results\n")
        lines.append("| Vendor | Tier | Score | Rating | Critical Findings |")
        lines.append("|--------|------|-------|--------|-------------------|")
        for v in sorted(vendors, key=lambda x: x.tier.value):
            a = assessments.get(v.vendor_id)
            if a:
                score = a.overall_score or a.calculate_overall_score()
                crit = len(a.get_critical_findings())
                lines.append(
                    f"| {v.name} | {v.tier.name} | {score:.1f}% "
                    f"| {score_to_rating(score)} | {crit} |"
                )
        lines.append("")

        return "\n".join(lines)

    # ─── Helpers ──────────────────────────────────────────────────────────

    @staticmethod
    def _score_css_class(score: float) -> str:
        if score >= 70:
            return "score-green"
        elif score >= 50:
            return "score-yellow"
        return "score-red"

    @staticmethod
    def _domain_row(d) -> str:
        cls = ReportGenerator._score_css_class(d.score)
        return (
            f"<tr><td>{d.domain.value.replace('_', ' ').title()}</td>"
            f"<td class='{cls}'>{d.score:.1f}%</td>"
            f"<td>{d.rating}</td>"
            f"<td>{d.finding_count}</td></tr>"
        )
