"""
Vendor Scorecard Template
=========================
Generates comprehensive vendor risk scorecards with visual scoring,
domain breakdowns, trend analysis, and executive summary output.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from src.models.vendor import Vendor, VendorTier, DataClassification
from src.models.assessment import (
    Assessment,
    ControlDomain,
    Finding,
    FindingSeverity,
    FindingStatus,
)
from src.models.risk_score import RiskLevel, RiskScorecard


# ─── Scorecard Rating Helpers ─────────────────────────────────────────────

RATING_THRESHOLDS = {
    "Excellent":    (85, 100),
    "Good":         (70, 84.99),
    "Acceptable":   (55, 69.99),
    "Needs Improvement": (40, 54.99),
    "Unsatisfactory": (0, 39.99),
}


def score_to_rating(score: float) -> str:
    """Convert a numeric score (0-100) to a qualitative rating."""
    for rating, (low, high) in RATING_THRESHOLDS.items():
        if low <= score <= high:
            return rating
    return "Unsatisfactory"


def score_to_color(score: float) -> str:
    """Return a traffic-light colour code for the score."""
    if score >= 85:
        return "GREEN"
    elif score >= 70:
        return "LIGHT_GREEN"
    elif score >= 55:
        return "YELLOW"
    elif score >= 40:
        return "ORANGE"
    else:
        return "RED"


# ─── Scorecard Data Structures ────────────────────────────────────────────

@dataclass
class DomainScore:
    """Score breakdown for a single control domain."""
    domain: ControlDomain
    score: float
    rating: str = ""
    color: str = ""
    finding_count: int = 0
    critical_findings: int = 0
    notes: str = ""

    def __post_init__(self):
        if not self.rating:
            self.rating = score_to_rating(self.score)
        if not self.color:
            self.color = score_to_color(self.score)


@dataclass
class FindingSummary:
    """Aggregated findings summary."""
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    open_count: int = 0
    overdue_count: int = 0
    remediated_count: int = 0
    risk_accepted_count: int = 0


@dataclass
class TrendDataPoint:
    """Single point in a risk-trend timeline."""
    date: str
    inherent_score: float
    residual_score: float
    overall_rating: str


@dataclass
class VendorScorecardReport:
    """
    Complete vendor scorecard report — combines all scoring,
    findings, and trend data into a single executive-level view.
    """
    # Header
    vendor_id: str
    vendor_name: str
    vendor_tier: str
    assessment_date: str
    assessor: str
    report_generated: str = field(
        default_factory=lambda: datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    )

    # Overall scores
    inherent_risk_score: float = 0.0
    inherent_risk_level: str = ""
    residual_risk_score: float = 0.0
    residual_risk_level: str = ""
    overall_score: float = 0.0
    overall_rating: str = ""
    overall_color: str = ""

    # Domain breakdown
    domain_scores: List[DomainScore] = field(default_factory=list)

    # Findings
    findings_summary: FindingSummary = field(default_factory=FindingSummary)
    top_findings: List[Dict] = field(default_factory=list)

    # Trend
    trend_data: List[TrendDataPoint] = field(default_factory=list)
    trend_direction: str = "STABLE"  # IMPROVING | STABLE | DETERIORATING

    # Recommendations
    recommendations: List[str] = field(default_factory=list)

    # Compliance
    compliance_frameworks_assessed: List[str] = field(default_factory=list)
    compliance_score: float = 0.0

    def to_dict(self) -> Dict:
        return {
            "header": {
                "vendor_id": self.vendor_id,
                "vendor_name": self.vendor_name,
                "vendor_tier": self.vendor_tier,
                "assessment_date": self.assessment_date,
                "assessor": self.assessor,
                "report_generated": self.report_generated,
            },
            "risk_scores": {
                "inherent": {"score": self.inherent_risk_score, "level": self.inherent_risk_level},
                "residual": {"score": self.residual_risk_score, "level": self.residual_risk_level},
                "overall": {"score": self.overall_score, "rating": self.overall_rating, "color": self.overall_color},
            },
            "domain_scores": [
                {"domain": d.domain.value, "score": d.score, "rating": d.rating, "color": d.color}
                for d in self.domain_scores
            ],
            "findings": {
                "total": self.findings_summary.total,
                "critical": self.findings_summary.critical,
                "high": self.findings_summary.high,
                "medium": self.findings_summary.medium,
                "low": self.findings_summary.low,
                "open": self.findings_summary.open_count,
                "overdue": self.findings_summary.overdue_count,
            },
            "trend": {
                "direction": self.trend_direction,
                "data_points": [
                    {"date": t.date, "inherent": t.inherent_score, "residual": t.residual_score}
                    for t in self.trend_data
                ],
            },
            "recommendations": self.recommendations,
            "compliance": {
                "frameworks": self.compliance_frameworks_assessed,
                "score": self.compliance_score,
            },
        }


# ─── Scorecard Generator ─────────────────────────────────────────────────

class VendorScorecardGenerator:
    """Generates vendor risk scorecards from assessment and vendor data."""

    def generate(
        self,
        vendor: Vendor,
        assessment: Assessment,
        risk_scorecard: Optional[RiskScorecard] = None,
        historical_scores: Optional[List[Dict]] = None,
    ) -> VendorScorecardReport:
        """
        Build a full vendor scorecard report.

        Args:
            vendor: Vendor entity
            assessment: Completed assessment
            risk_scorecard: Optional pre-computed risk scorecard
            historical_scores: Optional list of historical score dicts
        """
        report = VendorScorecardReport(
            vendor_id=vendor.vendor_id,
            vendor_name=vendor.name,
            vendor_tier=vendor.tier.name,
            assessment_date=(
                assessment.completed_date.strftime("%Y-%m-%d")
                if assessment.completed_date
                else assessment.initiated_date.strftime("%Y-%m-%d")
            ),
            assessor=assessment.assessor,
        )

        # ── Overall Scores ────────────────────────────────────────
        report.overall_score = assessment.overall_score or assessment.calculate_overall_score()
        report.overall_rating = score_to_rating(report.overall_score)
        report.overall_color = score_to_color(report.overall_score)

        if risk_scorecard:
            if risk_scorecard.inherent_risk:
                report.inherent_risk_score = risk_scorecard.inherent_risk.overall_score
                report.inherent_risk_level = risk_scorecard.inherent_risk.risk_level.value
            if risk_scorecard.residual_risk:
                report.residual_risk_score = risk_scorecard.residual_risk.overall_score
                report.residual_risk_level = risk_scorecard.residual_risk.risk_level.value
        else:
            report.inherent_risk_score = assessment.inherent_risk_score
            report.residual_risk_score = assessment.residual_risk_score

        # ── Domain Scores ──────────────────────────────────────────
        domain_scores = assessment.domain_scores or assessment.calculate_domain_scores()
        for domain_name, score in domain_scores.items():
            domain_findings = [
                f for f in assessment.findings
                if f.domain.value == domain_name
                and f.status not in (FindingStatus.CLOSED, FindingStatus.REMEDIATED)
            ]
            report.domain_scores.append(
                DomainScore(
                    domain=ControlDomain(domain_name),
                    score=score,
                    finding_count=len(domain_findings),
                    critical_findings=sum(
                        1 for f in domain_findings
                        if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
                    ),
                )
            )

        # Sort domains by score ascending (worst first)
        report.domain_scores.sort(key=lambda d: d.score)

        # ── Findings Summary ─────────────────────────────────────
        report.findings_summary = self._summarize_findings(assessment.findings)
        report.top_findings = [
            f.to_dict()
            for f in sorted(
                assessment.findings,
                key=lambda x: list(FindingSeverity).index(x.severity),
            )[:10]
        ]

        # ── Trend ─────────────────────────────────────────────────
        if historical_scores:
            for entry in historical_scores:
                report.trend_data.append(
                    TrendDataPoint(
                        date=entry.get("date", ""),
                        inherent_score=entry.get("inherent_score", 0),
                        residual_score=entry.get("residual_score", 0),
                        overall_rating=score_to_rating(entry.get("residual_score", 0)),
                    )
                )
            report.trend_direction = self._compute_trend(historical_scores)

        # ── Recommendations ──────────────────────────────────────
        report.recommendations = self._generate_recommendations(
            vendor, assessment, report
        )

        return report

    # ── Private Helpers ────────────────────────────────────────────────────

    @staticmethod
    def _summarize_findings(findings: List[Finding]) -> FindingSummary:
        summary = FindingSummary(total=len(findings))
        for f in findings:
            if f.severity == FindingSeverity.CRITICAL:
                summary.critical += 1
            elif f.severity == FindingSeverity.HIGH:
                summary.high += 1
            elif f.severity == FindingSeverity.MEDIUM:
                summary.medium += 1
            elif f.severity == FindingSeverity.LOW:
                summary.low += 1
            else:
                summary.informational += 1

            if f.status in (FindingStatus.OPEN, FindingStatus.IN_REMEDIATION):
                summary.open_count += 1
            if f.is_overdue():
                summary.overdue_count += 1
            if f.status == FindingStatus.REMEDIATED:
                summary.remediated_count += 1
            if f.status == FindingStatus.RISK_ACCEPTED:
                summary.risk_accepted_count += 1
        return summary

    @staticmethod
    def _compute_trend(historical: List[Dict]) -> str:
        if len(historical) < 2:
            return "INSUFFICIENT_DATA"
        recent = historical[-1].get("residual_score", 0)
        previous = historical[-2].get("residual_score", 0)
        if recent < previous - 5:
            return "IMPROVING"
        elif recent > previous + 5:
            return "DETERIORATING"
        return "STABLE"

    @staticmethod
    def _generate_recommendations(
        vendor: Vendor,
        assessment: Assessment,
        report: VendorScorecardReport,
    ) -> List[str]:
        recs: List[str] = []

        # Low-scoring domains
        for ds in report.domain_scores:
            if ds.score < 50:
                recs.append(
                    f"Priority remediation required for {ds.domain.value} "
                    f"(score: {ds.score:.1f}%). Engage vendor to address gaps."
                )

        # Critical / high findings
        if report.findings_summary.critical > 0:
            recs.append(
                f"{report.findings_summary.critical} CRITICAL finding(s) require "
                "immediate vendor remediation and executive escalation."
            )
        if report.findings_summary.overdue_count > 0:
            recs.append(
                f"{report.findings_summary.overdue_count} overdue finding(s). "
                "Escalate to vendor relationship manager."
            )

        # Tier-based
        if vendor.tier == VendorTier.TIER_1_CRITICAL and report.overall_score < 70:
            recs.append(
                "Critical vendor operating below acceptable threshold. "
                "Consider risk acceptance review or alternative vendor evaluation."
            )

        # Trend-based
        if report.trend_direction == "DETERIORATING":
            recs.append(
                "Vendor risk posture is deteriorating. Schedule interim review "
                "and request vendor improvement plan."
            )

        if not recs:
            recs.append(
                "Vendor meets minimum risk thresholds. Continue standard monitoring cadence."
            )

        return recs
