"""
Vendor Risk Assessment Framework – Unit Tests
==============================================
"""

import json
import os
import sys
import unittest
from datetime import datetime, timedelta

# Ensure project root is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.models.vendor import (
    DataClassification,
    ServiceCategory,
    Vendor,
    VendorTier,
    VendorStatus,
    ContractInfo,
)
from src.models.assessment import (
    Assessment,
    AssessmentStatus,
    AssessmentType,
    ControlDomain,
    ControlEffectiveness,
    ControlEvaluation,
    Finding,
    FindingSeverity,
    FindingStatus,
    QuestionResponse,
)
from src.models.risk_score import (
    InherentRiskProfile,
    ResidualRiskProfile,
    RiskFactor,
    RiskLevel,
    RiskScorecard,
    LikelihoodRating,
    ImpactRating,
)
from src.engine.risk_scoring import RiskScoringEngine
from src.templates.compliance_checklist import (
    ComplianceChecklistGenerator,
    ComplianceFramework,
)
from src.templates.vendor_scorecard import (
    VendorScorecardGenerator,
    score_to_rating,
    score_to_color,
)
from src.reports.report_generator import ReportGenerator


# ─── Fixtures ─────────────────────────────────────────────────────────────

def _make_vendor(tier=VendorTier.TIER_1_CRITICAL) -> Vendor:
    return Vendor(
        vendor_id="VND-TEST-001",
        name="Test Vendor Inc.",
        tier=tier,
        status=VendorStatus.ACTIVE,
        service_category=ServiceCategory.CLOUD_INFRASTRUCTURE,
        data_classifications=[DataClassification.CONFIDENTIAL, DataClassification.PII],
        description="Test vendor for unit testing.",
        country="US",
        regulatory_requirements=["SOC 2", "GDPR"],
        business_owner="Test Owner",
        risk_owner="Test Risk Owner",
    )


def _make_assessment(vendor_id: str = "VND-TEST-001") -> Assessment:
    evaluations = [
        ControlEvaluation(
            control_id=f"CTRL-{d.value}",
            domain=d,
            control_name=f"{d.value} Control",
            description=f"Test control for {d.value}",
            effectiveness=ControlEffectiveness.FULLY_IMPLEMENTED,
        )
        for d in [
            ControlDomain.GOVERNANCE,
            ControlDomain.ACCESS_CONTROL,
            ControlDomain.DATA_PROTECTION,
            ControlDomain.INCIDENT_RESPONSE,
            ControlDomain.BUSINESS_CONTINUITY,
        ]
    ]
    findings = [
        Finding(
            finding_id="FND-T-001",
            assessment_id="ASM-TEST",
            vendor_id=vendor_id,
            title="Test Finding",
            description="A test medium finding.",
            domain=ControlDomain.DATA_PROTECTION,
            severity=FindingSeverity.MEDIUM,
            status=FindingStatus.OPEN,
            remediation_due_date=datetime.utcnow() + timedelta(days=30),
        ),
    ]
    return Assessment(
        assessment_id="ASM-TEST",
        vendor_id=vendor_id,
        assessment_type=AssessmentType.ANNUAL_REVIEW,
        status=AssessmentStatus.APPROVED,
        assessor="Unit Test",
        reviewer="Test Reviewer",
        control_evaluations=evaluations,
        findings=findings,
        completed_date=datetime.utcnow(),
    )


# ─── Test Cases ───────────────────────────────────────────────────────────

class TestVendorModel(unittest.TestCase):
    def test_high_risk_detection(self):
        v = _make_vendor(VendorTier.TIER_1_CRITICAL)
        self.assertTrue(v.is_high_risk())

    def test_low_risk_vendor(self):
        v = _make_vendor(VendorTier.TIER_4_LOW)
        v.data_classifications = [DataClassification.PUBLIC]
        v.inherent_risk_score = 10
        self.assertFalse(v.is_high_risk())

    def test_highest_data_classification(self):
        v = _make_vendor()
        self.assertIn(
            v.get_highest_data_classification(),
            [DataClassification.CONFIDENTIAL, DataClassification.PII],
        )

    def test_to_dict(self):
        v = _make_vendor()
        d = v.to_dict()
        self.assertEqual(d["vendor_id"], "VND-TEST-001")
        self.assertIn("is_high_risk", d)


class TestAssessmentModel(unittest.TestCase):
    def test_domain_scores(self):
        a = _make_assessment()
        scores = a.calculate_domain_scores()
        self.assertGreater(len(scores), 0)
        for _, score in scores.items():
            self.assertAlmostEqual(score, 100.0)

    def test_overall_score(self):
        a = _make_assessment()
        score = a.calculate_overall_score()
        self.assertAlmostEqual(score, 100.0)

    def test_risk_rating(self):
        a = _make_assessment()
        a.calculate_overall_score()
        rating = a.get_risk_rating()
        self.assertEqual(rating, "LOW")

    def test_critical_findings(self):
        a = _make_assessment()
        crits = a.get_critical_findings()
        self.assertEqual(len(crits), 0)


class TestRiskScoring(unittest.TestCase):
    def test_inherent_risk(self):
        engine = RiskScoringEngine()
        v = _make_vendor()
        profile = engine.calculate_inherent_risk(v)
        self.assertGreater(profile.overall_score, 0)
        self.assertIsNotNone(profile.risk_level)

    def test_residual_risk(self):
        engine = RiskScoringEngine()
        v = _make_vendor()
        a = _make_assessment()
        inherent = engine.calculate_inherent_risk(v)
        residual = engine.calculate_residual_risk(v, a, inherent)
        # Residual should be less than inherent for a fully-implemented control set
        self.assertLessEqual(residual.overall_score, inherent.overall_score)

    def test_scorecard_generation(self):
        engine = RiskScoringEngine()
        v = _make_vendor()
        a = _make_assessment()
        sc = engine.generate_scorecard(v, a)
        self.assertIsNotNone(sc.inherent_risk)
        self.assertIsNotNone(sc.residual_risk)


class TestInherentRiskProfile(unittest.TestCase):
    def test_calculate_empty(self):
        p = InherentRiskProfile(vendor_id="X")
        self.assertEqual(p.calculate(), 0.0)

    def test_calculate_with_factors(self):
        factors = [
            RiskFactor("F1", "Test", "cat", "desc", weight=2.0, score=80),
            RiskFactor("F2", "Test2", "cat", "desc", weight=1.0, score=40),
        ]
        p = InherentRiskProfile(
            vendor_id="X",
            factors=factors,
            likelihood=LikelihoodRating.LIKELY,
            impact=ImpactRating.MAJOR,
        )
        score = p.calculate()
        self.assertGreater(score, 0)


class TestResidualRiskProfile(unittest.TestCase):
    def test_calculation(self):
        p = ResidualRiskProfile(
            vendor_id="X",
            inherent_risk_score=80,
            control_effectiveness_score=75,
        )
        score = p.calculate()
        self.assertAlmostEqual(score, 20.0)
        self.assertEqual(p.risk_level, RiskLevel.LOW)


class TestComplianceChecklist(unittest.TestCase):
    def test_generate_soc2_tier1(self):
        gen = ComplianceChecklistGenerator()
        result = gen.generate_checklist(
            VendorTier.TIER_1_CRITICAL,
            [ComplianceFramework.SOC2_TYPE2],
        )
        self.assertIn(ComplianceFramework.SOC2_TYPE2.value, result)
        self.assertGreater(len(result[ComplianceFramework.SOC2_TYPE2.value]), 0)

    def test_tier4_gets_fewer_items(self):
        gen = ComplianceChecklistGenerator()
        t1 = gen.generate_checklist(
            VendorTier.TIER_1_CRITICAL,
            [ComplianceFramework.ISO_27001],
        )
        t4 = gen.generate_checklist(
            VendorTier.TIER_4_LOW,
            [ComplianceFramework.ISO_27001],
        )
        self.assertGreaterEqual(
            len(t1[ComplianceFramework.ISO_27001.value]),
            len(t4[ComplianceFramework.ISO_27001.value]),
        )

    def test_compliance_score(self):
        gen = ComplianceChecklistGenerator()
        score = gen.calculate_compliance_score([])
        self.assertEqual(score["score"], 0.0)


class TestVendorScorecard(unittest.TestCase):
    def test_score_to_rating(self):
        self.assertEqual(score_to_rating(90), "Excellent")
        self.assertEqual(score_to_rating(75), "Good")
        self.assertEqual(score_to_rating(30), "Unsatisfactory")

    def test_score_to_color(self):
        self.assertEqual(score_to_color(90), "GREEN")
        self.assertEqual(score_to_color(30), "RED")

    def test_generate_scorecard(self):
        gen = VendorScorecardGenerator()
        v = _make_vendor()
        a = _make_assessment()
        a.calculate_overall_score()
        sc = gen.generate(v, a)
        self.assertEqual(sc.vendor_id, "VND-TEST-001")
        self.assertGreater(sc.overall_score, 0)


class TestReportGenerator(unittest.TestCase):
    def test_markdown_report(self):
        rg = ReportGenerator()
        v = _make_vendor()
        a = _make_assessment()
        a.calculate_overall_score()
        md = rg.generate_markdown_report(v, a)
        self.assertIn("Vendor Risk Assessment Report", md)
        self.assertIn("VND-TEST-001", md)

    def test_json_report(self):
        rg = ReportGenerator()
        v = _make_vendor()
        a = _make_assessment()
        a.calculate_overall_score()
        js = rg.generate_json_report(v, a)
        data = json.loads(js)
        self.assertEqual(data["report_metadata"]["report_type"], "vendor_risk_assessment")

    def test_html_report(self):
        rg = ReportGenerator()
        v = _make_vendor()
        a = _make_assessment()
        a.calculate_overall_score()
        html = rg.generate_html_report(v, a)
        self.assertIn("<html", html)
        self.assertIn("VND-TEST-001", html)


if __name__ == "__main__":
    unittest.main()
