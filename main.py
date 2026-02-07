#!/usr/bin/env python3
"""
Third-Party Vendor Risk Assessment Framework
=============================================
Main entry point — demonstrates the full assessment lifecycle:
  1. Load vendor data
  2. Run inherent risk scoring
  3. Process questionnaire responses
  4. Evaluate controls and generate findings
  5. Calculate residual risk
  6. Generate reports (JSON, Markdown, HTML)

Usage:
    python main.py                     # Full demo with sample data
    python main.py --vendor VND-001    # Assess a specific vendor
    python main.py --report-only       # Regenerate reports from last run
"""

import json
import os
import sys
from datetime import datetime, timedelta
from typing import Dict, List

# ── Project imports ──────────────────────────────────────────────────────
from src.models.vendor import (
    ContractInfo,
    DataClassification,
    Vendor,
    VendorContact,
    VendorStatus,
    VendorTier,
    ServiceCategory,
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
from src.models.risk_score import RiskScorecard
from src.engine.risk_scoring import RiskScoringEngine
from src.templates.compliance_checklist import (
    ComplianceChecklistGenerator,
    ComplianceFramework,
)
from src.templates.vendor_scorecard import VendorScorecardGenerator
from src.reports.report_generator import ReportGenerator


# ─── Data Loaders ─────────────────────────────────────────────────────────

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config", "settings.json")


def load_config() -> Dict:
    """Load framework configuration."""
    with open(CONFIG_PATH) as f:
        return json.load(f)


def load_sample_vendors() -> List[Vendor]:
    """Load vendor records from sample data."""
    path = os.path.join(DATA_DIR, "sample_vendors.json")
    with open(path) as f:
        raw = json.load(f)

    vendors = []
    for v in raw:
        contract_data = v.get("contract")
        contract = None
        if contract_data:
            contract = ContractInfo(
                contract_id=contract_data["contract_id"],
                start_date=datetime.fromisoformat(contract_data["start_date"]),
                end_date=datetime.fromisoformat(contract_data["end_date"]),
                annual_value=contract_data["annual_value"],
                auto_renewal=contract_data.get("auto_renewal", False),
                termination_notice_days=contract_data.get("termination_notice_days", 30),
                sla_defined=contract_data.get("sla_defined", False),
                right_to_audit=contract_data.get("right_to_audit", False),
                data_protection_addendum=contract_data.get("data_protection_addendum", False),
                cyber_insurance_required=contract_data.get("cyber_insurance_required", False),
                cyber_insurance_amount=contract_data.get("cyber_insurance_amount", 0),
            )
        contacts = [
            VendorContact(**c) for c in v.get("contacts", [])
        ]
        vendors.append(Vendor(
            vendor_id=v["vendor_id"],
            name=v["name"],
            dba_name=v.get("dba_name"),
            tier=VendorTier[v["tier"]],
            status=VendorStatus(v.get("status", "active")),
            service_category=ServiceCategory(v.get("service_category", "other")),
            data_classifications=[DataClassification(d) for d in v.get("data_classifications", [])],
            description=v.get("description", ""),
            contacts=contacts,
            contract=contract,
            country=v.get("country", "US"),
            regulatory_requirements=v.get("regulatory_requirements", []),
            business_owner=v.get("business_owner", ""),
            risk_owner=v.get("risk_owner", ""),
        ))
    return vendors


def load_sample_responses() -> Dict:
    """Load sample questionnaire responses."""
    path = os.path.join(DATA_DIR, "sample_assessment_responses.json")
    with open(path) as f:
        return json.load(f)


def build_assessment_from_responses(resp_data: Dict) -> Assessment:
    """Convert raw response data into an Assessment entity."""
    evaluations: Dict[str, ControlEvaluation] = {}
    for r in resp_data.get("responses", []):
        domain = ControlDomain(r["domain"])
        key = domain.value
        if key not in evaluations:
            evaluations[key] = ControlEvaluation(
                control_id=f"CTRL-{key}",
                domain=domain,
                control_name=f"{key.replace('_', ' ').title()} Controls",
                description=f"Aggregated controls for {key}",
            )
        evaluations[key].questions.append(
            QuestionResponse(
                question_id=r["question_id"],
                domain=domain,
                question_text="",
                response=r.get("response", ""),
                evidence_provided=r.get("evidence_provided", False),
                evidence_description=r.get("evidence_description", ""),
                score=r.get("score", 0),
            )
        )

    # Calculate effectiveness per domain from average question scores
    for ev in evaluations.values():
        if ev.questions:
            avg = sum(q.score for q in ev.questions) / len(ev.questions)
            if avg >= 2.5:
                ev.effectiveness = ControlEffectiveness.FULLY_IMPLEMENTED
            elif avg >= 1.5:
                ev.effectiveness = ControlEffectiveness.LARGELY_IMPLEMENTED
            elif avg >= 0.5:
                ev.effectiveness = ControlEffectiveness.PARTIALLY_IMPLEMENTED
            else:
                ev.effectiveness = ControlEffectiveness.NOT_IMPLEMENTED

    findings = []
    for f_data in resp_data.get("findings", []):
        findings.append(Finding(
            finding_id=f_data["finding_id"],
            assessment_id=resp_data["assessment_id"],
            vendor_id=resp_data["vendor_id"],
            title=f_data["title"],
            description=f_data["description"],
            domain=ControlDomain(f_data["domain"]),
            severity=FindingSeverity(f_data["severity"]),
            status=FindingStatus.OPEN,
            remediation_plan=f_data.get("remediation_plan", ""),
            remediation_due_date=(
                datetime.fromisoformat(f_data["remediation_due_date"])
                if f_data.get("remediation_due_date") else None
            ),
        ))

    assessment = Assessment(
        assessment_id=resp_data["assessment_id"],
        vendor_id=resp_data["vendor_id"],
        assessment_type=AssessmentType(resp_data.get("assessment_type", "annual_review")),
        status=AssessmentStatus.APPROVED,
        assessor=resp_data.get("assessor", ""),
        reviewer=resp_data.get("reviewer", ""),
        control_evaluations=list(evaluations.values()),
        findings=findings,
        completed_date=datetime.utcnow(),
    )
    return assessment


# ─── Main Orchestration ──────────────────────────────────────────────────

def run_full_demo():
    """Run the complete vendor risk assessment demonstration."""

    print("=" * 70)
    print("  THIRD-PARTY VENDOR RISK ASSESSMENT FRAMEWORK")
    print("  Demo Execution")
    print("=" * 70)

    # 1. Load data
    print("\n[1/6] Loading vendor data and configuration...")
    config = load_config()
    vendors = load_sample_vendors()
    print(f"      Loaded {len(vendors)} vendors")

    # 2. Initialize engines
    print("[2/6] Initializing risk scoring engine...")
    scoring_engine = RiskScoringEngine()
    checklist_gen = ComplianceChecklistGenerator()
    report_gen = ReportGenerator(
        output_dir=config.get("report_output", {}).get("output_directory", "reports_output")
    )

    # 3. Assess each vendor
    assessments: Dict[str, Assessment] = {}
    scorecards: Dict[str, RiskScorecard] = {}

    # Load sample responses for VND-001
    resp_data = load_sample_responses()

    for vendor in vendors:
        print(f"\n[3/6] Assessing vendor: {vendor.name} ({vendor.vendor_id})")
        print(f"      Tier: {vendor.tier.name} | Data: {[d.value for d in vendor.data_classifications]}")

        # 3a. Inherent risk
        inherent = scoring_engine.calculate_inherent_risk(vendor)
        vendor.inherent_risk_score = inherent.overall_score
        print(f"      Inherent Risk Score: {inherent.overall_score:.1f} ({inherent.risk_level.value})")

        # 3b. Build assessment (use sample responses for VND-001, generate defaults for others)
        if vendor.vendor_id == resp_data.get("vendor_id"):
            assessment = build_assessment_from_responses(resp_data)
        else:
            # Generate a synthetic assessment for demo
            assessment = _generate_synthetic_assessment(vendor)

        assessment.calculate_domain_scores()
        assessment.calculate_overall_score()
        assessments[vendor.vendor_id] = assessment

        # 3c. Residual risk
        residual = scoring_engine.calculate_residual_risk(vendor, assessment, inherent)
        vendor.residual_risk_score = residual.overall_score
        print(f"      Control Score: {assessment.overall_score:.1f}%")
        print(f"      Residual Risk Score: {residual.overall_score:.1f} ({residual.risk_level.value})")
        print(f"      Findings: {len(assessment.findings)} ({len(assessment.get_critical_findings())} critical/high)")

        # 3d. Scorecard
        sc = scoring_engine.generate_scorecard(vendor, assessment)
        scorecards[vendor.vendor_id] = sc

    # 4. Compliance checklists
    print(f"\n[4/6] Generating compliance checklists...")
    for vendor in vendors:
        frameworks = []
        for req in vendor.regulatory_requirements:
            if "SOC" in req:
                frameworks.append(ComplianceFramework.SOC2_TYPE2)
            elif "ISO" in req:
                frameworks.append(ComplianceFramework.ISO_27001)
            elif "NIST" in req:
                frameworks.append(ComplianceFramework.NIST_CSF)
        if frameworks:
            checklist = checklist_gen.generate_checklist(vendor.tier, frameworks)
            total_items = sum(len(items) for items in checklist.values())
            print(f"      {vendor.name}: {total_items} checklist items across {len(frameworks)} frameworks")

    # 5. Generate reports
    print(f"\n[5/6] Generating reports...")
    for vendor in vendors:
        assessment = assessments[vendor.vendor_id]
        scorecard = scorecards.get(vendor.vendor_id)
        saved = report_gen.save_report(vendor, assessment, format="all", risk_scorecard=scorecard)
        for fmt, path in saved.items():
            print(f"      [{vendor.vendor_id}] {fmt}: {path}")

    # 6. Executive summary
    print(f"\n[6/6] Generating executive summary...")
    exec_summary = report_gen.generate_executive_summary(vendors, assessments)
    exec_path = os.path.join(
        config.get("report_output", {}).get("output_directory", "reports_output"),
        f"executive_summary_{datetime.utcnow().strftime('%Y%m%d')}.md",
    )
    os.makedirs(os.path.dirname(exec_path), exist_ok=True)
    with open(exec_path, "w") as f:
        f.write(exec_summary)
    print(f"      Executive Summary: {exec_path}")

    # Summary
    print("\n" + "=" * 70)
    print("  ASSESSMENT COMPLETE")
    print("=" * 70)
    print(f"\n  Vendors Assessed:  {len(vendors)}")
    high_risk = sum(1 for v in vendors if v.is_high_risk())
    print(f"  High-Risk Vendors: {high_risk}")
    total_findings = sum(len(a.findings) for a in assessments.values())
    print(f"  Total Findings:    {total_findings}")
    print(f"  Reports saved to:  {os.path.abspath(report_gen.output_dir)}/")
    print()


def _generate_synthetic_assessment(vendor: Vendor) -> Assessment:
    """Generate a synthetic assessment for demo purposes based on vendor tier."""
    import random
    random.seed(hash(vendor.vendor_id))

    # Higher tier → generally better controls (for demo realism)
    tier_base_scores = {
        VendorTier.TIER_1_CRITICAL: (2, 3),
        VendorTier.TIER_2_HIGH: (1, 3),
        VendorTier.TIER_3_MEDIUM: (1, 2),
        VendorTier.TIER_4_LOW: (0, 2),
    }
    low, high = tier_base_scores.get(vendor.tier, (1, 2))

    domains = [
        ControlDomain.GOVERNANCE,
        ControlDomain.ACCESS_CONTROL,
        ControlDomain.DATA_PROTECTION,
        ControlDomain.INCIDENT_RESPONSE,
        ControlDomain.BUSINESS_CONTINUITY,
        ControlDomain.NETWORK_SECURITY,
        ControlDomain.CHANGE_MANAGEMENT,
        ControlDomain.VULNERABILITY_MANAGEMENT,
    ]

    evaluations = []
    for domain in domains:
        eff_value = random.randint(low, high)
        evaluations.append(
            ControlEvaluation(
                control_id=f"CTRL-{domain.value}",
                domain=domain,
                control_name=f"{domain.value.replace('_', ' ').title()}",
                description=f"Synthetic control evaluation for {domain.value}",
                effectiveness=ControlEffectiveness(eff_value),
            )
        )

    findings = []
    severities = [FindingSeverity.LOW, FindingSeverity.MEDIUM, FindingSeverity.HIGH]
    num_findings = random.randint(0, 4)
    for i in range(num_findings):
        sev = random.choice(severities)
        findings.append(Finding(
            finding_id=f"FND-{vendor.vendor_id}-{i+1:03d}",
            assessment_id=f"ASM-{vendor.vendor_id}",
            vendor_id=vendor.vendor_id,
            title=f"Synthetic finding {i+1} for {vendor.name}",
            description=f"Auto-generated finding for demonstration.",
            domain=random.choice(domains),
            severity=sev,
            status=FindingStatus.OPEN,
            remediation_due_date=datetime.utcnow() + timedelta(days=random.randint(30, 120)),
        ))

    return Assessment(
        assessment_id=f"ASM-{vendor.vendor_id}",
        vendor_id=vendor.vendor_id,
        assessment_type=AssessmentType.ANNUAL_REVIEW,
        status=AssessmentStatus.APPROVED,
        assessor="Automated Assessment",
        reviewer="Risk Committee",
        control_evaluations=evaluations,
        findings=findings,
        completed_date=datetime.utcnow(),
    )


if __name__ == "__main__":
    run_full_demo()
