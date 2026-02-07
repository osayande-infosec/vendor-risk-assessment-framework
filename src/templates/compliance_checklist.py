"""
Compliance Checklist Template
=============================
Pre-built compliance checklists mapped to major regulatory frameworks
(SOC 2, ISO 27001, NIST CSF, GDPR, HIPAA, PCI-DSS) for vendor evaluations.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional
from datetime import datetime

from src.models.vendor import VendorTier, DataClassification


# ─── Compliance Framework Definitions ─────────────────────────────────────

class ComplianceFramework(str, Enum):
    SOC2_TYPE2   = "SOC 2 Type II"
    ISO_27001    = "ISO 27001:2022"
    NIST_CSF     = "NIST CSF 2.0"
    GDPR         = "GDPR"
    HIPAA        = "HIPAA"
    PCI_DSS      = "PCI-DSS v4.0"
    CIS_CONTROLS = "CIS Controls v8"
    CCPA         = "CCPA"


class ChecklistItemStatus(str, Enum):
    NOT_STARTED  = "not_started"
    IN_PROGRESS  = "in_progress"
    COMPLIANT    = "compliant"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"
    PARTIAL      = "partially_compliant"


class EvidenceType(str, Enum):
    CERTIFICATION  = "certification"
    AUDIT_REPORT   = "audit_report"
    POLICY_DOC     = "policy_document"
    SCREENSHOT     = "screenshot"
    ATTESTATION    = "self_attestation"
    PENETRATION_TEST = "penetration_test"
    INTERVIEW      = "interview_notes"
    CONFIGURATION  = "configuration_export"


@dataclass
class ChecklistItem:
    """Single item in a compliance checklist."""
    item_id: str
    framework: ComplianceFramework
    control_reference: str
    requirement: str
    description: str
    status: ChecklistItemStatus = ChecklistItemStatus.NOT_STARTED
    evidence_types_accepted: List[EvidenceType] = field(default_factory=list)
    evidence_provided: List[str] = field(default_factory=list)
    assessor_notes: str = ""
    vendor_response: str = ""
    risk_if_non_compliant: str = "Medium"
    remediation_deadline: Optional[str] = None
    tier_applicability: List[VendorTier] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "item_id": self.item_id,
            "framework": self.framework.value,
            "control_reference": self.control_reference,
            "requirement": self.requirement,
            "description": self.description,
            "status": self.status.value,
            "evidence_provided": self.evidence_provided,
            "assessor_notes": self.assessor_notes,
            "risk_if_non_compliant": self.risk_if_non_compliant,
        }


# ─── SOC 2 Type II Checklist ─────────────────────────────────────────────

SOC2_CHECKLIST: List[ChecklistItem] = [
    ChecklistItem(
        item_id="SOC2-CC1.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC1.1",
        requirement="Integrity and Ethical Values",
        description="The entity demonstrates a commitment to integrity and ethical values.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.ATTESTATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="SOC2-CC1.2",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC1.2",
        requirement="Board Independence and Oversight",
        description="The board of directors demonstrates independence from management and exercises oversight.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="Medium",
        tier_applicability=[VendorTier.TIER_1_CRITICAL],
    ),
    ChecklistItem(
        item_id="SOC2-CC2.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC2.1",
        requirement="Information Flow",
        description="Entity obtains or generates relevant, quality information to support internal control.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="Medium",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="SOC2-CC3.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC3.1",
        requirement="Risk Assessment Process",
        description="Entity specifies objectives and identifies and assesses risks related to objectives.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="SOC2-CC5.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC5.1",
        requirement="Control Activities",
        description="Entity selects and develops control activities that contribute to the mitigation of risks.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="SOC2-CC6.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC6.1",
        requirement="Logical and Physical Access Controls",
        description="Entity implements logical and physical access security policies for protected information assets.",
        evidence_types_accepted=[EvidenceType.CONFIGURATION, EvidenceType.SCREENSHOT, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="Critical",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="SOC2-CC6.6",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC6.6",
        requirement="System Operations Security",
        description="Entity implements controls to prevent or detect unauthorized access through system boundaries.",
        evidence_types_accepted=[EvidenceType.PENETRATION_TEST, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="Critical",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="SOC2-CC7.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC7.1",
        requirement="Change Management",
        description="Entity monitors system components for anomalies and events that represent security incidents.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="SOC2-CC8.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC8.1",
        requirement="Change Management Controls",
        description="Entity authorizes, designs, develops, configures, tests, and implements changes to infrastructure.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="SOC2-CC9.1",
        framework=ComplianceFramework.SOC2_TYPE2,
        control_reference="CC9.1",
        requirement="Risk Mitigation",
        description="Entity identifies, selects, and develops risk mitigation activities for risks.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
]


# ─── ISO 27001 Checklist ─────────────────────────────────────────────────

ISO27001_CHECKLIST: List[ChecklistItem] = [
    ChecklistItem(
        item_id="ISO-A5.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.5.1",
        requirement="Policies for Information Security",
        description="A set of policies for information security shall be defined and approved by management.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CERTIFICATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="ISO-A6.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.6.1",
        requirement="Internal Organization",
        description="Information security roles and responsibilities shall be defined and allocated.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.ATTESTATION],
        risk_if_non_compliant="Medium",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="ISO-A8.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.8.1",
        requirement="Asset Management",
        description="Assets associated with information and processing facilities shall be identified and managed.",
        evidence_types_accepted=[EvidenceType.CONFIGURATION, EvidenceType.POLICY_DOC],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="ISO-A9.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.9.1",
        requirement="Access Control Policy",
        description="An access control policy shall be established based on business and security requirements.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="Critical",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="ISO-A10.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.10.1",
        requirement="Cryptographic Controls",
        description="A policy on the use of cryptographic controls for protection of information shall be developed.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="ISO-A12.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.12.1",
        requirement="Operational Security",
        description="Operating procedures shall be documented and made available to all users who need them.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CONFIGURATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="ISO-A16.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.16.1",
        requirement="Incident Management",
        description="Management responsibilities shall be established to ensure a consistent approach to security incidents.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="Critical",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="ISO-A18.1",
        framework=ComplianceFramework.ISO_27001,
        control_reference="A.18.1",
        requirement="Compliance with Legal Requirements",
        description="All relevant statutory, regulatory and contractual requirements shall be identified.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.CERTIFICATION],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
]


# ─── NIST CSF Checklist ──────────────────────────────────────────────────

NIST_CSF_CHECKLIST: List[ChecklistItem] = [
    ChecklistItem(
        item_id="NIST-ID.AM",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="ID.AM",
        requirement="Asset Management",
        description="Data, personnel, devices, systems, and facilities are identified and managed.",
        evidence_types_accepted=[EvidenceType.CONFIGURATION, EvidenceType.POLICY_DOC],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="NIST-ID.RA",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="ID.RA",
        requirement="Risk Assessment",
        description="The organization understands cybersecurity risks to operations, assets, and individuals.",
        evidence_types_accepted=[EvidenceType.AUDIT_REPORT, EvidenceType.POLICY_DOC],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="NIST-PR.AC",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="PR.AC",
        requirement="Identity Management and Access Control",
        description="Access to physical and logical assets is managed and limited to authorized users.",
        evidence_types_accepted=[EvidenceType.CONFIGURATION, EvidenceType.POLICY_DOC],
        risk_if_non_compliant="Critical",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="NIST-PR.DS",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="PR.DS",
        requirement="Data Security",
        description="Information and records are managed consistent with the organization's risk strategy.",
        evidence_types_accepted=[EvidenceType.CONFIGURATION, EvidenceType.POLICY_DOC],
        risk_if_non_compliant="Critical",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="NIST-DE.CM",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="DE.CM",
        requirement="Security Continuous Monitoring",
        description="Information system and assets are monitored to identify cybersecurity events.",
        evidence_types_accepted=[EvidenceType.CONFIGURATION, EvidenceType.SCREENSHOT],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
    ChecklistItem(
        item_id="NIST-RS.RP",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="RS.RP",
        requirement="Response Planning",
        description="Response processes and procedures are executed and maintained.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
    ),
    ChecklistItem(
        item_id="NIST-RC.RP",
        framework=ComplianceFramework.NIST_CSF,
        control_reference="RC.RP",
        requirement="Recovery Planning",
        description="Recovery processes and procedures are executed and maintained.",
        evidence_types_accepted=[EvidenceType.POLICY_DOC, EvidenceType.AUDIT_REPORT],
        risk_if_non_compliant="High",
        tier_applicability=[VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
    ),
]


# ─── Framework Registry ──────────────────────────────────────────────────

FRAMEWORK_CHECKLISTS: Dict[ComplianceFramework, List[ChecklistItem]] = {
    ComplianceFramework.SOC2_TYPE2: SOC2_CHECKLIST,
    ComplianceFramework.ISO_27001: ISO27001_CHECKLIST,
    ComplianceFramework.NIST_CSF: NIST_CSF_CHECKLIST,
}


# ─── Checklist Generator ─────────────────────────────────────────────────

class ComplianceChecklistGenerator:
    """Generates customized compliance checklists per vendor and framework."""

    def __init__(self):
        self.frameworks = FRAMEWORK_CHECKLISTS

    def generate_checklist(
        self,
        vendor_tier: VendorTier,
        frameworks: List[ComplianceFramework],
        data_classification: Optional[DataClassification] = None,
    ) -> Dict[str, List[Dict]]:
        """Generate a filtered compliance checklist for a vendor assessment."""
        result: Dict[str, List[Dict]] = {}

        for framework in frameworks:
            items = self.frameworks.get(framework, [])
            filtered = [
                item.to_dict()
                for item in items
                if vendor_tier in item.tier_applicability
            ]
            # Elevate risk for high-classification data
            if data_classification in (DataClassification.CONFIDENTIAL, DataClassification.RESTRICTED):
                for item in filtered:
                    if item["risk_if_non_compliant"] == "Medium":
                        item["risk_if_non_compliant"] = "High"

            result[framework.value] = filtered

        return result

    def get_framework_summary(self, framework: ComplianceFramework) -> Dict:
        """Return a summary of controls for a given framework."""
        items = self.frameworks.get(framework, [])
        return {
            "framework": framework.value,
            "total_controls": len(items),
            "control_references": [i.control_reference for i in items],
            "evidence_types_needed": list(
                {et.value for item in items for et in item.evidence_types_accepted}
            ),
        }

    def calculate_compliance_score(
        self, checklist_items: List[ChecklistItem]
    ) -> Dict:
        """Calculate compliance score from assessed checklist items."""
        total = len(checklist_items)
        if total == 0:
            return {"score": 0.0, "status": "No items assessed"}

        status_counts = {}
        for item in checklist_items:
            status_counts[item.status.value] = status_counts.get(item.status.value, 0) + 1

        compliant = status_counts.get(ChecklistItemStatus.COMPLIANT.value, 0)
        partial = status_counts.get(ChecklistItemStatus.PARTIAL.value, 0)
        na_count = status_counts.get(ChecklistItemStatus.NOT_APPLICABLE.value, 0)

        applicable = total - na_count
        if applicable == 0:
            return {"score": 100.0, "status": "All items not applicable"}

        score = ((compliant + (partial * 0.5)) / applicable) * 100

        return {
            "score": round(score, 2),
            "total_items": total,
            "applicable_items": applicable,
            "compliant": compliant,
            "partially_compliant": partial,
            "non_compliant": status_counts.get(ChecklistItemStatus.NON_COMPLIANT.value, 0),
            "not_started": status_counts.get(ChecklistItemStatus.NOT_STARTED.value, 0),
            "not_applicable": na_count,
            "status": "Compliant" if score >= 80 else "Needs Improvement" if score >= 60 else "Non-Compliant",
        }
