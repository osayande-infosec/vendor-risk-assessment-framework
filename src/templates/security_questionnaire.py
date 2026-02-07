"""
Security Questionnaire Template
===============================
Generates comprehensive vendor security questionnaires aligned
to control frameworks with configurable depth by vendor tier.
"""

from typing import Dict, List, Optional

from src.models.vendor import VendorTier, DataClassification
from src.models.assessment import ControlDomain, QuestionResponse


# ─── Questionnaire Question Bank ──────────────────────────────────────────

QUESTION_BANK: Dict[ControlDomain, List[Dict]] = {
    ControlDomain.GOVERNANCE: [
        {
            "id": "GOV-001",
            "text": "Does your organization have a formally documented Information Security Policy?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "GOV-002",
            "text": "Is there a designated Chief Information Security Officer (CISO) or equivalent role?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 1.5,
            "evidence_required": False,
        },
        {
            "id": "GOV-003",
            "text": "How frequently are security policies reviewed and updated?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 1.0,
            "evidence_required": True,
        },
        {
            "id": "GOV-004",
            "text": "Does your organization conduct regular security risk assessments?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 1.5,
            "evidence_required": True,
        },
        {
            "id": "GOV-005",
            "text": "Is security awareness training mandatory for all employees? Provide training completion rates.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 1.0,
            "evidence_required": True,
        },
    ],
    ControlDomain.ACCESS_CONTROL: [
        {
            "id": "AC-001",
            "text": "Do you enforce multi-factor authentication (MFA) for all administrative and privileged access?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 3.0,
            "evidence_required": True,
        },
        {
            "id": "AC-002",
            "text": "Describe your access control model (RBAC, ABAC, etc.) and how access permissions are managed.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "AC-003",
            "text": "How frequently are user access rights reviewed? Describe your access recertification process.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "AC-004",
            "text": "What is your process for onboarding and offboarding user access? What is the SLA for access removal?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 1.5,
            "evidence_required": False,
        },
        {
            "id": "AC-005",
            "text": "Do you use a Privileged Access Management (PAM) solution? Describe your privileged access controls.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.5,
            "evidence_required": True,
        },
    ],
    ControlDomain.DATA_PROTECTION: [
        {
            "id": "DP-001",
            "text": "Describe your data classification scheme and how data is classified and labeled.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "DP-002",
            "text": "What Data Loss Prevention (DLP) controls are implemented?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.5,
            "evidence_required": True,
        },
        {
            "id": "DP-003",
            "text": "Describe your data backup and recovery procedures including RPO/RTO targets.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "DP-004",
            "text": "What is your data retention and secure disposal policy?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 1.5,
            "evidence_required": True,
        },
        {
            "id": "DP-005",
            "text": "Where is data stored geographically? Are there any cross-border data transfers?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 2.0,
            "evidence_required": False,
        },
    ],
    ControlDomain.ENCRYPTION: [
        {
            "id": "ENC-001",
            "text": "Is all data encrypted at rest? Specify algorithms and key lengths used.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.5,
            "evidence_required": True,
        },
        {
            "id": "ENC-002",
            "text": "Is all data encrypted in transit? What TLS versions and cipher suites are supported?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 2.5,
            "evidence_required": True,
        },
        {
            "id": "ENC-003",
            "text": "Describe your encryption key management practices (generation, rotation, storage, destruction).",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.0,
            "evidence_required": True,
        },
    ],
    ControlDomain.NETWORK_SECURITY: [
        {
            "id": "NET-001",
            "text": "Describe your network architecture including segmentation, firewalls, and DMZ configuration.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "NET-002",
            "text": "Do you employ intrusion detection/prevention systems (IDS/IPS)?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 1.5,
            "evidence_required": False,
        },
        {
            "id": "NET-003",
            "text": "How frequently are penetration tests conducted? Share the most recent executive summary.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.5,
            "evidence_required": True,
        },
    ],
    ControlDomain.INCIDENT_RESPONSE: [
        {
            "id": "IR-001",
            "text": "Do you have a formally documented Incident Response Plan? When was it last tested?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.5,
            "evidence_required": True,
        },
        {
            "id": "IR-002",
            "text": "What is your breach notification timeline? How will our organization be notified?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 3.0,
            "evidence_required": True,
        },
        {
            "id": "IR-003",
            "text": "Have you experienced any security breaches or incidents in the past 24 months? If so, describe.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 3.0,
            "evidence_required": False,
        },
    ],
    ControlDomain.BUSINESS_CONTINUITY: [
        {
            "id": "BC-001",
            "text": "Do you have a Business Continuity Plan (BCP) and Disaster Recovery Plan (DRP)?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "BC-002",
            "text": "What are your defined Recovery Time Objective (RTO) and Recovery Point Objective (RPO)?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.5,
            "evidence_required": True,
        },
        {
            "id": "BC-003",
            "text": "When was the BCP/DRP last tested and what were the results?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.0,
            "evidence_required": True,
        },
    ],
    ControlDomain.VULNERABILITY_MANAGEMENT: [
        {
            "id": "VM-001",
            "text": "Describe your vulnerability management program including scanning frequency and tools used.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "VM-002",
            "text": "What are your SLAs for patching critical, high, medium, and low vulnerabilities?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.0,
            "evidence_required": True,
        },
    ],
    ControlDomain.COMPLIANCE: [
        {
            "id": "COMP-001",
            "text": "List your current security certifications and compliance attestations (SOC 2, ISO 27001, etc.).",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 2.5,
            "evidence_required": True,
        },
        {
            "id": "COMP-002",
            "text": "Provide the most recent SOC 2 Type II report or equivalent audit report.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 3.0,
            "evidence_required": True,
        },
    ],
    ControlDomain.CLOUD_SECURITY: [
        {
            "id": "CLD-001",
            "text": "Which cloud service providers do you use? Describe your shared responsibility model.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": False,
        },
        {
            "id": "CLD-002",
            "text": "Do you use a Cloud Security Posture Management (CSPM) tool? Describe configuration management.",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 1.5,
            "evidence_required": True,
        },
    ],
    ControlDomain.PRIVACY: [
        {
            "id": "PRV-001",
            "text": "Do you have a formally documented Privacy Policy? How is personal data processed?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM, VendorTier.TIER_4_LOW],
            "weight": 2.0,
            "evidence_required": True,
        },
        {
            "id": "PRV-002",
            "text": "What data subject rights processes are in place (access, deletion, portability)?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.0,
            "evidence_required": True,
        },
    ],
    ControlDomain.THIRD_PARTY_MANAGEMENT: [
        {
            "id": "TPM-001",
            "text": "Do you use subcontractors or fourth parties to deliver services? If so, how are they managed?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH, VendorTier.TIER_3_MEDIUM],
            "weight": 2.0,
            "evidence_required": False,
        },
        {
            "id": "TPM-002",
            "text": "Will you notify us before engaging new subcontractors that will access our data?",
            "tier_applicability": [VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH],
            "weight": 2.5,
            "evidence_required": False,
        },
    ],
}


class SecurityQuestionnaire:
    """
    Generates tier-appropriate security questionnaires for vendor assessments.
    """

    def __init__(self, question_bank: Optional[Dict] = None):
        self.question_bank = question_bank or QUESTION_BANK

    def generate_questionnaire(
        self,
        vendor_tier: VendorTier,
        data_classifications: Optional[List[DataClassification]] = None,
        domains: Optional[List[ControlDomain]] = None,
    ) -> List[QuestionResponse]:
        """
        Generate a questionnaire tailored to vendor tier and data sensitivity.
        
        Args:
            vendor_tier: Vendor risk tier
            data_classifications: Types of data accessed (adds domain-specific questions)
            domains: Specific domains to include. All applicable if None.
            
        Returns:
            List of QuestionResponse objects ready for distribution
        """
        questions = []
        
        for domain, domain_questions in self.question_bank.items():
            if domains and domain not in domains:
                continue
            
            for q in domain_questions:
                if vendor_tier in q["tier_applicability"]:
                    question = QuestionResponse(
                        question_id=q["id"],
                        domain=domain,
                        question_text=q["text"],
                        weight=q["weight"],
                    )
                    questions.append(question)
        
        # Add data-specific questions
        if data_classifications:
            questions.extend(self._get_data_specific_questions(data_classifications))
        
        return questions

    def get_question_count_by_tier(self) -> Dict[str, int]:
        """Return the total question count per vendor tier."""
        counts = {}
        for tier in VendorTier:
            count = sum(
                1
                for domain_questions in self.question_bank.values()
                for q in domain_questions
                if tier in q["tier_applicability"]
            )
            counts[tier.name] = count
        return counts

    def _get_data_specific_questions(
        self, classifications: List[DataClassification]
    ) -> List[QuestionResponse]:
        """Generate additional questions based on data types accessed."""
        extra = []
        
        if DataClassification.PII in classifications:
            extra.append(QuestionResponse(
                question_id="DATA-PII-001",
                domain=ControlDomain.PRIVACY,
                question_text="Describe specific controls for protecting Personally Identifiable Information (PII) including pseudonymization and anonymization techniques.",
                weight=3.0,
            ))
        
        if DataClassification.PHI in classifications:
            extra.append(QuestionResponse(
                question_id="DATA-PHI-001",
                domain=ControlDomain.COMPLIANCE,
                question_text="Describe HIPAA compliance controls including Business Associate Agreement (BAA) status and PHI handling procedures.",
                weight=3.0,
            ))
        
        if DataClassification.PCI in classifications:
            extra.append(QuestionResponse(
                question_id="DATA-PCI-001",
                domain=ControlDomain.COMPLIANCE,
                question_text="Provide your most recent PCI DSS Attestation of Compliance (AOC). What is your PCI compliance level?",
                weight=3.0,
            ))
        
        if DataClassification.RESTRICTED in classifications:
            extra.append(QuestionResponse(
                question_id="DATA-RESTR-001",
                domain=ControlDomain.DATA_PROTECTION,
                question_text="Describe enhanced controls for handling restricted/classified data including access logging, DLP, and secure processing environments.",
                weight=3.0,
            ))
        
        return extra

    def export_questionnaire_text(
        self, questions: List[QuestionResponse]
    ) -> str:
        """Export questionnaire as formatted text for distribution."""
        output = []
        output.append("=" * 80)
        output.append("THIRD-PARTY VENDOR SECURITY QUESTIONNAIRE")
        output.append("=" * 80)
        output.append("")
        output.append("Instructions: Please answer each question thoroughly.")
        output.append("Provide evidence documents where indicated.")
        output.append("Mark N/A for questions that do not apply with justification.")
        output.append("")
        
        current_domain = None
        for q in questions:
            if q.domain != current_domain:
                current_domain = q.domain
                output.append("-" * 60)
                output.append(f"DOMAIN: {current_domain.value.upper().replace('_', ' ')}")
                output.append("-" * 60)
                output.append("")
            
            output.append(f"[{q.question_id}] {q.question_text}")
            output.append(f"   Response: _______________________________________________")
            output.append(f"   Evidence Attached: [ ] Yes  [ ] No  [ ] N/A")
            output.append("")
        
        output.append("=" * 80)
        output.append(f"Total Questions: {len(questions)}")
        output.append("=" * 80)
        
        return "\n".join(output)
