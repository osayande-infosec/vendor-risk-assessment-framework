"""
Assessment Data Model
====================
Defines the assessment entity, questionnaire responses, and control evaluations.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional


class AssessmentType(Enum):
    """Types of vendor assessments."""
    INITIAL = "initial"
    ANNUAL_REVIEW = "annual_review"
    TRIGGERED = "triggered"           # Event-triggered reassessment
    CONTINUOUS = "continuous"          # Continuous monitoring check
    OFFBOARDING = "offboarding"


class AssessmentStatus(Enum):
    """Assessment workflow status."""
    DRAFT = "draft"
    QUESTIONNAIRE_SENT = "questionnaire_sent"
    QUESTIONNAIRE_RECEIVED = "questionnaire_received"
    UNDER_REVIEW = "under_review"
    EVIDENCE_REQUESTED = "evidence_requested"
    EVIDENCE_RECEIVED = "evidence_received"
    SCORING_IN_PROGRESS = "scoring_in_progress"
    REMEDIATION_REQUIRED = "remediation_required"
    REMEDIATION_IN_PROGRESS = "remediation_in_progress"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    CLOSED = "closed"


class ControlDomain(Enum):
    """Security control assessment domains (aligned with ISO 27001 / NIST CSF)."""
    GOVERNANCE = "governance"
    ACCESS_CONTROL = "access_control"
    ASSET_MANAGEMENT = "asset_management"
    DATA_PROTECTION = "data_protection"
    ENCRYPTION = "encryption"
    NETWORK_SECURITY = "network_security"
    ENDPOINT_SECURITY = "endpoint_security"
    APPLICATION_SECURITY = "application_security"
    INCIDENT_RESPONSE = "incident_response"
    BUSINESS_CONTINUITY = "business_continuity"
    CHANGE_MANAGEMENT = "change_management"
    VULNERABILITY_MANAGEMENT = "vulnerability_management"
    PHYSICAL_SECURITY = "physical_security"
    HUMAN_RESOURCES = "human_resources"
    COMPLIANCE = "compliance"
    THIRD_PARTY_MANAGEMENT = "third_party_management"
    LOGGING_MONITORING = "logging_monitoring"
    CLOUD_SECURITY = "cloud_security"
    PRIVACY = "privacy"


class ControlEffectiveness(Enum):
    """Rating for how effective a control implementation is."""
    NOT_IMPLEMENTED = 0
    PARTIALLY_IMPLEMENTED = 1
    LARGELY_IMPLEMENTED = 2
    FULLY_IMPLEMENTED = 3
    NOT_APPLICABLE = -1


class FindingSeverity(Enum):
    """Severity of assessment findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class FindingStatus(Enum):
    """Status of assessment findings."""
    OPEN = "open"
    IN_REMEDIATION = "in_remediation"
    REMEDIATED = "remediated"
    RISK_ACCEPTED = "risk_accepted"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


@dataclass
class QuestionResponse:
    """A single questionnaire question and response."""
    question_id: str
    domain: ControlDomain
    question_text: str
    response: str = ""
    evidence_provided: bool = False
    evidence_description: str = ""
    evidence_attachments: List[str] = field(default_factory=list)
    reviewer_notes: str = ""
    score: int = 0  # 0-3 effectiveness rating
    weight: float = 1.0  # Weight for scoring


@dataclass
class ControlEvaluation:
    """Evaluation of a single security control."""
    control_id: str
    domain: ControlDomain
    control_name: str
    description: str
    effectiveness: ControlEffectiveness = ControlEffectiveness.NOT_IMPLEMENTED
    evidence_reviewed: bool = False
    notes: str = ""
    questions: List[QuestionResponse] = field(default_factory=list)

    def get_domain_score(self) -> float:
        """Calculate the control's effectiveness score as a percentage."""
        if self.effectiveness == ControlEffectiveness.NOT_APPLICABLE:
            return -1.0
        return (self.effectiveness.value / 3.0) * 100


@dataclass
class Finding:
    """A finding identified during assessment."""
    finding_id: str
    assessment_id: str
    vendor_id: str
    title: str
    description: str
    domain: ControlDomain
    severity: FindingSeverity
    status: FindingStatus = FindingStatus.OPEN
    remediation_plan: str = ""
    remediation_due_date: Optional[datetime] = None
    remediation_completed_date: Optional[datetime] = None
    risk_acceptance_justification: str = ""
    assigned_to: str = ""
    created_date: datetime = field(default_factory=datetime.utcnow)
    updated_date: datetime = field(default_factory=datetime.utcnow)

    def is_overdue(self) -> bool:
        """Check if finding remediation is overdue."""
        if self.status in (FindingStatus.REMEDIATED, FindingStatus.CLOSED, FindingStatus.RISK_ACCEPTED):
            return False
        if self.remediation_due_date and datetime.utcnow() > self.remediation_due_date:
            return True
        return False

    def to_dict(self) -> Dict:
        return {
            "finding_id": self.finding_id,
            "assessment_id": self.assessment_id,
            "vendor_id": self.vendor_id,
            "title": self.title,
            "description": self.description,
            "domain": self.domain.value,
            "severity": self.severity.value,
            "status": self.status.value,
            "remediation_plan": self.remediation_plan,
            "remediation_due_date": self.remediation_due_date.isoformat() if self.remediation_due_date else None,
            "assigned_to": self.assigned_to,
            "is_overdue": self.is_overdue(),
            "created_date": self.created_date.isoformat(),
        }


@dataclass
class Assessment:
    """
    Complete vendor risk assessment entity.
    
    Tracks the full lifecycle of a vendor assessment from questionnaire
    distribution through scoring, findings, and remediation.
    """
    assessment_id: str
    vendor_id: str
    assessment_type: AssessmentType
    status: AssessmentStatus = AssessmentStatus.DRAFT
    assessor: str = ""
    reviewer: str = ""
    approver: str = ""
    
    # Dates
    initiated_date: datetime = field(default_factory=datetime.utcnow)
    questionnaire_sent_date: Optional[datetime] = None
    questionnaire_received_date: Optional[datetime] = None
    review_started_date: Optional[datetime] = None
    completed_date: Optional[datetime] = None
    approved_date: Optional[datetime] = None
    
    # Assessment content
    control_evaluations: List[ControlEvaluation] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    
    # Scores
    overall_score: float = 0.0
    domain_scores: Dict[str, float] = field(default_factory=dict)
    inherent_risk_score: float = 0.0
    residual_risk_score: float = 0.0
    
    # Metadata
    notes: str = ""
    framework_version: str = "1.0"
    metadata: Dict = field(default_factory=dict)

    def calculate_domain_scores(self) -> Dict[str, float]:
        """Calculate average score per control domain."""
        domain_scores = {}
        domain_controls = {}
        
        for evaluation in self.control_evaluations:
            domain = evaluation.domain.value
            score = evaluation.get_domain_score()
            
            if score < 0:  # Skip N/A
                continue
            
            if domain not in domain_scores:
                domain_scores[domain] = 0.0
                domain_controls[domain] = 0
            
            domain_scores[domain] += score
            domain_controls[domain] += 1
        
        for domain in domain_scores:
            if domain_controls[domain] > 0:
                domain_scores[domain] /= domain_controls[domain]
        
        self.domain_scores = domain_scores
        return domain_scores

    def calculate_overall_score(self) -> float:
        """Calculate weighted overall assessment score."""
        if not self.domain_scores:
            self.calculate_domain_scores()
        
        if not self.domain_scores:
            return 0.0
        
        total = sum(self.domain_scores.values())
        self.overall_score = total / len(self.domain_scores)
        return self.overall_score

    def get_critical_findings(self) -> List[Finding]:
        """Return all critical and high severity findings."""
        return [
            f for f in self.findings
            if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
            and f.status not in (FindingStatus.CLOSED, FindingStatus.REMEDIATED)
        ]

    def get_overdue_findings(self) -> List[Finding]:
        """Return all overdue findings."""
        return [f for f in self.findings if f.is_overdue()]

    def get_risk_rating(self) -> str:
        """Return risk rating based on overall score."""
        score = self.overall_score or self.calculate_overall_score()
        if score >= 85:
            return "LOW"
        elif score >= 70:
            return "MEDIUM"
        elif score >= 50:
            return "HIGH"
        else:
            return "CRITICAL"

    def to_dict(self) -> Dict:
        return {
            "assessment_id": self.assessment_id,
            "vendor_id": self.vendor_id,
            "assessment_type": self.assessment_type.value,
            "status": self.status.value,
            "assessor": self.assessor,
            "reviewer": self.reviewer,
            "initiated_date": self.initiated_date.isoformat(),
            "completed_date": self.completed_date.isoformat() if self.completed_date else None,
            "overall_score": self.overall_score,
            "domain_scores": self.domain_scores,
            "risk_rating": self.get_risk_rating(),
            "total_findings": len(self.findings),
            "critical_findings": len(self.get_critical_findings()),
            "overdue_findings": len(self.get_overdue_findings()),
        }
