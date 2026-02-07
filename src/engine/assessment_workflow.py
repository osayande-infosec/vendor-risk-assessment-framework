"""
Assessment Workflow Engine
=========================
Manages the lifecycle of vendor risk assessments from initiation
through completion, including state transitions and notifications.
"""

import uuid
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional

from src.models.vendor import Vendor, VendorTier, VendorStatus
from src.models.assessment import (
    Assessment,
    AssessmentType,
    AssessmentStatus,
    ControlEvaluation,
    Finding,
    FindingSeverity,
    FindingStatus,
)


# ─── State Transition Rules ──────────────────────────────────────────────

VALID_TRANSITIONS: Dict[AssessmentStatus, List[AssessmentStatus]] = {
    AssessmentStatus.DRAFT: [
        AssessmentStatus.QUESTIONNAIRE_SENT,
    ],
    AssessmentStatus.QUESTIONNAIRE_SENT: [
        AssessmentStatus.QUESTIONNAIRE_RECEIVED,
        AssessmentStatus.DRAFT,  # Allow recall
    ],
    AssessmentStatus.QUESTIONNAIRE_RECEIVED: [
        AssessmentStatus.UNDER_REVIEW,
    ],
    AssessmentStatus.UNDER_REVIEW: [
        AssessmentStatus.EVIDENCE_REQUESTED,
        AssessmentStatus.SCORING_IN_PROGRESS,
    ],
    AssessmentStatus.EVIDENCE_REQUESTED: [
        AssessmentStatus.EVIDENCE_RECEIVED,
        AssessmentStatus.UNDER_REVIEW,
    ],
    AssessmentStatus.EVIDENCE_RECEIVED: [
        AssessmentStatus.UNDER_REVIEW,
        AssessmentStatus.SCORING_IN_PROGRESS,
    ],
    AssessmentStatus.SCORING_IN_PROGRESS: [
        AssessmentStatus.REMEDIATION_REQUIRED,
        AssessmentStatus.PENDING_APPROVAL,
    ],
    AssessmentStatus.REMEDIATION_REQUIRED: [
        AssessmentStatus.REMEDIATION_IN_PROGRESS,
    ],
    AssessmentStatus.REMEDIATION_IN_PROGRESS: [
        AssessmentStatus.SCORING_IN_PROGRESS,  # Re-score after remediation
        AssessmentStatus.PENDING_APPROVAL,      # Accept remaining risk
    ],
    AssessmentStatus.PENDING_APPROVAL: [
        AssessmentStatus.APPROVED,
        AssessmentStatus.REJECTED,
    ],
    AssessmentStatus.REJECTED: [
        AssessmentStatus.UNDER_REVIEW,          # Send back for rework
        AssessmentStatus.REMEDIATION_REQUIRED,
    ],
    AssessmentStatus.APPROVED: [
        AssessmentStatus.CLOSED,
    ],
    AssessmentStatus.CLOSED: [],
}

# Assessment frequency by vendor tier (in days)
ASSESSMENT_FREQUENCY: Dict[VendorTier, int] = {
    VendorTier.TIER_1_CRITICAL: 90,    # Quarterly
    VendorTier.TIER_2_HIGH: 180,       # Semi-annually
    VendorTier.TIER_3_MEDIUM: 365,     # Annually
    VendorTier.TIER_4_LOW: 730,        # Biennially
}

# Remediation SLA by finding severity (in days)
REMEDIATION_SLA: Dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 14,
    FindingSeverity.HIGH: 30,
    FindingSeverity.MEDIUM: 60,
    FindingSeverity.LOW: 90,
    FindingSeverity.INFORMATIONAL: 180,
}


class WorkflowError(Exception):
    """Custom exception for workflow violations."""
    pass


class AssessmentWorkflowEngine:
    """
    Manages the end-to-end assessment workflow.
    
    Handles state transitions, SLA tracking, notifications,
    and assessment lifecycle management.
    """

    def __init__(self, notification_handler: Optional[Callable] = None):
        """
        Initialize workflow engine.
        
        Args:
            notification_handler: Optional callback for sending notifications.
                Signature: (event: str, data: dict) -> None
        """
        self.notification_handler = notification_handler or self._default_notification
        self.audit_log: List[Dict] = []

    # ─── Assessment Lifecycle ─────────────────────────────────────────

    def initiate_assessment(
        self,
        vendor: Vendor,
        assessment_type: AssessmentType,
        assessor: str,
        reviewer: str = "",
        approver: str = "",
    ) -> Assessment:
        """
        Create a new assessment for a vendor.
        
        Args:
            vendor: Vendor to assess
            assessment_type: Type of assessment
            assessor: Person conducting the assessment
            reviewer: Person reviewing the assessment
            approver: Person approving the assessment
            
        Returns:
            New Assessment in DRAFT status
        """
        assessment = Assessment(
            assessment_id=f"ASMT-{uuid.uuid4().hex[:8].upper()}",
            vendor_id=vendor.vendor_id,
            assessment_type=assessment_type,
            status=AssessmentStatus.DRAFT,
            assessor=assessor,
            reviewer=reviewer,
            approver=approver,
        )
        
        self._log_event(
            "assessment_initiated",
            assessment.assessment_id,
            vendor.vendor_id,
            f"Assessment initiated by {assessor}",
        )
        
        self.notification_handler("assessment_initiated", {
            "assessment_id": assessment.assessment_id,
            "vendor_name": vendor.name,
            "type": assessment_type.value,
            "assessor": assessor,
        })
        
        return assessment

    def transition_status(
        self,
        assessment: Assessment,
        new_status: AssessmentStatus,
        actor: str,
        notes: str = "",
    ) -> Assessment:
        """
        Transition an assessment to a new status.
        
        Validates the transition against allowed state transitions
        and logs the change.
        
        Args:
            assessment: Assessment to update
            new_status: Target status
            actor: Person performing the transition
            notes: Optional notes for the transition
            
        Returns:
            Updated Assessment
            
        Raises:
            WorkflowError: If the transition is not valid
        """
        current = assessment.status
        allowed = VALID_TRANSITIONS.get(current, [])
        
        if new_status not in allowed:
            raise WorkflowError(
                f"Invalid transition: {current.value} -> {new_status.value}. "
                f"Allowed transitions: {[s.value for s in allowed]}"
            )
        
        old_status = assessment.status
        assessment.status = new_status
        
        # Update relevant dates
        self._update_dates(assessment, new_status)
        
        self._log_event(
            "status_transition",
            assessment.assessment_id,
            assessment.vendor_id,
            f"Status changed from {old_status.value} to {new_status.value} by {actor}. {notes}",
        )
        
        self.notification_handler("status_changed", {
            "assessment_id": assessment.assessment_id,
            "old_status": old_status.value,
            "new_status": new_status.value,
            "actor": actor,
            "notes": notes,
        })
        
        return assessment

    def send_questionnaire(
        self,
        assessment: Assessment,
        actor: str,
    ) -> Assessment:
        """Send questionnaire to vendor and update status."""
        assessment = self.transition_status(
            assessment, AssessmentStatus.QUESTIONNAIRE_SENT, actor,
            "Questionnaire sent to vendor"
        )
        assessment.questionnaire_sent_date = datetime.utcnow()
        return assessment

    def receive_questionnaire(
        self,
        assessment: Assessment,
        actor: str,
    ) -> Assessment:
        """Mark questionnaire as received from vendor."""
        assessment = self.transition_status(
            assessment, AssessmentStatus.QUESTIONNAIRE_RECEIVED, actor,
            "Questionnaire received from vendor"
        )
        assessment.questionnaire_received_date = datetime.utcnow()
        return assessment

    def start_review(
        self,
        assessment: Assessment,
        actor: str,
    ) -> Assessment:
        """Begin the assessment review process."""
        assessment = self.transition_status(
            assessment, AssessmentStatus.UNDER_REVIEW, actor,
            "Review started"
        )
        assessment.review_started_date = datetime.utcnow()
        return assessment

    def complete_scoring(
        self,
        assessment: Assessment,
        actor: str,
    ) -> Assessment:
        """
        Complete scoring and determine next step.
        
        If critical/high findings exist, moves to remediation.
        Otherwise, moves to pending approval.
        """
        # Calculate scores
        assessment.calculate_domain_scores()
        assessment.calculate_overall_score()
        
        critical_findings = assessment.get_critical_findings()
        
        if critical_findings:
            next_status = AssessmentStatus.REMEDIATION_REQUIRED
            notes = f"Remediation required: {len(critical_findings)} critical/high findings"
        else:
            next_status = AssessmentStatus.PENDING_APPROVAL
            notes = f"Assessment scored: {assessment.overall_score:.1f}/100"
        
        return self.transition_status(assessment, next_status, actor, notes)

    def approve_assessment(
        self,
        assessment: Assessment,
        approver: str,
        notes: str = "",
    ) -> Assessment:
        """Approve the assessment."""
        assessment = self.transition_status(
            assessment, AssessmentStatus.APPROVED, approver,
            f"Approved by {approver}. {notes}"
        )
        assessment.approved_date = datetime.utcnow()
        return assessment

    def close_assessment(
        self,
        assessment: Assessment,
        actor: str,
    ) -> Assessment:
        """Close the assessment."""
        assessment = self.transition_status(
            assessment, AssessmentStatus.CLOSED, actor, "Assessment closed"
        )
        assessment.completed_date = datetime.utcnow()
        return assessment

    # ─── Finding Management ──────────────────────────────────────────

    def add_finding(
        self,
        assessment: Assessment,
        title: str,
        description: str,
        domain: str,
        severity: FindingSeverity,
        assigned_to: str = "",
    ) -> Finding:
        """
        Add a finding to an assessment with automatic SLA assignment.
        
        Args:
            assessment: Assessment to add finding to
            title: Finding title
            description: Finding description
            domain: Control domain
            severity: Finding severity
            assigned_to: Person responsible for remediation
            
        Returns:
            New Finding with SLA dates set
        """
        from src.models.assessment import ControlDomain
        
        sla_days = REMEDIATION_SLA.get(severity, 90)
        
        finding = Finding(
            finding_id=f"FIND-{uuid.uuid4().hex[:8].upper()}",
            assessment_id=assessment.assessment_id,
            vendor_id=assessment.vendor_id,
            title=title,
            description=description,
            domain=ControlDomain(domain) if isinstance(domain, str) else domain,
            severity=severity,
            status=FindingStatus.OPEN,
            remediation_due_date=datetime.utcnow() + timedelta(days=sla_days),
            assigned_to=assigned_to,
        )
        
        assessment.findings.append(finding)
        
        self._log_event(
            "finding_created",
            assessment.assessment_id,
            assessment.vendor_id,
            f"Finding {finding.finding_id}: {title} ({severity.value}). "
            f"SLA: {sla_days} days. Assigned to: {assigned_to}",
        )
        
        if severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH):
            self.notification_handler("critical_finding", {
                "finding_id": finding.finding_id,
                "assessment_id": assessment.assessment_id,
                "title": title,
                "severity": severity.value,
                "assigned_to": assigned_to,
                "due_date": finding.remediation_due_date.isoformat(),
            })
        
        return finding

    def update_finding_status(
        self,
        finding: Finding,
        new_status: FindingStatus,
        actor: str,
        notes: str = "",
    ) -> Finding:
        """Update a finding's remediation status."""
        old_status = finding.status
        finding.status = new_status
        finding.updated_date = datetime.utcnow()
        
        if new_status == FindingStatus.REMEDIATED:
            finding.remediation_completed_date = datetime.utcnow()
        elif new_status == FindingStatus.RISK_ACCEPTED:
            finding.risk_acceptance_justification = notes
        
        self._log_event(
            "finding_updated",
            finding.assessment_id,
            finding.vendor_id,
            f"Finding {finding.finding_id} status: {old_status.value} -> {new_status.value}. {notes}",
        )
        
        return finding

    # ─── Scheduling & SLA ────────────────────────────────────────────

    def get_next_assessment_date(self, vendor: Vendor) -> datetime:
        """Calculate the next assessment date based on vendor tier."""
        frequency = ASSESSMENT_FREQUENCY.get(vendor.tier, 365)
        
        if vendor.last_assessment_date:
            return vendor.last_assessment_date + timedelta(days=frequency)
        return datetime.utcnow()

    def get_overdue_assessments(
        self, vendors: List[Vendor]
    ) -> List[Dict]:
        """Identify vendors with overdue assessments."""
        overdue = []
        now = datetime.utcnow()
        
        for vendor in vendors:
            next_date = self.get_next_assessment_date(vendor)
            if now > next_date:
                overdue.append({
                    "vendor_id": vendor.vendor_id,
                    "vendor_name": vendor.name,
                    "tier": vendor.tier.name,
                    "last_assessment": vendor.last_assessment_date.isoformat() if vendor.last_assessment_date else "Never",
                    "due_date": next_date.isoformat(),
                    "days_overdue": (now - next_date).days,
                })
        
        return sorted(overdue, key=lambda x: x.get("days_overdue", 0), reverse=True)

    # ─── Internal Helpers ────────────────────────────────────────────

    def _update_dates(self, assessment: Assessment, status: AssessmentStatus):
        """Update assessment dates based on status transition."""
        if status == AssessmentStatus.QUESTIONNAIRE_SENT:
            assessment.questionnaire_sent_date = datetime.utcnow()
        elif status == AssessmentStatus.QUESTIONNAIRE_RECEIVED:
            assessment.questionnaire_received_date = datetime.utcnow()
        elif status == AssessmentStatus.UNDER_REVIEW:
            if not assessment.review_started_date:
                assessment.review_started_date = datetime.utcnow()
        elif status == AssessmentStatus.APPROVED:
            assessment.approved_date = datetime.utcnow()
        elif status == AssessmentStatus.CLOSED:
            assessment.completed_date = datetime.utcnow()

    def _log_event(self, event_type: str, assessment_id: str, vendor_id: str, message: str):
        """Add an entry to the audit log."""
        self.audit_log.append({
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type,
            "assessment_id": assessment_id,
            "vendor_id": vendor_id,
            "message": message,
        })

    @staticmethod
    def _default_notification(event: str, data: dict):
        """Default notification handler (prints to console)."""
        print(f"[NOTIFICATION] {event}: {data}")
