"""
Vendor Data Model
================
Defines the vendor entity with all attributes needed for risk assessment.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional


class VendorTier(Enum):
    """Vendor risk tier classification based on criticality and data access."""
    TIER_1_CRITICAL = 1    # Critical vendors - access to sensitive data, business-critical services
    TIER_2_HIGH = 2        # High-risk vendors - access to internal systems/data
    TIER_3_MEDIUM = 3      # Medium-risk vendors - limited data access
    TIER_4_LOW = 4         # Low-risk vendors - no data access, commodity services


class VendorStatus(Enum):
    """Vendor lifecycle status."""
    PROSPECTIVE = "prospective"
    INTAKE_REVIEW = "intake_review"
    ASSESSMENT_IN_PROGRESS = "assessment_in_progress"
    PENDING_REMEDIATION = "pending_remediation"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    ACTIVE = "active"
    UNDER_REVIEW = "under_review"
    SUSPENDED = "suspended"
    OFFBOARDING = "offboarding"
    TERMINATED = "terminated"


class DataClassification(Enum):
    """Data sensitivity classification the vendor will access."""
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    PII = "pii"
    PHI = "phi"
    PCI = "pci"


class ServiceCategory(Enum):
    """Type of service provided by the vendor."""
    CLOUD_INFRASTRUCTURE = "cloud_infrastructure"
    SAAS_APPLICATION = "saas_application"
    MANAGED_SERVICES = "managed_services"
    CONSULTING = "consulting"
    DATA_PROCESSING = "data_processing"
    PHYSICAL_SECURITY = "physical_security"
    SOFTWARE_DEVELOPMENT = "software_development"
    TELECOMMUNICATIONS = "telecommunications"
    FINANCIAL_SERVICES = "financial_services"
    HR_SERVICES = "hr_services"
    LEGAL_SERVICES = "legal_services"
    MARKETING = "marketing"
    OTHER = "other"


@dataclass
class VendorContact:
    """Vendor contact information."""
    name: str
    title: str
    email: str
    phone: str
    is_primary: bool = False


@dataclass
class ContractInfo:
    """Vendor contract details."""
    contract_id: str
    start_date: datetime
    end_date: datetime
    annual_value: float
    auto_renewal: bool = False
    termination_notice_days: int = 30
    sla_defined: bool = False
    right_to_audit: bool = False
    data_protection_addendum: bool = False
    cyber_insurance_required: bool = False
    cyber_insurance_amount: float = 0.0


@dataclass
class Vendor:
    """
    Complete vendor entity for risk assessment.
    
    Attributes:
        vendor_id: Unique identifier
        name: Legal entity name
        dba_name: Doing-business-as name
        tier: Risk tier classification
        status: Current lifecycle status
        service_category: Type of service provided
        data_classifications: Types of data the vendor accesses
        description: Service description
        contacts: Vendor contact list
        contract: Contract information
        country: Vendor headquarters country
        regulatory_requirements: Applicable regulations
        business_owner: Internal business owner
        risk_owner: Internal risk owner
        created_date: Record creation date
        last_assessment_date: Date of last risk assessment
        next_assessment_date: Date of next scheduled assessment
        inherent_risk_score: Pre-control risk score (0-100)
        residual_risk_score: Post-control risk score (0-100)
        metadata: Additional vendor metadata
    """
    vendor_id: str
    name: str
    tier: VendorTier
    status: VendorStatus = VendorStatus.PROSPECTIVE
    dba_name: Optional[str] = None
    service_category: ServiceCategory = ServiceCategory.OTHER
    data_classifications: List[DataClassification] = field(default_factory=list)
    description: str = ""
    contacts: List[VendorContact] = field(default_factory=list)
    contract: Optional[ContractInfo] = None
    country: str = "US"
    regulatory_requirements: List[str] = field(default_factory=list)
    business_owner: str = ""
    risk_owner: str = ""
    created_date: datetime = field(default_factory=datetime.utcnow)
    last_assessment_date: Optional[datetime] = None
    next_assessment_date: Optional[datetime] = None
    inherent_risk_score: float = 0.0
    residual_risk_score: float = 0.0
    metadata: Dict = field(default_factory=dict)

    def get_highest_data_classification(self) -> DataClassification:
        """Return the highest data classification level."""
        classification_order = [
            DataClassification.PUBLIC,
            DataClassification.INTERNAL,
            DataClassification.CONFIDENTIAL,
            DataClassification.PCI,
            DataClassification.PII,
            DataClassification.PHI,
            DataClassification.RESTRICTED,
        ]
        
        if not self.data_classifications:
            return DataClassification.PUBLIC
        
        highest = DataClassification.PUBLIC
        for dc in self.data_classifications:
            if classification_order.index(dc) > classification_order.index(highest):
                highest = dc
        return highest

    def is_high_risk(self) -> bool:
        """Check if vendor is classified as high risk."""
        return (
            self.tier in (VendorTier.TIER_1_CRITICAL, VendorTier.TIER_2_HIGH)
            or self.inherent_risk_score >= 70
            or self.get_highest_data_classification() in (
                DataClassification.RESTRICTED,
                DataClassification.PHI,
                DataClassification.PCI
            )
        )

    def needs_reassessment(self) -> bool:
        """Check if vendor needs reassessment based on tier schedule."""
        if not self.next_assessment_date:
            return True
        return datetime.utcnow() >= self.next_assessment_date

    def to_dict(self) -> Dict:
        """Convert vendor to dictionary for serialization."""
        return {
            "vendor_id": self.vendor_id,
            "name": self.name,
            "dba_name": self.dba_name,
            "tier": self.tier.name,
            "status": self.status.value,
            "service_category": self.service_category.value,
            "data_classifications": [dc.value for dc in self.data_classifications],
            "description": self.description,
            "country": self.country,
            "regulatory_requirements": self.regulatory_requirements,
            "business_owner": self.business_owner,
            "risk_owner": self.risk_owner,
            "created_date": self.created_date.isoformat(),
            "last_assessment_date": self.last_assessment_date.isoformat() if self.last_assessment_date else None,
            "next_assessment_date": self.next_assessment_date.isoformat() if self.next_assessment_date else None,
            "inherent_risk_score": self.inherent_risk_score,
            "residual_risk_score": self.residual_risk_score,
            "is_high_risk": self.is_high_risk(),
            "highest_data_classification": self.get_highest_data_classification().value,
        }
