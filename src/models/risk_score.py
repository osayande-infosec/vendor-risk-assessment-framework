"""
Risk Score Data Model
====================
Defines risk scoring methodology, risk matrices, and risk calculations.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Tuple


class RiskLevel(Enum):
    """Qualitative risk levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    VERY_LOW = "very_low"


class LikelihoodRating(Enum):
    """Likelihood of risk materializing."""
    RARE = 1
    UNLIKELY = 2
    POSSIBLE = 3
    LIKELY = 4
    ALMOST_CERTAIN = 5


class ImpactRating(Enum):
    """Impact if risk materializes."""
    NEGLIGIBLE = 1
    MINOR = 2
    MODERATE = 3
    MAJOR = 4
    CATASTROPHIC = 5


# Risk matrix: (Likelihood, Impact) -> RiskLevel
RISK_MATRIX: Dict[Tuple[int, int], RiskLevel] = {
    # Rare
    (1, 1): RiskLevel.VERY_LOW, (1, 2): RiskLevel.VERY_LOW,
    (1, 3): RiskLevel.LOW, (1, 4): RiskLevel.MEDIUM, (1, 5): RiskLevel.HIGH,
    # Unlikely
    (2, 1): RiskLevel.VERY_LOW, (2, 2): RiskLevel.LOW,
    (2, 3): RiskLevel.MEDIUM, (2, 4): RiskLevel.MEDIUM, (2, 5): RiskLevel.HIGH,
    # Possible
    (3, 1): RiskLevel.LOW, (3, 2): RiskLevel.MEDIUM,
    (3, 3): RiskLevel.MEDIUM, (3, 4): RiskLevel.HIGH, (3, 5): RiskLevel.CRITICAL,
    # Likely
    (4, 1): RiskLevel.LOW, (4, 2): RiskLevel.MEDIUM,
    (4, 3): RiskLevel.HIGH, (4, 4): RiskLevel.HIGH, (4, 5): RiskLevel.CRITICAL,
    # Almost Certain
    (5, 1): RiskLevel.MEDIUM, (5, 2): RiskLevel.HIGH,
    (5, 3): RiskLevel.HIGH, (5, 4): RiskLevel.CRITICAL, (5, 5): RiskLevel.CRITICAL,
}


@dataclass
class RiskFactor:
    """An individual factor contributing to vendor risk."""
    factor_id: str
    name: str
    category: str  # e.g., "data_sensitivity", "access_level", "geography"
    description: str
    weight: float = 1.0
    score: float = 0.0  # 0-100
    max_score: float = 100.0

    def weighted_score(self) -> float:
        """Calculate weighted score for this factor."""
        return (self.score / self.max_score) * self.weight * 100


@dataclass
class InherentRiskProfile:
    """
    Inherent risk profile calculated BEFORE controls are applied.
    
    Based on factors like data sensitivity, vendor access level,
    service criticality, regulatory exposure, and geographic risk.
    """
    vendor_id: str
    factors: List[RiskFactor] = field(default_factory=list)
    likelihood: LikelihoodRating = LikelihoodRating.POSSIBLE
    impact: ImpactRating = ImpactRating.MODERATE
    overall_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.MEDIUM
    calculated_date: datetime = field(default_factory=datetime.utcnow)

    def calculate(self) -> float:
        """Calculate the inherent risk score from weighted factors."""
        if not self.factors:
            return 0.0
        
        total_weight = sum(f.weight for f in self.factors)
        if total_weight == 0:
            return 0.0
        
        weighted_sum = sum(f.weighted_score() for f in self.factors)
        self.overall_score = weighted_sum / total_weight
        
        # Determine risk level from matrix
        matrix_key = (self.likelihood.value, self.impact.value)
        self.risk_level = RISK_MATRIX.get(matrix_key, RiskLevel.MEDIUM)
        
        self.calculated_date = datetime.utcnow()
        return self.overall_score


@dataclass
class ResidualRiskProfile:
    """
    Residual risk profile calculated AFTER controls are evaluated.
    
    Combines inherent risk with control effectiveness to determine
    the remaining risk exposure.
    """
    vendor_id: str
    inherent_risk_score: float = 0.0
    control_effectiveness_score: float = 0.0  # 0-100 from assessment
    overall_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.MEDIUM
    calculated_date: datetime = field(default_factory=datetime.utcnow)
    risk_accepted: bool = False
    risk_acceptance_notes: str = ""

    def calculate(self) -> float:
        """
        Calculate residual risk score.
        
        Formula: Residual Risk = Inherent Risk × (1 - Control Effectiveness%)
        """
        effectiveness_factor = self.control_effectiveness_score / 100.0
        self.overall_score = self.inherent_risk_score * (1 - effectiveness_factor)
        
        # Map score to risk level
        if self.overall_score >= 80:
            self.risk_level = RiskLevel.CRITICAL
        elif self.overall_score >= 60:
            self.risk_level = RiskLevel.HIGH
        elif self.overall_score >= 40:
            self.risk_level = RiskLevel.MEDIUM
        elif self.overall_score >= 20:
            self.risk_level = RiskLevel.LOW
        else:
            self.risk_level = RiskLevel.VERY_LOW
        
        self.calculated_date = datetime.utcnow()
        return self.overall_score


@dataclass
class RiskScorecard:
    """
    Complete risk scorecard combining inherent and residual risk profiles.
    
    Provides a holistic view of vendor risk posture with trending data.
    """
    vendor_id: str
    vendor_name: str
    inherent_risk: Optional[InherentRiskProfile] = None
    residual_risk: Optional[ResidualRiskProfile] = None
    historical_scores: List[Dict] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def get_risk_trend(self) -> str:
        """Determine risk trend based on historical scores."""
        if len(self.historical_scores) < 2:
            return "INSUFFICIENT_DATA"
        
        recent = self.historical_scores[-1].get("residual_score", 0)
        previous = self.historical_scores[-2].get("residual_score", 0)
        
        if recent < previous - 5:
            return "IMPROVING"
        elif recent > previous + 5:
            return "DETERIORATING"
        else:
            return "STABLE"

    def to_dict(self) -> Dict:
        return {
            "vendor_id": self.vendor_id,
            "vendor_name": self.vendor_name,
            "inherent_risk_score": self.inherent_risk.overall_score if self.inherent_risk else 0,
            "inherent_risk_level": self.inherent_risk.risk_level.value if self.inherent_risk else "unknown",
            "residual_risk_score": self.residual_risk.overall_score if self.residual_risk else 0,
            "residual_risk_level": self.residual_risk.risk_level.value if self.residual_risk else "unknown",
            "risk_trend": self.get_risk_trend(),
            "recommendations": self.recommendations,
        }


# ─── Default Risk Factor Templates ───────────────────────────────────────

DEFAULT_INHERENT_RISK_FACTORS = [
    RiskFactor(
        factor_id="IRF-001",
        name="Data Sensitivity",
        category="data",
        description="Sensitivity of data the vendor accesses or processes",
        weight=3.0,
    ),
    RiskFactor(
        factor_id="IRF-002",
        name="System Access Level",
        category="access",
        description="Level of access to internal systems and networks",
        weight=2.5,
    ),
    RiskFactor(
        factor_id="IRF-003",
        name="Service Criticality",
        category="business",
        description="How critical the vendor's service is to business operations",
        weight=2.5,
    ),
    RiskFactor(
        factor_id="IRF-004",
        name="Regulatory Exposure",
        category="compliance",
        description="Regulatory requirements applicable to the vendor relationship",
        weight=2.0,
    ),
    RiskFactor(
        factor_id="IRF-005",
        name="Geographic Risk",
        category="geography",
        description="Risk based on vendor location and data residency",
        weight=1.5,
    ),
    RiskFactor(
        factor_id="IRF-006",
        name="Vendor Financial Stability",
        category="financial",
        description="Financial health and viability of the vendor",
        weight=1.0,
    ),
    RiskFactor(
        factor_id="IRF-007",
        name="Vendor Concentration",
        category="business",
        description="Dependency risk / single point of failure",
        weight=1.5,
    ),
    RiskFactor(
        factor_id="IRF-008",
        name="Subcontractor Risk",
        category="supply_chain",
        description="Vendor's use of subcontractors (fourth-party risk)",
        weight=1.5,
    ),
]
