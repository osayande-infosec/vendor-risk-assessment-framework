"""
Risk Scoring Engine
==================
Calculates inherent and residual risk scores for vendors based on
configurable risk factors and control effectiveness assessments.
"""

import copy
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from src.models.vendor import (
    DataClassification,
    ServiceCategory,
    Vendor,
    VendorTier,
)
from src.models.assessment import (
    Assessment,
    ControlDomain,
    ControlEvaluation,
    ControlEffectiveness,
)
from src.models.risk_score import (
    DEFAULT_INHERENT_RISK_FACTORS,
    ImpactRating,
    InherentRiskProfile,
    LikelihoodRating,
    ResidualRiskProfile,
    RiskFactor,
    RiskLevel,
    RiskScorecard,
)


# ─── Scoring Lookup Tables ───────────────────────────────────────────────

DATA_SENSITIVITY_SCORES: Dict[DataClassification, float] = {
    DataClassification.PUBLIC: 10,
    DataClassification.INTERNAL: 30,
    DataClassification.CONFIDENTIAL: 50,
    DataClassification.PII: 70,
    DataClassification.PCI: 80,
    DataClassification.PHI: 85,
    DataClassification.RESTRICTED: 95,
}

TIER_SCORES: Dict[VendorTier, Tuple[LikelihoodRating, ImpactRating]] = {
    VendorTier.TIER_1_CRITICAL: (LikelihoodRating.LIKELY, ImpactRating.CATASTROPHIC),
    VendorTier.TIER_2_HIGH: (LikelihoodRating.POSSIBLE, ImpactRating.MAJOR),
    VendorTier.TIER_3_MEDIUM: (LikelihoodRating.UNLIKELY, ImpactRating.MODERATE),
    VendorTier.TIER_4_LOW: (LikelihoodRating.RARE, ImpactRating.MINOR),
}

SERVICE_RISK_SCORES: Dict[ServiceCategory, float] = {
    ServiceCategory.CLOUD_INFRASTRUCTURE: 85,
    ServiceCategory.SAAS_APPLICATION: 75,
    ServiceCategory.MANAGED_SERVICES: 70,
    ServiceCategory.DATA_PROCESSING: 80,
    ServiceCategory.SOFTWARE_DEVELOPMENT: 65,
    ServiceCategory.FINANCIAL_SERVICES: 70,
    ServiceCategory.HR_SERVICES: 60,
    ServiceCategory.TELECOMMUNICATIONS: 55,
    ServiceCategory.CONSULTING: 40,
    ServiceCategory.PHYSICAL_SECURITY: 50,
    ServiceCategory.LEGAL_SERVICES: 45,
    ServiceCategory.MARKETING: 35,
    ServiceCategory.OTHER: 50,
}

# High-risk jurisdictions for geographic risk 
HIGH_RISK_COUNTRIES = {"CN", "RU", "IR", "KP", "SY", "CU", "VE", "BY"}
MODERATE_RISK_COUNTRIES = {"IN", "BR", "PH", "UA", "PK", "NG", "EG", "ID"}


class RiskScoringEngine:
    """
    Engine that calculates inherent and residual risk scores for vendors.
    
    Uses configurable risk factors, lookup tables, and assessment data
    to produce comprehensive risk profiles.
    """

    def __init__(self, custom_factors: Optional[List[RiskFactor]] = None):
        """
        Initialize scoring engine with risk factor templates.
        
        Args:
            custom_factors: Optional custom risk factors. Uses defaults if None.
        """
        self.risk_factors = custom_factors or copy.deepcopy(DEFAULT_INHERENT_RISK_FACTORS)

    def calculate_inherent_risk(self, vendor: Vendor) -> InherentRiskProfile:
        """
        Calculate inherent risk score for a vendor (pre-controls).
        
        Evaluates vendor characteristics against risk factor templates
        to produce an inherent risk profile.
        
        Args:
            vendor: The vendor entity to score
            
        Returns:
            InherentRiskProfile with calculated scores
        """
        factors = copy.deepcopy(self.risk_factors)
        
        for factor in factors:
            if factor.category == "data":
                factor.score = self._score_data_sensitivity(vendor)
            elif factor.category == "access":
                factor.score = self._score_access_level(vendor)
            elif factor.category == "business":
                if "criticality" in factor.name.lower():
                    factor.score = self._score_service_criticality(vendor)
                else:
                    factor.score = self._score_concentration_risk(vendor)
            elif factor.category == "compliance":
                factor.score = self._score_regulatory_exposure(vendor)
            elif factor.category == "geography":
                factor.score = self._score_geographic_risk(vendor)
            elif factor.category == "financial":
                factor.score = self._score_financial_risk(vendor)
            elif factor.category == "supply_chain":
                factor.score = self._score_subcontractor_risk(vendor)

        # Get likelihood/impact from vendor tier
        tier_ratings = TIER_SCORES.get(
            vendor.tier,
            (LikelihoodRating.POSSIBLE, ImpactRating.MODERATE)
        )
        
        profile = InherentRiskProfile(
            vendor_id=vendor.vendor_id,
            factors=factors,
            likelihood=tier_ratings[0],
            impact=tier_ratings[1],
        )
        profile.calculate()
        return profile

    def calculate_residual_risk(
        self,
        vendor: Vendor,
        assessment: Assessment,
        inherent_profile: Optional[InherentRiskProfile] = None
    ) -> ResidualRiskProfile:
        """
        Calculate residual risk score (post-controls).
        
        Combines inherent risk with control effectiveness from the
        latest assessment to determine remaining risk.
        
        Args:
            vendor: The vendor entity
            assessment: The completed assessment
            inherent_profile: Pre-calculated inherent risk. Calculated if None.
            
        Returns:
            ResidualRiskProfile with calculated scores
        """
        if inherent_profile is None:
            inherent_profile = self.calculate_inherent_risk(vendor)
        
        # Get control effectiveness from assessment
        control_effectiveness = assessment.calculate_overall_score()
        
        profile = ResidualRiskProfile(
            vendor_id=vendor.vendor_id,
            inherent_risk_score=inherent_profile.overall_score,
            control_effectiveness_score=control_effectiveness,
        )
        profile.calculate()
        return profile

    def generate_scorecard(
        self,
        vendor: Vendor,
        assessment: Optional[Assessment] = None,
        historical: Optional[List[Dict]] = None
    ) -> RiskScorecard:
        """
        Generate a complete risk scorecard for a vendor.
        
        Args:
            vendor: The vendor entity
            assessment: Latest assessment (optional)
            historical: Historical score data (optional)
            
        Returns:
            Complete RiskScorecard
        """
        inherent_profile = self.calculate_inherent_risk(vendor)
        residual_profile = None
        
        if assessment:
            residual_profile = self.calculate_residual_risk(
                vendor, assessment, inherent_profile
            )
        
        scorecard = RiskScorecard(
            vendor_id=vendor.vendor_id,
            vendor_name=vendor.name,
            inherent_risk=inherent_profile,
            residual_risk=residual_profile,
            historical_scores=historical or [],
        )
        
        # Generate recommendations
        scorecard.recommendations = self._generate_recommendations(
            vendor, inherent_profile, residual_profile, assessment
        )
        
        return scorecard

    # ─── Scoring Helper Methods ──────────────────────────────────────────

    def _score_data_sensitivity(self, vendor: Vendor) -> float:
        """Score based on highest data classification accessed."""
        if not vendor.data_classifications:
            return 20.0  # Unknown = moderate concern
        
        highest = max(
            DATA_SENSITIVITY_SCORES.get(dc, 50) 
            for dc in vendor.data_classifications
        )
        return highest

    def _score_access_level(self, vendor: Vendor) -> float:
        """Score based on vendor tier and service type."""
        tier_scores = {
            VendorTier.TIER_1_CRITICAL: 90,
            VendorTier.TIER_2_HIGH: 70,
            VendorTier.TIER_3_MEDIUM: 45,
            VendorTier.TIER_4_LOW: 20,
        }
        return tier_scores.get(vendor.tier, 50)

    def _score_service_criticality(self, vendor: Vendor) -> float:
        """Score based on service category criticality."""
        return SERVICE_RISK_SCORES.get(vendor.service_category, 50)

    def _score_regulatory_exposure(self, vendor: Vendor) -> float:
        """Score based on applicable regulations."""
        reg_scores = {
            "HIPAA": 25, "PCI-DSS": 25, "GDPR": 20, "SOX": 20,
            "GLBA": 15, "CCPA": 15, "NYDFS": 15, "FERPA": 10,
            "SOC2": 10, "ISO27001": 5, "FISMA": 15, "FedRAMP": 15,
        }
        
        if not vendor.regulatory_requirements:
            return 10.0
        
        total = sum(
            reg_scores.get(reg.upper(), 10) 
            for reg in vendor.regulatory_requirements
        )
        return min(total, 100.0)

    def _score_geographic_risk(self, vendor: Vendor) -> float:
        """Score based on vendor location."""
        country = vendor.country.upper()
        
        if country in HIGH_RISK_COUNTRIES:
            return 90.0
        elif country in MODERATE_RISK_COUNTRIES:
            return 60.0
        elif country in ("US", "CA", "GB", "DE", "FR", "AU", "JP", "NZ", "IE"):
            return 15.0
        else:
            return 40.0

    def _score_financial_risk(self, vendor: Vendor) -> float:
        """Score based on vendor financial indicators (simplified)."""
        # In production, this would integrate with D&B or similar
        base_score = 30.0
        
        if vendor.contract:
            # Higher contract value = higher financial dependency risk
            if vendor.contract.annual_value > 1_000_000:
                base_score = 70.0
            elif vendor.contract.annual_value > 500_000:
                base_score = 55.0
            elif vendor.contract.annual_value > 100_000:
                base_score = 40.0
            
            if not vendor.contract.cyber_insurance_required:
                base_score += 10
        
        return min(base_score, 100.0)

    def _score_concentration_risk(self, vendor: Vendor) -> float:
        """Score vendor concentration / single point of failure risk."""
        if vendor.tier == VendorTier.TIER_1_CRITICAL:
            return 80.0
        elif vendor.tier == VendorTier.TIER_2_HIGH:
            return 55.0
        return 30.0

    def _score_subcontractor_risk(self, vendor: Vendor) -> float:
        """Score fourth-party / subcontractor risk (simplified)."""
        # Certain service types inherently use more subcontractors
        high_subcontractor_services = {
            ServiceCategory.CLOUD_INFRASTRUCTURE,
            ServiceCategory.MANAGED_SERVICES,
            ServiceCategory.CONSULTING,
        }
        
        if vendor.service_category in high_subcontractor_services:
            return 65.0
        return 35.0

    # ─── Recommendations Engine ──────────────────────────────────────────

    def _generate_recommendations(
        self,
        vendor: Vendor,
        inherent: InherentRiskProfile,
        residual: Optional[ResidualRiskProfile],
        assessment: Optional[Assessment],
    ) -> List[str]:
        """Generate risk-based recommendations."""
        recs = []
        
        # Inherent risk recommendations
        if inherent.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
            recs.append(
                "HIGH INHERENT RISK: Implement enhanced monitoring and "
                "quarterly assessment cadence for this vendor."
            )
        
        if inherent.overall_score >= 70:
            recs.append(
                "Require vendor to maintain cyber insurance with minimum "
                "coverage of $5M or commensurate with contract value."
            )
        
        # Data-based recommendations
        high_data_classes = {
            DataClassification.RESTRICTED, DataClassification.PHI,
            DataClassification.PCI, DataClassification.PII,
        }
        if any(dc in high_data_classes for dc in vendor.data_classifications):
            recs.append(
                "SENSITIVE DATA ACCESS: Ensure Data Protection Addendum (DPA) "
                "is executed and vendor encryption controls are validated."
            )
        
        # Residual risk recommendations
        if residual:
            if residual.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
                recs.append(
                    "HIGH RESIDUAL RISK: Escalate to Risk Committee for review. "
                    "Consider alternate vendor sourcing strategy."
                )
            
            gap = inherent.overall_score - residual.overall_score
            if gap < 15:
                recs.append(
                    "LOW RISK REDUCTION: Vendor controls provide minimal risk "
                    "mitigation. Require remediation of control gaps."
                )
        
        # Assessment-based recommendations
        if assessment:
            critical_findings = assessment.get_critical_findings()
            if critical_findings:
                recs.append(
                    f"CRITICAL FINDINGS: {len(critical_findings)} critical/high "
                    f"findings require immediate remediation."
                )
            
            overdue = assessment.get_overdue_findings()
            if overdue:
                recs.append(
                    f"OVERDUE REMEDIATION: {len(overdue)} findings are past "
                    f"their remediation due date."
                )
        
        # Contract recommendations
        if vendor.contract:
            if not vendor.contract.right_to_audit:
                recs.append(
                    "CONTRACT GAP: Right-to-audit clause is missing. "
                    "Amend contract at next renewal."
                )
            if not vendor.contract.data_protection_addendum:
                recs.append(
                    "CONTRACT GAP: Data Protection Addendum is missing. "
                    "Execute DPA before next assessment cycle."
                )
        
        if not recs:
            recs.append("No major concerns identified. Maintain standard monitoring cadence.")
        
        return recs
