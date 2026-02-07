"""
Control Evaluator Engine
========================
Evaluates vendor security controls against configurable frameworks
(ISO 27001, NIST CSF, SOC 2, CIS Controls).
"""

from typing import Dict, List, Optional, Tuple

from src.models.assessment import (
    ControlDomain,
    ControlEffectiveness,
    ControlEvaluation,
    QuestionResponse,
)


# ─── Control Framework Definitions ────────────────────────────────────────

CONTROL_FRAMEWORKS = {
    "ISO27001": {
        "name": "ISO/IEC 27001:2022",
        "version": "2022",
        "domains": {
            ControlDomain.GOVERNANCE: {
                "reference": "A.5 - Organizational Controls",
                "controls": [
                    {
                        "id": "ISO-A.5.1",
                        "name": "Information Security Policies",
                        "description": "Policies for information security shall be defined, approved by management, published, and communicated.",
                    },
                    {
                        "id": "ISO-A.5.2",
                        "name": "Information Security Roles and Responsibilities",
                        "description": "Information security roles shall be defined and allocated.",
                    },
                    {
                        "id": "ISO-A.5.3",
                        "name": "Segregation of Duties",
                        "description": "Conflicting duties and areas of responsibility shall be segregated.",
                    },
                ],
            },
            ControlDomain.ACCESS_CONTROL: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.2",
                        "name": "Privileged Access Rights",
                        "description": "The allocation and use of privileged access rights shall be restricted and managed.",
                    },
                    {
                        "id": "ISO-A.8.3",
                        "name": "Information Access Restriction",
                        "description": "Access to information shall be restricted in accordance with the access control policy.",
                    },
                    {
                        "id": "ISO-A.8.5",
                        "name": "Secure Authentication",
                        "description": "Secure authentication technologies and procedures shall be established.",
                    },
                ],
            },
            ControlDomain.DATA_PROTECTION: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.10",
                        "name": "Information Deletion",
                        "description": "Information stored in systems shall be deleted when no longer required.",
                    },
                    {
                        "id": "ISO-A.8.11",
                        "name": "Data Masking",
                        "description": "Data masking shall be used in accordance with the organization's policies.",
                    },
                    {
                        "id": "ISO-A.8.12",
                        "name": "Data Leakage Prevention",
                        "description": "Data leakage prevention measures shall be applied to systems and networks.",
                    },
                ],
            },
            ControlDomain.ENCRYPTION: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.24",
                        "name": "Use of Cryptography",
                        "description": "Rules for the effective use of cryptography shall be defined and implemented.",
                    },
                ],
            },
            ControlDomain.NETWORK_SECURITY: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.20",
                        "name": "Network Security",
                        "description": "Networks and network devices shall be secured, managed, and controlled.",
                    },
                    {
                        "id": "ISO-A.8.21",
                        "name": "Security of Network Services",
                        "description": "Security mechanisms, service levels, and service requirements shall be identified.",
                    },
                    {
                        "id": "ISO-A.8.22",
                        "name": "Segregation of Networks",
                        "description": "Groups of information services and users shall be segregated in networks.",
                    },
                ],
            },
            ControlDomain.INCIDENT_RESPONSE: {
                "reference": "A.5 - Organizational Controls",
                "controls": [
                    {
                        "id": "ISO-A.5.24",
                        "name": "Incident Response Planning",
                        "description": "Management responsibilities and procedures shall be established for information security incidents.",
                    },
                    {
                        "id": "ISO-A.5.25",
                        "name": "Assessment of Information Security Events",
                        "description": "Information security events shall be assessed to determine if they are incidents.",
                    },
                    {
                        "id": "ISO-A.5.26",
                        "name": "Response to Information Security Incidents",
                        "description": "Information security incidents shall be responded to in accordance with documented procedures.",
                    },
                ],
            },
            ControlDomain.BUSINESS_CONTINUITY: {
                "reference": "A.5 - Organizational Controls",
                "controls": [
                    {
                        "id": "ISO-A.5.29",
                        "name": "ICT Readiness for Business Continuity",
                        "description": "ICT readiness shall be planned, implemented, maintained, and tested.",
                    },
                    {
                        "id": "ISO-A.5.30",
                        "name": "ICT Readiness Testing",
                        "description": "BCM shall include planning, procedures, and testing.",
                    },
                ],
            },
            ControlDomain.VULNERABILITY_MANAGEMENT: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.8",
                        "name": "Management of Technical Vulnerabilities",
                        "description": "Information about technical vulnerabilities shall be obtained and evaluated.",
                    },
                ],
            },
            ControlDomain.LOGGING_MONITORING: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.15",
                        "name": "Logging",
                        "description": "Logs that record activities, exceptions, faults shall be produced and kept.",
                    },
                    {
                        "id": "ISO-A.8.16",
                        "name": "Monitoring Activities",
                        "description": "Networks, systems, and applications shall be monitored for anomalous behavior.",
                    },
                ],
            },
            ControlDomain.CHANGE_MANAGEMENT: {
                "reference": "A.8 - Technological Controls",
                "controls": [
                    {
                        "id": "ISO-A.8.32",
                        "name": "Change Management",
                        "description": "Changes to information processing facilities and systems shall be subject to change management procedures.",
                    },
                ],
            },
            ControlDomain.CLOUD_SECURITY: {
                "reference": "A.5 - Organizational Controls",
                "controls": [
                    {
                        "id": "ISO-A.5.23",
                        "name": "Information Security for Use of Cloud Services",
                        "description": "Processes for acquisition, use, management, and exit from cloud services shall be established.",
                    },
                ],
            },
            ControlDomain.THIRD_PARTY_MANAGEMENT: {
                "reference": "A.5 - Organizational Controls",
                "controls": [
                    {
                        "id": "ISO-A.5.19",
                        "name": "Information Security in Supplier Relationships",
                        "description": "Processes and procedures shall be defined to manage information security risks associated with suppliers.",
                    },
                    {
                        "id": "ISO-A.5.21",
                        "name": "Managing Information Security in ICT Supply Chain",
                        "description": "Processes shall be defined to manage supply chain information security risks.",
                    },
                ],
            },
            ControlDomain.PRIVACY: {
                "reference": "A.5 - Organizational Controls",
                "controls": [
                    {
                        "id": "ISO-A.5.34",
                        "name": "Privacy and Protection of PII",
                        "description": "Privacy and protection of PII shall be ensured as required by applicable legislation.",
                    },
                ],
            },
        },
    },
}


class ControlEvaluator:
    """
    Evaluates vendor security controls against framework requirements.
    
    Generates control evaluation checklists, scores control effectiveness,
    and identifies gaps.
    """

    def __init__(self, framework: str = "ISO27001"):
        """
        Initialize evaluator with a control framework.
        
        Args:
            framework: Framework identifier (default: ISO27001)
        """
        if framework not in CONTROL_FRAMEWORKS:
            raise ValueError(f"Unknown framework: {framework}. Available: {list(CONTROL_FRAMEWORKS.keys())}")
        
        self.framework_id = framework
        self.framework = CONTROL_FRAMEWORKS[framework]

    def generate_evaluation_checklist(
        self,
        domains: Optional[List[ControlDomain]] = None,
    ) -> List[ControlEvaluation]:
        """
        Generate a control evaluation checklist for specified domains.
        
        Args:
            domains: Specific domains to evaluate. All domains if None.
            
        Returns:
            List of ControlEvaluation objects ready for assessment
        """
        evaluations = []
        framework_domains = self.framework.get("domains", {})
        
        for domain, domain_data in framework_domains.items():
            if domains and domain not in domains:
                continue
            
            for control in domain_data.get("controls", []):
                evaluation = ControlEvaluation(
                    control_id=control["id"],
                    domain=domain,
                    control_name=control["name"],
                    description=control["description"],
                    effectiveness=ControlEffectiveness.NOT_IMPLEMENTED,
                )
                evaluations.append(evaluation)
        
        return evaluations

    def score_evaluations(
        self,
        evaluations: List[ControlEvaluation],
    ) -> Dict[str, float]:
        """
        Calculate domain-level and overall scores from evaluations.
        
        Args:
            evaluations: Completed control evaluations
            
        Returns:
            Dictionary with domain scores and overall score
        """
        domain_scores: Dict[str, List[float]] = {}
        
        for eval in evaluations:
            domain = eval.domain.value
            score = eval.get_domain_score()
            
            if score < 0:  # N/A
                continue
            
            if domain not in domain_scores:
                domain_scores[domain] = []
            domain_scores[domain].append(score)
        
        results = {}
        all_scores = []
        
        for domain, scores in domain_scores.items():
            avg = sum(scores) / len(scores) if scores else 0
            results[domain] = round(avg, 1)
            all_scores.extend(scores)
        
        results["overall"] = round(
            sum(all_scores) / len(all_scores) if all_scores else 0, 1
        )
        
        return results

    def identify_gaps(
        self,
        evaluations: List[ControlEvaluation],
        threshold: ControlEffectiveness = ControlEffectiveness.LARGELY_IMPLEMENTED,
    ) -> List[Dict]:
        """
        Identify control gaps below the effectiveness threshold.
        
        Args:
            evaluations: Completed control evaluations
            threshold: Minimum acceptable effectiveness level
            
        Returns:
            List of gap dictionaries with remediation guidance
        """
        gaps = []
        
        for eval in evaluations:
            if eval.effectiveness == ControlEffectiveness.NOT_APPLICABLE:
                continue
            
            if eval.effectiveness.value < threshold.value:
                gap = {
                    "control_id": eval.control_id,
                    "domain": eval.domain.value,
                    "control_name": eval.control_name,
                    "current_effectiveness": eval.effectiveness.name,
                    "required_effectiveness": threshold.name,
                    "gap_severity": self._classify_gap_severity(eval.effectiveness, threshold),
                    "evidence_reviewed": eval.evidence_reviewed,
                    "notes": eval.notes,
                    "recommendation": self._generate_gap_recommendation(eval),
                }
                gaps.append(gap)
        
        # Sort by severity (most severe first)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        gaps.sort(key=lambda g: severity_order.get(g["gap_severity"], 99))
        
        return gaps

    def get_domain_coverage(
        self,
        evaluations: List[ControlEvaluation],
    ) -> Dict[str, Dict]:
        """
        Calculate coverage statistics per domain.
        
        Returns:
            Dictionary with domain-level coverage metrics
        """
        domain_stats: Dict[str, Dict] = {}
        
        for eval in evaluations:
            domain = eval.domain.value
            if domain not in domain_stats:
                domain_stats[domain] = {
                    "total_controls": 0,
                    "evaluated": 0,
                    "not_applicable": 0,
                    "fully_implemented": 0,
                    "partially_implemented": 0,
                    "not_implemented": 0,
                    "coverage_pct": 0.0,
                }
            
            stats = domain_stats[domain]
            stats["total_controls"] += 1
            
            if eval.effectiveness == ControlEffectiveness.NOT_APPLICABLE:
                stats["not_applicable"] += 1
            elif eval.effectiveness == ControlEffectiveness.FULLY_IMPLEMENTED:
                stats["fully_implemented"] += 1
                stats["evaluated"] += 1
            elif eval.effectiveness == ControlEffectiveness.LARGELY_IMPLEMENTED:
                stats["fully_implemented"] += 1  # Count as covered
                stats["evaluated"] += 1
            elif eval.effectiveness == ControlEffectiveness.PARTIALLY_IMPLEMENTED:
                stats["partially_implemented"] += 1
                stats["evaluated"] += 1
            else:
                stats["not_implemented"] += 1
                stats["evaluated"] += 1
        
        # Calculate coverage percentages
        for domain, stats in domain_stats.items():
            applicable = stats["total_controls"] - stats["not_applicable"]
            if applicable > 0:
                stats["coverage_pct"] = round(
                    (stats["fully_implemented"] / applicable) * 100, 1
                )
        
        return domain_stats

    # ─── Internal Helpers ────────────────────────────────────────────

    def _classify_gap_severity(
        self,
        current: ControlEffectiveness,
        required: ControlEffectiveness,
    ) -> str:
        """Classify the severity of a control gap."""
        gap = required.value - current.value
        
        if current == ControlEffectiveness.NOT_IMPLEMENTED:
            return "CRITICAL"
        elif gap >= 2:
            return "HIGH"
        elif gap == 1:
            return "MEDIUM"
        else:
            return "LOW"

    def _generate_gap_recommendation(self, eval: ControlEvaluation) -> str:
        """Generate a remediation recommendation for a control gap."""
        recommendations = {
            ControlDomain.GOVERNANCE: "Establish formal security governance policies with executive sponsorship and regular review cycles.",
            ControlDomain.ACCESS_CONTROL: "Implement role-based access control with least privilege, MFA, and regular access reviews.",
            ControlDomain.DATA_PROTECTION: "Deploy data classification, DLP controls, and encryption for data at rest and in transit.",
            ControlDomain.ENCRYPTION: "Implement industry-standard encryption (AES-256, TLS 1.2+) with proper key management.",
            ControlDomain.NETWORK_SECURITY: "Deploy network segmentation, IDS/IPS, and regular penetration testing.",
            ControlDomain.INCIDENT_RESPONSE: "Develop and test incident response plan with defined roles, escalation paths, and communication procedures.",
            ControlDomain.BUSINESS_CONTINUITY: "Establish BCP/DR plans with defined RTOs/RPOs and conduct regular testing exercises.",
            ControlDomain.VULNERABILITY_MANAGEMENT: "Implement vulnerability scanning, patch management SLAs, and remediation tracking.",
            ControlDomain.LOGGING_MONITORING: "Deploy centralized logging (SIEM), alerting, and 24/7 monitoring capabilities.",
            ControlDomain.CHANGE_MANAGEMENT: "Implement formal change management process with testing, approval gates, and rollback procedures.",
            ControlDomain.CLOUD_SECURITY: "Adopt cloud security best practices: CIS benchmarks, CSPM tools, and shared responsibility documentation.",
            ControlDomain.THIRD_PARTY_MANAGEMENT: "Establish vendor risk management program with tiered assessment requirements.",
            ControlDomain.PRIVACY: "Implement privacy controls including data minimization, consent management, and breach notification procedures.",
            ControlDomain.APPLICATION_SECURITY: "Implement SDLC security practices including code review, SAST/DAST, and dependency scanning.",
            ControlDomain.ENDPOINT_SECURITY: "Deploy EDR solution, enforce device management, and maintain patch compliance.",
            ControlDomain.PHYSICAL_SECURITY: "Implement physical access controls, surveillance, and environmental monitoring.",
            ControlDomain.HUMAN_RESOURCES: "Enforce background checks, security awareness training, and secure offboarding procedures.",
            ControlDomain.ASSET_MANAGEMENT: "Maintain comprehensive asset inventory with classification and lifecycle management.",
            ControlDomain.COMPLIANCE: "Map controls to regulatory requirements and maintain compliance evidence repository.",
        }
        
        return recommendations.get(
            eval.domain,
            "Review and strengthen control implementation to meet organizational requirements."
        )
