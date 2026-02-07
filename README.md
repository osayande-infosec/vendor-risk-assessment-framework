# Third-Party Vendor Risk Assessment Framework

A comprehensive Python-based framework for evaluating vendor security posture, managing control assessments, and automating third-party risk management (TPRM) workflows.

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│              Third-Party Vendor Risk Assessment Framework                     │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐                   │
│  │   Vendor     │    │   Security   │    │    Risk      │                   │
│  │   Intake     │───▶│  Assessment  │───▶│   Scoring    │                   │
│  │   Portal     │    │   Engine     │    │   Engine     │                   │
│  └──────────────┘    └──────────────┘    └──────────────┘                   │
│         │                   │                   │                            │
│         ▼                   ▼                   ▼                            │
│  ┌──────────────────────────────────────────────────────────┐               │
│  │               Control Assessment Workflow                 │               │
│  │    ┌────────┐  ┌─────────┐  ┌──────────┐  ┌─────────┐   │               │
│  │    │ Tier 1 │  │ Tier 2  │  │  Tier 3  │  │ Tier 4  │   │               │
│  │    │Critical│  │  High   │  │  Medium  │  │   Low   │   │               │
│  │    └────────┘  └─────────┘  └──────────┘  └─────────┘   │               │
│  └──────────────────────────────────────────────────────────┘               │
│                              │                                               │
│         ┌────────────────────┼────────────────────┐                         │
│         ▼                    ▼                    ▼                          │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐                   │
│  │  Compliance  │    │  Remediation │    │  Executive   │                   │
│  │  Tracking    │    │  Tracking    │    │  Reporting   │                   │
│  └──────────────┘    └──────────────┘    └──────────────┘                   │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 📁 Project Structure

```
vendor-risk-assessment-framework/
├── src/
│   ├── models/                    # Data models
│   │   ├── vendor.py             # Vendor data model
│   │   ├── assessment.py         # Assessment model
│   │   └── risk_score.py         # Risk scoring model
│   ├── engine/
│   │   ├── risk_scoring.py       # Risk calculation engine
│   │   ├── assessment_workflow.py# Workflow orchestration
│   │   └── control_evaluator.py  # Control assessment logic
│   ├── templates/
│   │   ├── security_questionnaire.py    # SIG-based questionnaire
│   │   ├── compliance_checklist.py      # Compliance checklists
│   │   └── vendor_scorecard.py          # Vendor scorecard template
│   ├── reports/
│   │   ├── assessment_report.py  # Assessment report generator
│   │   └── executive_summary.py  # Executive summary generator
│   └── utils/
│       ├── database.py           # SQLite database handler
│       └── validators.py         # Input validation
├── data/
│   ├── control_frameworks/       # NIST, ISO, SOC2 mappings
│   └── sample_vendors/           # Sample vendor data
├── tests/
│   └── test_risk_scoring.py      # Unit tests
├── requirements.txt
└── README.md
```

## 🚀 Features

### Vendor Security Evaluation
- **SIG-Based Questionnaire**: Industry-standard Standardized Information Gathering questionnaire
- **Tiered Assessment**: 4-tier risk classification based on vendor criticality
- **Control Domain Coverage**: 18 security control domains mapped to NIST/ISO/SOC2

### Control Assessment Workflows
- **Automated Scoring**: Weighted risk scoring across all control domains
- **Gap Analysis**: Identify control gaps and remediation requirements
- **Evidence Collection**: Track evidence submission and validation
- **Approval Workflow**: Multi-level approval for vendor onboarding

### Risk Management
- **Inherent Risk Calculation**: Business impact × likelihood scoring
- **Residual Risk Tracking**: Post-remediation risk levels
- **Continuous Monitoring**: Periodic reassessment scheduling
- **Risk Trend Analysis**: Historical risk score tracking

### Reporting
- **Vendor Scorecards**: Visual risk posture summary per vendor
- **Portfolio Risk View**: Aggregate risk across all vendors
- **Compliance Mapping**: Control coverage by framework
- **Executive Summaries**: Board-ready risk reports

## 📦 Quick Start

```bash
cd vendor-risk-assessment-framework
pip install -r requirements.txt
python -m src.main --demo
```

## 🔐 Compliance Framework Mappings

| Framework | Coverage |
|-----------|----------|
| NIST CSF  | Full mapping across 5 functions |
| ISO 27001 | Annex A controls |
| SOC 2     | Trust Service Criteria |
| GDPR      | Data processing requirements |
| HIPAA     | Security Rule requirements |
| PCI DSS   | 12 requirements |

## 📝 License

MIT License
