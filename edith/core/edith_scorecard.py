"""
EDITH Scorecard: Quantitative External Exposure Index (EEI™) & Compliance Mapper
Author: Mr. Girish Ramesh Kukreja
"""

from typing import Dict, List, Any
from datetime import datetime, timezone

class EdithScorecard:
    def __init__(self, target_domain: str):
        self.target_domain = target_domain
        self.all_findings: List[Dict[str, Any]] = []

    def ingest_findings(self, findings: List[Dict[str, Any]]):
        self.all_findings.extend(findings)

    def calculate_score(self) -> Dict[str, Any]:
        """
        Calculates the External Exposure Index (EEI™: 0 to 100).
        0 = Fully Hardened / Zero Perimeter Exposure
        100 = Catastrophic External Attack Surface Exposure
        """
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0

        # Weights per severity
        for f in self.all_findings:
            sev = (f.get("severity") or f.get("risk") or f.get("risk_level") or "").upper()
            if sev == "CRITICAL":
                critical_count += 1
            elif sev == "HIGH":
                high_count += 1
            elif sev == "MEDIUM":
                medium_count += 1
            elif sev == "LOW":
                low_count += 1

        raw_score = (critical_count * 25) + (high_count * 15) + (medium_count * 5) + (low_count * 1)
        eei_score = min(raw_score, 100)

        # Grade assignment
        if eei_score == 0:
            grade = "A+"
            status = "HARDENED_PERIMETER"
        elif eei_score <= 20:
            grade = "A"
            status = "LOW_RISK"
        elif eei_score <= 45:
            grade = "B"
            status = "MODERATE_EXPOSURE"
        elif eei_score <= 70:
            grade = "C"
            status = "ELEVATED_RISK"
        elif eei_score <= 85:
            grade = "D"
            status = "HIGH_COMPROMISE_RISK"
        else:
            grade = "F"
            status = "CRITICAL_ATTACK_SURFACE_BREACH_RISK"

        # Compliance mappings
        compliance = {
            "NIST SP 800-53 Rev 5": {
                "controls": ["CM-7 (Least Functionality)", "SC-7 (Boundary Protection)", "RA-5 (Vulnerability Monitoring)"],
                "status": "NON-COMPLIANT" if critical_count > 0 or high_count > 0 else "COMPLIANT"
            },
            "RBI Cyber Security Framework": {
                "controls": ["Annex 1.G.3 (Internet Facing Applications & Ports)", "Annex 1.G.6 (DNS & Anti-Spoofing Controls)"],
                "status": "NON-COMPLIANT" if (critical_count + high_count) > 0 else "COMPLIANT"
            },
            "CERT-In Cyber Security Directions (Section 70B)": {
                "mandate": "Mandatory mitigation and reporting of perimeter service exposures and unauthorized domain assets within 6 hours.",
                "status": "ACTION_REQUIRED" if critical_count > 0 else "SATISFACTORY"
            },
            "ISO/IEC 27001:2022": {
                "controls": ["A.8.20 (Network Security)", "A.8.24 (Use of Cryptography)"],
                "status": "NON-CONFORMANT" if critical_count > 0 else "CONFORMANT"
            }
        }

        return {
            "target_domain": self.target_domain,
            "eei_score": eei_score,
            "security_grade": grade,
            "perimeter_status": status,
            "metrics": {
                "critical_vulnerabilities": critical_count,
                "high_vulnerabilities": high_count,
                "medium_vulnerabilities": medium_count,
                "low_vulnerabilities": low_count,
                "total_findings": len(self.all_findings)
            },
            "compliance_posture": compliance,
            "evaluation_timestamp": datetime.now(timezone.utc).isoformat()
        }
