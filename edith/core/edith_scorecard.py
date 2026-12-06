"""
EDITH Scorecard: Enterprise External Exposure Index (EEI™) & EASM Compliance Engine
Author: Mr. Girish Ramesh Kukreja
"""

from typing import Dict, List, Any
from datetime import datetime, timezone

class EdithScorecard:
    def __init__(self, target_domain: str):
        self.target_domain = target_domain
        self.findings: List[Dict[str, Any]] = []

    def compile_scorecard(
        self,
        ct_results: Dict[str, Any],
        takeover_results: Dict[str, Any],
        asset_results: Dict[str, Any],
        dns_results: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Compiles all telemetry vectors into a quantitative External Attack Surface
        Risk Index and regulatory compliance posture report.
        """
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0

        # From CT
        for asset in ct_results.get("discovered_assets", []):
            lvl = asset.get("risk_level", "LOW")
            if lvl == "CRITICAL":
                critical_count += 1
            elif lvl == "HIGH":
                high_count += 1
            elif lvl == "MEDIUM":
                medium_count += 1
            else:
                low_count += 1

        # From Takeover
        for finding in takeover_results.get("findings", []):
            sev = finding.get("severity", "LOW")
            if sev == "CRITICAL":
                critical_count += 1
            elif sev == "HIGH":
                high_count += 1
            elif sev == "MEDIUM":
                medium_count += 1
            else:
                low_count += 1

        # From Asset Scanner
        for pf in asset_results.get("port_findings", []):
            r = pf.get("risk", "LOW")
            if r == "CRITICAL":
                critical_count += 1
            elif r == "HIGH":
                high_count += 1
            elif r == "MEDIUM":
                medium_count += 1
            else:
                low_count += 1

        for ph in asset_results.get("path_findings", []):
            r = ph.get("risk", "LOW")
            if r == "CRITICAL":
                critical_count += 1
            elif r == "HIGH":
                high_count += 1
            elif r == "MEDIUM":
                medium_count += 1
            else:
                low_count += 1

        # From DNS
        for df in dns_results:
            sev = df.get("severity", "LOW")
            if sev == "CRITICAL":
                critical_count += 1
            elif sev == "HIGH":
                high_count += 1
            elif sev == "MEDIUM":
                medium_count += 1
            else:
                low_count += 1

        raw_exposure = (critical_count * 25) + (high_count * 15) + (medium_count * 5)
        exposure_index = min(100, raw_exposure)
        perimeter_resilience_score = max(0, 100 - exposure_index)

        if perimeter_resilience_score >= 85:
            grade = "A (HARDENED)"
            status = "LOW_RISK"
        elif perimeter_resilience_score >= 70:
            grade = "B (MODERATE)"
            status = "MEDIUM_RISK"
        elif perimeter_resilience_score >= 50:
            grade = "C (ELEVATED)"
            status = "HIGH_RISK"
        else:
            grade = "F (CRITICAL_EXPOSURE)"
            status = "CRITICAL_RISK"

        compliance = {
            "nist_sp_800_53": {
                "framework": "NIST SP 800-53 Rev. 5",
                "controls": ["AC-17 (Remote Access)", "CA-7 (Continuous Monitoring)", "SC-7 (Boundary Protection)"],
                "status": "NON_COMPLIANT" if critical_count > 0 else ("PARTIALLY_COMPLIANT" if high_count > 0 else "COMPLIANT")
            },
            "rbi_cybersecurity_framework": {
                "framework": "RBI Cyber Security Framework for Banks & FinTechs",
                "controls": ["Annex 1: Perimeter Defense", "Annex 2: Shadow IT & Cloud Asset Discovery"],
                "status": "NON_COMPLIANT" if (critical_count > 0 or high_count > 1) else "COMPLIANT"
            },
            "cert_in_directions": {
                "framework": "CERT-In Cyber Security Directions (Section 70B)",
                "controls": ["Attack Surface Management", "Vulnerability Remediation within SLA"],
                "status": "MANDATORY_ACTION_REQUIRED" if critical_count > 0 else "SATISFACTORY"
            },
            "iso_27001_2022": {
                "framework": "ISO/IEC 27001:2022",
                "controls": ["A.8.20 (Network Security)", "A.8.23 (Web Filtering)", "A.8.26 (Application Security)"],
                "status": "ACTION_REQUIRED" if high_count + critical_count > 0 else "CONFORMING"
            }
        }

        remediations = []
        if takeover_results.get("critical_dangling_records", 0) > 0:
            remediations.append("URGENT: Deprovision dangling CNAME records pointing to unclaimed S3/Azure/GitHub pages.")
        if any(pf.get("risk") == "CRITICAL" for pf in asset_results.get("port_findings", [])):
            remediations.append("URGENT: Block public ingress to unauthenticated databases (Elasticsearch 9200, Redis 6379, MongoDB 27017).")
        if any(ph.get("risk") == "CRITICAL" for ph in asset_results.get("path_findings", [])):
            remediations.append("URGENT: Invalidate exposed .git / .env credentials and configure web server access restrictions.")
        if ct_results.get("shadow_infrastructure_count", 0) > 0:
            remediations.append("HIGH: Enforce centralized DNS governance over shadow staging and development subdomains.")

        return {
            "target_domain": self.target_domain,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "external_exposure_index": exposure_index,
            "perimeter_resilience_score": perimeter_resilience_score,
            "security_grade": grade,
            "overall_status": status,
            "vulnerability_metrics": {
                "critical": critical_count,
                "high": high_count,
                "medium": medium_count,
                "low": low_count,
                "total_assets_scanned": (
                    ct_results.get("total_certificates_analyzed", 0) +
                    takeover_results.get("total_records_audited", 0) +
                    asset_results.get("total_checks", 0) +
                    len(dns_results)
                )
            },
            "mitre_attack_coverage": [
                {"id": "T1596.003", "tactic": "Reconnaissance", "technique": "Search Open Technical Databases: CT Logs"},
                {"id": "T1584.004", "tactic": "Resource Development", "technique": "Compromise Infrastructure: Dangling DNS"},
                {"id": "T1595.001", "tactic": "Reconnaissance", "technique": "Active Scanning: Scanning IP Blocks & Ports"},
                {"id": "T1190", "tactic": "Initial Access", "technique": "Exploit Public-Facing Application: Exposed Endpoints"},
                {"id": "T1590.002", "tactic": "Reconnaissance", "technique": "Gather Victim Network Info: DNS Records"}
            ],
            "compliance_mapping": compliance,
            "prioritized_remediations": remediations
        }
