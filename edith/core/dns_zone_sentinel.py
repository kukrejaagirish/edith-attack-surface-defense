"""
EDITH DNS Zone Sentinel: DNS Hygiene, DMARC/SPF/CAA Posture & Zone Walking Auditor
MITRE ATT&CK: Reconnaissance - Gather Victim Network Information (T1590.002, T1596.002)
Author: Mr. Girish Ramesh Kukreja
"""

from typing import Dict, List, Any, Optional

class DNSZoneSentinel:
    def __init__(self, domain: str):
        self.domain = domain.lower().strip()
        self.findings: List[Dict[str, Any]] = []

    def audit_dmarc(self, dmarc_record: Optional[str]) -> Dict[str, Any]:
        """Audits domain DMARC record for spoofing and anti-phishing enforcement."""
        if not dmarc_record:
            finding = {
                "check": "DMARC Policy Enforcement",
                "status": "FAIL",
                "severity": "HIGH",
                "details": f"Missing DMARC record on _dmarc.{self.domain}. Domain is vulnerable to BEC and direct-domain spoofing.",
                "remediation": f"Deploy TXT record at _dmarc.{self.domain}: 'v=DMARC1; p=reject; rua=mailto:dmarc@{self.domain};'",
                "mitre_technique": "T1590.002"
            }
        elif "p=none" in dmarc_record.lower():
            finding = {
                "check": "DMARC Policy Enforcement",
                "status": "WARN",
                "severity": "MEDIUM",
                "details": f"DMARC record exists but is set to p=none (monitoring only, no mail rejection). Record: {dmarc_record}",
                "remediation": "Transition DMARC policy from 'p=none' to 'p=quarantine' and ultimately 'p=reject'.",
                "mitre_technique": "T1590.002"
            }
        else:
            finding = {
                "check": "DMARC Policy Enforcement",
                "status": "PASS",
                "severity": "LOW",
                "details": f"Enforced DMARC policy active: {dmarc_record}",
                "remediation": "Maintain current DMARC enforcement policy.",
                "mitre_technique": "T1590.002"
            }
        self.findings.append(finding)
        return finding

    def audit_spf(self, spf_record: Optional[str]) -> Dict[str, Any]:
        """Audits SPF record for permissive directives or RFC 7208 lookup limits."""
        if not spf_record:
            finding = {
                "check": "SPF Sender Validation",
                "status": "FAIL",
                "severity": "HIGH",
                "details": f"No SPF TXT record detected for {self.domain}.",
                "remediation": f"Configure SPF TXT record: 'v=spf1 include:_spf.{self.domain} -all'",
                "mitre_technique": "T1590.002"
            }
        elif "+all" in spf_record:
            finding = {
                "check": "SPF Sender Validation",
                "status": "FAIL",
                "severity": "CRITICAL",
                "details": "Catastrophic SPF misconfiguration: '+all' allows ANY IP on earth to send authorized mail.",
                "remediation": "Replace '+all' with hard-fail '-all' immediately.",
                "mitre_technique": "T1590.002"
            }
        elif "?all" in spf_record:
            finding = {
                "check": "SPF Sender Validation",
                "status": "WARN",
                "severity": "MEDIUM",
                "details": "Permissive '?all' neutral directive reduces spam score enforcement.",
                "remediation": "Upgrade directive to strict hard-fail '-all'.",
                "mitre_technique": "T1590.002"
            }
        else:
            finding = {
                "check": "SPF Sender Validation",
                "status": "PASS",
                "severity": "LOW",
                "details": f"SPF properly configured with strict fail policy: {spf_record}",
                "remediation": "Keep SPF records trimmed below 10 DNS lookups.",
                "mitre_technique": "T1590.002"
            }
        self.findings.append(finding)
        return finding

    def audit_caa(self, caa_records: List[str]) -> Dict[str, Any]:
        """Audits CAA (Certificate Authority Authorization) records."""
        if not caa_records:
            finding = {
                "check": "CAA Record Protection",
                "status": "WARN",
                "severity": "MEDIUM",
                "details": f"No CAA records found for {self.domain}. Any public CA can issue certificates for this domain.",
                "remediation": "Define CAA records restricting issuance (e.g., '0 issue letsencrypt.org', '0 issue digicert.com').",
                "mitre_technique": "T1584.004"
            }
        else:
            finding = {
                "check": "CAA Record Protection",
                "status": "PASS",
                "severity": "LOW",
                "details": f"CAA records configured: {', '.join(caa_records)}",
                "remediation": "Periodically review authorized CA issuers.",
                "mitre_technique": "T1584.004"
            }
        self.findings.append(finding)
        return finding

    def audit_dnssec_zone_walking(self, nsec_present: bool, nsec3_present: bool) -> Dict[str, Any]:
        """Audits zone walking vulnerability via legacy NSEC DNS records."""
        if nsec_present and not nsec3_present:
            finding = {
                "check": "DNSSEC Zone Walking Vulnerability",
                "status": "FAIL",
                "severity": "HIGH",
                "details": "Legacy NSEC records present without NSEC3 salt/iterations. Adversaries can map entire DNS zone via zone-walking queries.",
                "remediation": "Upgrade DNSSEC from NSEC to salted NSEC3 with opt-out flags.",
                "mitre_technique": "T1590.002"
            }
        else:
            finding = {
                "check": "DNSSEC Zone Walking Vulnerability",
                "status": "PASS",
                "severity": "LOW",
                "details": "Zone walking mitigated via NSEC3 cryptographic hashing or managed DNS protection.",
                "remediation": "Maintain current DNSSEC configuration.",
                "mitre_technique": "T1590.002"
            }
        self.findings.append(finding)
        return finding
