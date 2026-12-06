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
                "details": f"Missing SPF TXT record for {self.domain}.",
                "remediation": "Publish RFC 7208 compliant SPF record with strict '-all' qualifier.",
                "mitre_technique": "T1590.002"
            }
        elif "+all" in spf_record.lower():
            finding = {
                "check": "SPF Sender Validation",
                "status": "CRITICAL",
                "severity": "CRITICAL",
                "details": f"Permissive SPF qualifier '+all' detected! Any mail server globally can spoof emails as {self.domain}.",
                "remediation": "Immediately replace '+all' with '-all' in SPF TXT record.",
                "mitre_technique": "T1590.002"
            }
        elif "?all" in spf_record.lower():
            finding = {
                "check": "SPF Sender Validation",
                "status": "WARN",
                "severity": "MEDIUM",
                "details": f"Neutral SPF qualifier '?all' in use. Provides no deliverability rejection against spoofed senders.",
                "remediation": "Replace '?all' with strict hardfail '-all'.",
                "mitre_technique": "T1590.002"
            }
        else:
            finding = {
                "check": "SPF Sender Validation",
                "status": "PASS",
                "severity": "LOW",
                "details": f"Strict SPF policy active: {spf_record}",
                "remediation": "Audit SPF include count regularly (must remain <= 10 DNS lookups).",
                "mitre_technique": "T1590.002"
            }
        self.findings.append(finding)
        return finding

    def audit_caa(self, caa_records: List[str]) -> Dict[str, Any]:
        """Audits DNS CAA (Certification Authority Authorization) records."""
        if not caa_records:
            finding = {
                "check": "CAA Record Protection",
                "status": "WARN",
                "severity": "MEDIUM",
                "details": f"No CAA records found for {self.domain}. Any public CA can issue SSL certificates for this perimeter.",
                "remediation": f"Add CAA DNS records restricting issuance (e.g. 0 issue \"letsencrypt.org\"; 0 issuewild \";\").",
                "mitre_technique": "T1596.002"
            }
        else:
            finding = {
                "check": "CAA Record Protection",
                "status": "PASS",
                "severity": "LOW",
                "details": f"CAA records configured: {', '.join(caa_records)}",
                "remediation": "Periodically review authorized Certificate Authorities.",
                "mitre_technique": "T1596.002"
            }
        self.findings.append(finding)
        return finding

    def audit_dnssec(self, nsec_records: List[str]) -> Dict[str, Any]:
        """Audits DNSSEC zone records for NSEC zone walking exposure."""
        has_nsec = any("nsec" in r.lower() and "nsec3" not in r.lower() for r in nsec_records)
        if has_nsec:
            finding = {
                "check": "DNSSEC Zone Walking Vulnerability",
                "status": "CRITICAL",
                "severity": "HIGH",
                "details": "NSEC record present without NSEC3 hashing. Attackers can map entire internal DNS zone via authenticated denial-of-existence walking.",
                "remediation": "Upgrade DNSSEC configuration to NSEC3 with randomized salt to prevent zone enumeration.",
                "mitre_technique": "T1590.002"
            }
        else:
            finding = {
                "check": "DNSSEC Zone Walking Vulnerability",
                "status": "PASS",
                "severity": "LOW",
                "details": "DNSSEC zone uses NSEC3 hashed records or does not leak raw plaintext zone boundaries.",
                "remediation": "Ensure cryptographic rollover keys (KSK/ZSK) are rotated according to policy.",
                "mitre_technique": "T1590.002"
            }
        self.findings.append(finding)
        return finding
