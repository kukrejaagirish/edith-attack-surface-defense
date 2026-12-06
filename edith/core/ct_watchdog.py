"""
EDITH CT Watchdog: Certificate Transparency Log Streaming & Shadow Domain Sentinel
MITRE ATT&CK: Reconnaissance - Search Open Technical Databases (T1596.003)
Author: Mr. Girish Ramesh Kukreja
"""

import re
from typing import Dict, List, Any, Optional
from datetime import datetime, timezone

SHADOW_KEYWORDS = [
    "dev", "staging", "uat", "test", "legacy", "vpn", "internal",
    "corp", "admin", "k8s", "jenkins", "backup", "db", "api-dev",
    "sandbox", "portal", "preprod", "stage"
]

HIGH_RISK_CA_FINGERPRINTS = [
    "untrusted_root", "self_signed", "expired_intermediate"
]

class CTWatchdog:
    def __init__(self, target_domain: str):
        self.target_domain = target_domain.lower().strip()
        self.discovered_assets: List[Dict[str, Any]] = []

    def inspect_certificate(self, cert_entry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates a Certificate Transparency record for shadow infrastructure,
        wildcard sprawl, or unauthorized brand issuance.
        """
        domain_name = cert_entry.get("domain", "").lower().strip()
        issuer = cert_entry.get("issuer", "Unknown CA")
        valid_until = cert_entry.get("valid_until", "")
        san_list = [s.lower().strip() for s in cert_entry.get("sans", [])]
        
        is_wildcard = domain_name.startswith("*.") or any(s.startswith("*.") for s in san_list)
        is_shadow = False
        detected_keywords = []

        sub_clean = domain_name.replace(f".{self.target_domain}", "").replace("*.", "")
        parts = re.split(r"[-._]", sub_clean)
        for p in parts:
            if p in SHADOW_KEYWORDS:
                is_shadow = True
                detected_keywords.append(p)

        # Calculate risk score
        risk_score = 10
        risk_level = "LOW"
        flags = []

        if is_wildcard:
            risk_score += 25
            flags.append("WILDCARD_CERTIFICATE_EXPOSURE")

        if is_shadow:
            risk_score += 40
            flags.append("SHADOW_IT_SUBDOMAIN_DETECTED")

        if any(untrusted in issuer.lower() for untrusted in HIGH_RISK_CA_FINGERPRINTS):
            risk_score += 35
            flags.append("UNTRUSTED_ISSUING_CA")

        # Expiry inspection
        days_to_expire = None
        if valid_until:
            try:
                exp_date = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                days_to_expire = (exp_date - now).days
                if days_to_expire < 0:
                    risk_score += 30
                    flags.append("CERTIFICATE_EXPIRED")
                elif days_to_expire < 15:
                    risk_score += 20
                    flags.append("CERTIFICATE_EXPIRING_SOON")
            except Exception:
                pass

        if risk_score >= 70:
            risk_level = "CRITICAL"
        elif risk_score >= 50:
            risk_level = "HIGH"
        elif risk_score >= 30:
            risk_level = "MEDIUM"

        result = {
            "domain": domain_name,
            "target_domain": self.target_domain,
            "issuer": issuer,
            "valid_until": valid_until,
            "days_to_expire": days_to_expire,
            "is_wildcard": is_wildcard,
            "is_shadow": is_shadow,
            "detected_keywords": detected_keywords,
            "risk_score": min(risk_score, 100),
            "risk_level": risk_level,
            "flags": flags,
            "mitre_technique": "T1596.003",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        self.discovered_assets.append(result)
        return result

    def scan_log_batch(self, cert_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Scans a batch of certificate entries and aggregates exposure findings."""
        results = [self.inspect_certificate(entry) for entry in cert_entries]
        shadow_count = sum(1 for r in results if r["is_shadow"])
        wildcard_count = sum(1 for r in results if r["is_wildcard"])
        critical_count = sum(1 for r in results if r["risk_level"] in ("CRITICAL", "HIGH"))

        return {
            "target_domain": self.target_domain,
            "total_certificates_analyzed": len(results),
            "shadow_infrastructure_count": shadow_count,
            "wildcard_certificates_count": wildcard_count,
            "high_risk_exposures": critical_count,
            "discovered_assets": results
        }
