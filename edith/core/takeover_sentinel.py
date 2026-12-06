"""
EDITH Takeover Sentinel: Subdomain Takeover & Dangling DNS Choke Point Auditor
MITRE ATT&CK: Resource Development - Compromise Infrastructure (T1584.004)
Author: Mr. Girish Ramesh Kukreja
"""

from typing import Dict, List, Any, Optional

CLOUD_FINGERPRINTS = {
    "AWS S3": {
        "cname_keywords": ["s3.amazonaws.com", "s3-website"],
        "error_signatures": ["NoSuchBucket", "The specified bucket does not exist", "BucketNotFound"]
    },
    "GitHub Pages": {
        "cname_keywords": ["github.io"],
        "error_signatures": ["There isn't a GitHub Pages site here", "For root URLs (like http://example.com/)"]
    },
    "Heroku": {
        "cname_keywords": ["herokudns.com", "herokussl.com", "herokuapp.com"],
        "error_signatures": ["No such app", "Heroku | No such app", "item not found"]
    },
    "Azure": {
        "cname_keywords": ["azurewebsites.net", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net"],
        "error_signatures": ["404 Web Site not found", "The resource you are looking for has been removed"]
    },
    "Zendesk": {
        "cname_keywords": ["zendesk.com"],
        "error_signatures": ["Help Center Closed", "No such help desk"]
    },
    "Shopify": {
        "cname_keywords": ["myshopify.com"],
        "error_signatures": ["Sorry, this shop is currently unavailable"]
    }
}

class TakeoverSentinel:
    def __init__(self):
        self.audited_records: List[Dict[str, Any]] = []

    def inspect_cname(self, subdomain: str, cname_target: str, http_body_snippet: Optional[str] = None, http_status: Optional[int] = None) -> Dict[str, Any]:
        """
        Audits a CNAME record against known vulnerable cloud provider signatures
        to detect high-severity dangling DNS subdomain takeovers.
        """
        subdomain = subdomain.lower().strip()
        cname_target = cname_target.lower().strip()
        body = (http_body_snippet or "").lower()

        matched_provider = None
        is_vulnerable = False
        confidence = "NONE"
        remediation = "No action required. CNAME is healthy or managed."

        for provider, config in CLOUD_FINGERPRINTS.items():
            if any(kw in cname_target for kw in config["cname_keywords"]):
                matched_provider = provider
                # Check for unclaimed error signatures
                for sig in config["error_signatures"]:
                    if sig.lower() in body or (http_status in (404, 502) and any(sig.lower() in body for sig in config["error_signatures"])):
                        is_vulnerable = True
                        confidence = "CONFIRMED"
                        remediation = f"URGENT: Dangling CNAME points to unclaimed {provider} resource. Immediately delete DNS CNAME record for '{subdomain}' or claim bucket/instance on {provider}."
                        break
                    elif http_status == 404:
                        is_vulnerable = True
                        confidence = "HIGH_LIKELIHOOD"
                        remediation = f"HIGH: HTTP 404 returned on {provider} target '{cname_target}'. Verify ownership or remove dangling DNS entry."
                break

        severity = "CRITICAL" if (is_vulnerable and confidence == "CONFIRMED") else (
            "HIGH" if is_vulnerable else "INFO"
        )

        result = {
            "subdomain": subdomain,
            "cname_target": cname_target,
            "cloud_provider": matched_provider or "Generic / Third-Party",
            "is_vulnerable": is_vulnerable,
            "confidence": confidence,
            "severity": severity,
            "remediation": remediation,
            "mitre_technique": "T1584.004",
            "http_status": http_status
        }
        self.audited_records.append(result)
        return result

    def scan_cname_batch(self, records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Audits a batch of DNS CNAME entries."""
        results = [
            self.inspect_cname(
                r.get("subdomain", ""),
                r.get("cname", ""),
                r.get("body_snippet", ""),
                r.get("http_status")
            )
            for r in records
        ]
        vulnerable_count = sum(1 for r in results if r["is_vulnerable"])
        critical_count = sum(1 for r in results if r["severity"] == "CRITICAL")

        return {
            "total_records_audited": len(results),
            "vulnerable_takeover_count": vulnerable_count,
            "critical_dangling_records": critical_count,
            "findings": results
        }
