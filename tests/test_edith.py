"""
EDITH Automated Test Suite
Unit & Integration Tests for EASM, CT Watchdog, Takeover Sentinel, and DNS Hygiene
Author: Mr. Girish Ramesh Kukreja
"""

import unittest
from edith.core.ct_watchdog import CTWatchdog
from edith.core.takeover_sentinel import TakeoverSentinel
from edith.core.shadow_asset_scanner import ShadowAssetScanner
from edith.core.dns_zone_sentinel import DNSZoneSentinel
from edith.core.edith_scorecard import EdithScorecard

class TestEdithSuite(unittest.TestCase):

    def setUp(self):
        self.domain = "acme-cyberdefense.org"

    def test_01_ct_watchdog_shadow_subdomain(self):
        watchdog = CTWatchdog(self.domain)
        cert = {
            "domain": "dev-payment.acme-cyberdefense.org",
            "issuer": "Let's Encrypt",
            "valid_until": "2027-01-01T00:00:00Z"
        }
        res = watchdog.inspect_certificate(cert)
        self.assertTrue(res["is_shadow"])
        self.assertIn("dev", res["detected_keywords"])
        self.assertIn("SHADOW_IT_SUBDOMAIN_DETECTED", res["flags"])

    def test_02_ct_watchdog_wildcard_detection(self):
        watchdog = CTWatchdog(self.domain)
        cert = {
            "domain": "*.internal.acme-cyberdefense.org",
            "issuer": "DigiCert",
            "valid_until": "2027-01-01T00:00:00Z"
        }
        res = watchdog.inspect_certificate(cert)
        self.assertTrue(res["is_wildcard"])
        self.assertIn("WILDCARD_CERTIFICATE_EXPOSURE", res["flags"])

    def test_03_ct_watchdog_untrusted_ca(self):
        watchdog = CTWatchdog(self.domain)
        cert = {
            "domain": "vpn.acme-cyberdefense.org",
            "issuer": "untrusted_root_corp",
            "valid_until": "2027-01-01T00:00:00Z"
        }
        res = watchdog.inspect_certificate(cert)
        self.assertIn("UNTRUSTED_ISSUING_CA", res["flags"])
        self.assertEqual(res["risk_level"], "CRITICAL")

    def test_04_takeover_sentinel_s3_vulnerability(self):
        sentinel = TakeoverSentinel()
        res = sentinel.inspect_cname(
            subdomain="assets.acme-cyberdefense.org",
            cname_target="acme-assets.s3.amazonaws.com",
            http_body_snippet="<Code>NoSuchBucket</Code>",
            http_status=404
        )
        self.assertTrue(res["is_vulnerable"])
        self.assertEqual(res["confidence"], "CONFIRMED")
        self.assertEqual(res["severity"], "CRITICAL")
        self.assertEqual(res["cloud_provider"], "AWS S3")

    def test_05_takeover_sentinel_github_pages(self):
        sentinel = TakeoverSentinel()
        res = sentinel.inspect_cname(
            subdomain="docs.acme-cyberdefense.org",
            cname_target="acme.github.io",
            http_body_snippet="There isn't a GitHub Pages site here",
            http_status=404
        )
        self.assertTrue(res["is_vulnerable"])
        self.assertEqual(res["confidence"], "CONFIRMED")
        self.assertEqual(res["cloud_provider"], "GitHub Pages")

    def test_06_takeover_sentinel_secure_target(self):
        sentinel = TakeoverSentinel()
        res = sentinel.inspect_cname(
            subdomain="portal.acme-cyberdefense.org",
            cname_target="traffic.cloudflare.net",
            http_body_snippet="Welcome to Acme Portal",
            http_status=200
        )
        self.assertFalse(res["is_vulnerable"])
        self.assertEqual(res["severity"], "INFO")

    def test_07_shadow_asset_scanner_ports(self):
        scanner = ShadowAssetScanner()
        res = scanner.audit_service("gateway.acme.org", 9200, is_open=True)
        self.assertEqual(res["service"], "Elasticsearch")
        self.assertEqual(res["risk"], "CRITICAL")

        res_redis = scanner.audit_service("gateway.acme.org", 6379, is_open=True)
        self.assertEqual(res_redis["service"], "Redis Cache")
        self.assertEqual(res_redis["risk"], "CRITICAL")

    def test_08_shadow_asset_scanner_git_exposure(self):
        scanner = ShadowAssetScanner()
        res = scanner.audit_exposed_path("gateway.acme.org", "/.git/HEAD", 200, "ref: refs/heads/main")
        self.assertTrue(res["is_exposed"])
        self.assertEqual(res["risk"], "CRITICAL")

    def test_09_dns_sentinel_dmarc_audit(self):
        sentinel = DNSZoneSentinel(self.domain)
        # Missing DMARC
        res_missing = sentinel.audit_dmarc(None)
        self.assertEqual(res_missing["status"], "FAIL")
        self.assertEqual(res_missing["severity"], "HIGH")

        # p=none
        res_none = sentinel.audit_dmarc("v=DMARC1; p=none;")
        self.assertEqual(res_none["status"], "WARN")
        self.assertEqual(res_none["severity"], "MEDIUM")

        # p=reject
        res_reject = sentinel.audit_dmarc("v=DMARC1; p=reject;")
        self.assertEqual(res_reject["status"], "PASS")

    def test_10_dns_sentinel_spf_audit(self):
        sentinel = DNSZoneSentinel(self.domain)
        # Catastrophic +all
        res_plus = sentinel.audit_spf("v=spf1 +all")
        self.assertEqual(res_plus["status"], "FAIL")
        self.assertEqual(res_plus["severity"], "CRITICAL")

        # Strict -all
        res_strict = sentinel.audit_spf("v=spf1 include:_spf.google.com -all")
        self.assertEqual(res_strict["status"], "PASS")

    def test_11_dns_sentinel_caa_audit(self):
        sentinel = DNSZoneSentinel(self.domain)
        res_no_caa = sentinel.audit_caa([])
        self.assertEqual(res_no_caa["status"], "WARN")

        res_caa = sentinel.audit_caa(["0 issue 'letsencrypt.org'"])
        self.assertEqual(res_caa["status"], "PASS")

    def test_12_dns_sentinel_zone_walking(self):
        sentinel = DNSZoneSentinel(self.domain)
        res_vuln = sentinel.audit_dnssec_zone_walking(nsec_present=True, nsec3_present=False)
        self.assertEqual(res_vuln["status"], "FAIL")

        res_mitigated = sentinel.audit_dnssec_zone_walking(nsec_present=True, nsec3_present=True)
        self.assertEqual(res_mitigated["status"], "PASS")

    def test_13_edith_scorecard_compilation(self):
        scorecard = EdithScorecard(self.domain)
        ct_data = {
            "total_certificates_analyzed": 2,
            "shadow_infrastructure_count": 1,
            "discovered_assets": [{"domain": "dev.acme.org", "risk_level": "HIGH", "is_shadow": True}]
        }
        takeover_data = {
            "total_records_audited": 1,
            "critical_dangling_records": 1,
            "findings": [{"subdomain": "assets.acme.org", "severity": "CRITICAL"}]
        }
        asset_data = {
            "total_checks": 2,
            "port_findings": [{"port": 9200, "risk": "CRITICAL"}],
            "path_findings": [{"path": "/.env", "risk": "CRITICAL"}]
        }
        dns_data = [{"check": "DMARC", "severity": "HIGH", "status": "FAIL"}]

        res = scorecard.compile_scorecard(ct_data, takeover_data, asset_data, dns_data)
        self.assertIn("external_exposure_index", res)
        self.assertIn("perimeter_resilience_score", res)
        self.assertEqual(res["overall_status"], "CRITICAL_RISK")
        self.assertEqual(res["compliance_mapping"]["nist_sp_800_53"]["status"], "NON_COMPLIANT")
        self.assertGreaterEqual(len(res["prioritized_remediations"]), 3)

if __name__ == "__main__":
    unittest.main()
