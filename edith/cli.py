"""
EDITH CLI: Autonomous External Attack Surface Management & Rogue Asset Reconnaissance
Tony Stark Protocol: Even Dead, I'm The Hero
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
"""

import sys
import os
import json
import argparse
from typing import Dict, Any

from edith.core.ct_watchdog import CTWatchdog
from edith.core.takeover_sentinel import TakeoverSentinel
from edith.core.shadow_asset_scanner import ShadowAssetScanner
from edith.core.dns_zone_sentinel import DNSZoneSentinel
from edith.core.edith_scorecard import EdithScorecard

# ANSI Color Codes
CYAN = "\033[96m"
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

BANNER = f"""{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════════════════════╗
║   ███████╗██████╗ ██╗████████╗██╗  ██╗                                       ║
║   ██╔════╝██╔══██╗██║╚══██╔══╝██║  ██║                                       ║
║   █████╗  ██║  ██║██║   ██║   ███████║                                       ║
║   ██╔══╝  ██║  ██║██║   ██║   ██╔══██║                                       ║
║   ███████╗██████╔╝██║   ██║   ██║  ██║   [EVEN DEAD, I'M THE HERO]           ║
║   ╚══════╝╚═════╝ ╚═╝   ╚═╝   ╚═╝  ╚═╝   v1.0.0 ENTERPRISE EASM              ║
║                                                                              ║
║   Autonomous External Attack Surface Management & Rogue Asset Recon Engine   ║
║   Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher               ║
╚══════════════════════════════════════════════════════════════════════════════╝{RESET}"""

def run_recon_campaign(scenario_path: str, export_path: str = None):
    print(BANNER)
    print(f"\n{BLUE}[*] Initializing EDITH Tactical EASM Reconnaissance Pipeline...{RESET}")
    print(f"{DIM}[*] Ingesting perimeter telemetry profile: {scenario_path}{RESET}")

    with open(scenario_path, "r") as f:
        data = json.load(f)

    target_domain = data.get("target_domain", "acme-corp.com")
    org_name = data.get("organization", "Enterprise Perimeter")
    print(f"{CYAN}{BOLD}[TARGET LOCK]{RESET} Organization: {BOLD}{org_name}{RESET} | Domain: {BOLD}{target_domain}{RESET}\n")

    # 1. CT Log Watchdog
    print(f"{MAGENTA}{BOLD}[PHASE 1] Certificate Transparency (CT) Log Streaming & Shadow IT Audit{RESET}")
    print(f"{DIM}Mapping TLS certificates, wildcard sprawl & shadow staging subdomains...{RESET}")
    ct_watchdog = CTWatchdog(target_domain)
    ct_results = ct_watchdog.scan_log_batch(data.get("ct_certificates", []))

    for asset in ct_results["discovered_assets"]:
        risk_color = RED if asset["risk_level"] == "CRITICAL" else (YELLOW if asset["risk_level"] == "HIGH" else GREEN)
        flag_str = ", ".join(asset["flags"]) if asset["flags"] else "CLEAN"
        print(f"  ├─ [{risk_color}{asset['risk_level']}{RESET}] {asset['domain']}")
        print(f"  │    Issuer: {asset['issuer']} | Flags: {flag_str}")
        if asset["is_shadow"]:
            print(f"  │    {RED}[!]{RESET} Shadow keywords detected: {asset['detected_keywords']}")
    print(f"  └─ Total CT Analyzed: {ct_results['total_certificates_analyzed']} | Shadow IT Detected: {ct_results['shadow_infrastructure_count']}\n")

    # 2. Subdomain Takeover Sentinel
    print(f"{MAGENTA}{BOLD}[PHASE 2] Dangling DNS & Subdomain Takeover Choke Point Audit (T1584.004){RESET}")
    print(f"{DIM}Auditing cloud service CNAME records for unclaimed S3/Azure/GitHub orphaned pointers...{RESET}")
    takeover_sentinel = TakeoverSentinel()
    takeover_results = takeover_sentinel.scan_cname_batch(data.get("cname_records", []))

    for finding in takeover_results["findings"]:
        if finding["is_vulnerable"]:
            print(f"  ├─ {RED}{BOLD}[CRITICAL VULNERABILITY: SUBDOMAIN TAKEOVER]{RESET} {finding['subdomain']}")
            print(f"  │    Points To: {finding['cname_target']} ({finding['cloud_provider']})")
            print(f"  │    HTTP Status: {finding['http_status']} | Confidence: {finding['confidence']}")
            print(f"  │    {YELLOW}Action:{RESET} {finding['remediation']}")
        else:
            print(f"  ├─ {GREEN}[OK - SECURE]{RESET} {finding['subdomain']} -> {finding['cname_target']} ({finding['cloud_provider']})")
    print(f"  └─ Audited Records: {takeover_results['total_records_audited']} | Vulnerable Dangling CNAMEs: {takeover_results['vulnerable_takeover_count']}\n")

    # 3. Perimeter Port & Sensitive Path Scanner
    print(f"{MAGENTA}{BOLD}[PHASE 3] Shadow IT Perimeter Port & Exposed Sensitive Endpoint Scanner{RESET}")
    asset_scanner = ShadowAssetScanner()
    all_port_findings = []
    all_path_findings = []
    total_checks = 0

    for host_eval in data.get("host_evaluations", []):
        host = host_eval["host"]
        print(f"  {CYAN}Host Target:{RESET} {host}")
        eval_res = asset_scanner.scan_asset(host, host_eval.get("open_ports", []), host_eval.get("exposed_paths", []))
        total_checks += eval_res["total_checks"]
        all_port_findings.extend(eval_res["port_findings"])
        all_path_findings.extend(eval_res["path_findings"])

        for pf in eval_res["port_findings"]:
            col = RED if pf["risk"] in ("CRITICAL", "HIGH") else GREEN
            print(f"    ├─ Port {pf['port']}/TCP ({pf['service']}): [{col}{pf['risk']}{RESET}] - {pf['description']}")
        for ph in eval_res["path_findings"]:
            if ph["is_exposed"]:
                col = RED if ph["risk"] in ("CRITICAL", "HIGH") else YELLOW
                print(f"    ├─ URI {ph['path']} [HTTP {ph['status_code']}]: [{col}{ph['risk']}{RESET}] - {ph['description']}")
    print(f"  └─ Total Perimeter Probes: {total_checks} | High/Critical Leaks: {sum(1 for f in all_port_findings + all_path_findings if f['risk'] in ('CRITICAL', 'HIGH'))}\n")

    asset_results = {
        "total_checks": total_checks,
        "port_findings": all_port_findings,
        "path_findings": all_path_findings
    }

    # 4. DNS Hygiene & Zone Walking
    print(f"{MAGENTA}{BOLD}[PHASE 4] DNS Hygiene, Zone Walking & Spoofing Posture Audit{RESET}")
    dns_sentinel = DNSZoneSentinel(target_domain)
    dns_cfg = data.get("dns_records", {})
    dns_results = [
        dns_sentinel.audit_dmarc(dns_cfg.get("dmarc")),
        dns_sentinel.audit_spf(dns_cfg.get("spf")),
        dns_sentinel.audit_caa(dns_cfg.get("caa", [])),
        dns_sentinel.audit_dnssec_zone_walking(dns_cfg.get("nsec_present", False), dns_cfg.get("nsec3_present", False))
    ]
    for df in dns_results:
        col = RED if df["status"] == "FAIL" else (YELLOW if df["status"] == "WARN" else GREEN)
        print(f"  ├─ {df['check']}: [{col}{df['status']}{RESET}] ({df['severity']}) - {df['details']}")
    print(f"  └─ DNS Posture Audits Complete: 4 Checks\n")

    # 5. Executive Scorecard
    print(f"{CYAN}{BOLD}╔══════════════════════════════════════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║         EDITH EXTERNAL ATTACK SURFACE EXECUTIVE RISK SCORECARD               ║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════════════════════════════════════╝{RESET}")

    scorecard_engine = EdithScorecard(target_domain)
    scorecard = scorecard_engine.compile_scorecard(ct_results, takeover_results, asset_results, dns_results)

    print(f"\n{BOLD}Target Entity:{RESET} {target_domain}")
    print(f"{BOLD}Perimeter Resilience Score:{RESET} {CYAN}{scorecard['perimeter_resilience_score']}/100{RESET} ({scorecard['security_grade']})")
    print(f"{BOLD}External Exposure Index (EEI™):{RESET} {RED if scorecard['external_exposure_index'] > 50 else YELLOW}{scorecard['external_exposure_index']}/100{RESET}")
    print(f"{BOLD}Vulnerability Count:{RESET} {RED}{scorecard['vulnerability_metrics']['critical']} Critical{RESET} | {YELLOW}{scorecard['vulnerability_metrics']['high']} High{RESET} | {scorecard['vulnerability_metrics']['medium']} Medium | {GREEN}{scorecard['vulnerability_metrics']['low']} Low{RESET}")

    print(f"\n{BOLD}Enterprise Regulatory Compliance Status:{RESET}")
    for k, v in scorecard["compliance_mapping"].items():
        st_color = RED if "NON_COMPLIANT" in v["status"] or "MANDATORY" in v["status"] else (YELLOW if "PARTIAL" in v["status"] or "ACTION" in v["status"] else GREEN)
        print(f"  • {v['framework']}: [{st_color}{v['status']}{RESET}]")

    print(f"\n{BOLD}Prioritized Executive Containment Actions:{RESET}")
    for idx, rem in enumerate(scorecard["prioritized_remediations"], 1):
        print(f"  {idx}. {YELLOW}{rem}{RESET}")

    print(f"\n{GREEN}{BOLD}[✔] EDITH Reconnaissance Protocol Completed Successfully.{RESET}\n")

    if export_path:
        with open(export_path, "w") as f:
            json.dump(scorecard, f, indent=2)
        print(f"{DIM}[*] Executive JSON report exported to: {export_path}{RESET}")

def main():
    parser = argparse.ArgumentParser(description="EDITH: Autonomous External Attack Surface Management & Rogue Asset Recon Engine")
    subparsers = parser.add_subparsers(dest="command", help="Operational Subcommands")

    recon_parser = subparsers.add_parser("recon-campaign", help="Execute full tactical EASM recon against enterprise target")
    recon_parser.add_argument("--scenario", required=True, help="Path to enterprise recon scenario JSON")
    recon_parser.add_argument("--export-json", help="Export executive scorecard to JSON")

    args = parser.parse_args()
    if args.command == "recon-campaign":
        run_recon_campaign(args.scenario, args.export_json)
    else:
        # Default run demo scenario
        demo_scenario = os.path.join(os.path.dirname(__file__), "scenarios", "enterprise_recon_campaign.json")
        run_recon_campaign(demo_scenario)

if __name__ == "__main__":
    main()
