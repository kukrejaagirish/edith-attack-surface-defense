"""
Renders high-resolution dark-mode operational terminal screenshots for EDITH.
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""

import os
from PIL import Image, ImageDraw, ImageFont

def render_terminal(title: str, lines: list, output_path: str, width: int = 1200, height: int = 700):
    img = Image.new("RGB", (width, height), color="#0c0d12")
    draw = ImageDraw.Draw(img)

    # Window header bar
    draw.rectangle([(0, 0), (width, 40)], fill="#181a24")
    draw.line([(0, 40), (width, 40)], fill="#2d3142", width=1)

    # Window control dots
    draw.ellipse([(14, 14), (26, 26)], fill="#ff5f56")
    draw.ellipse([(34, 14), (46, 26)], fill="#ffbd2e")
    draw.ellipse([(54, 14), (66, 26)], fill="#27c93f")

    try:
        font_header = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 14)
        font_body = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
        font_body_bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 15)
    except Exception:
        font_header = font_body = font_body_bold = ImageFont.load_default()

    draw.text((width // 2 - 200, 12), title, fill="#8b949e", font=font_header)

    y = 60
    for line in lines:
        if isinstance(line, tuple):
            text, color, is_bold = line
        else:
            text = line
            color = "#c9d1d9"
            is_bold = False

        font_to_use = font_body_bold if is_bold else font_body
        draw.text((25, y), text, fill=color, font=font_to_use)
        y += 24

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    img.save(output_path, "PNG", optimize=True)
    print(f"[+] Saved: {output_path}")

def generate_all_screenshots():
    # 1. CT Watchdog Screenshot
    lines_1 = [
        ("EDITH [EVEN DEAD, I'M THE HERO] v1.0.0 - EXTERNAL ATTACK SURFACE ENGINE", "#58a6ff", True),
        ("Author: Mr. Girish Ramesh Kukreja | Target: fintech-global-mesh.com", "#8b949e", False),
        ("=" * 78, "#30363d", False),
        ("", "#c9d1d9", False),
        ("[*] Initializing EDITH Tactical EASM Reconnaissance Pipeline...", "#58a6ff", False),
        ("[*] Ingesting perimeter telemetry: scenarios/enterprise_recon_campaign.json", "#8b949e", False),
        ("[TARGET LOCK] Org: FinTech Global Mesh Ltd | Domain: fintech-global-mesh.com", "#39c5bb", True),
        ("", "#c9d1d9", False),
        ("[PHASE 1] Certificate Transparency (CT) Log Streaming & Shadow IT Audit", "#d2a8ff", True),
        ("Mapping TLS certificates, wildcard sprawl & shadow staging subdomains...", "#8b949e", False),
        ("  ├─ [HIGH] dev-payment.fintech-global-mesh.com", "#e3b341", True),
        ("  │    Issuer: Let's Encrypt Authority X3 | Flags: SHADOW_IT_SUBDOMAIN_DETECTED", "#c9d1d9", False),
        ("  │    [!] Shadow keywords detected: ['dev']", "#f85149", False),
        ("  ├─ [CRITICAL] vpn-legacy.fintech-global-mesh.com", "#f85149", True),
        ("  │    Issuer: untrusted_root_corp_internal | Flags: SHADOW_IT, UNTRUSTED_CA, EXPIRED", "#c9d1d9", False),
        ("  │    [!] Shadow keywords detected: ['vpn', 'legacy']", "#f85149", False),
        ("  ├─ [CRITICAL] *.internal.fintech-global-mesh.com", "#f85149", True),
        ("  │    Issuer: DigiCert Global Root CA | Flags: WILDCARD_EXPOSURE, SHADOW_IT", "#c9d1d9", False),
        ("  │    [!] Shadow keywords detected: ['internal']", "#f85149", False),
        ("  ├─ [LOW] api-v1.fintech-global-mesh.com", "#3fb950", True),
        ("  │    Issuer: DigiCert Global Root CA | Flags: CLEAN", "#8b949e", False),
        ("  └─ Total CT Analyzed: 4 | Shadow IT Detected: 3 | Wildcard Sprawl: 1", "#58a6ff", True),
    ]
    render_terminal(
        "edith - ct-watchdog - Certificate Transparency & Shadow IT",
        lines_1,
        "/home/daytona/workspace/edith-attack-surface-defense/docs/images/edith_ct_watchdog.png"
    )

    # 2. Subdomain Takeover Sentinel Screenshot
    lines_2 = [
        ("EDITH [EVEN DEAD, I'M THE HERO] v1.0.0 - SUBDOMAIN TAKEOVER SENTINEL", "#58a6ff", True),
        ("Auditing CNAME records against unclaimed cloud provider signatures", "#8b949e", False),
        ("=" * 78, "#30363d", False),
        ("", "#c9d1d9", False),
        ("[PHASE 2] Dangling DNS & Subdomain Takeover Choke Point Audit (T1584.004)", "#d2a8ff", True),
        ("Auditing cloud service CNAME records for unclaimed S3/Azure/GitHub orphaned pointers...", "#8b949e", False),
        ("  ├─ [CRITICAL VULNERABILITY: SUBDOMAIN TAKEOVER] static-assets.fintech-global-mesh.com", "#f85149", True),
        ("  │    Points To: fintech-static-assets.s3.amazonaws.com (AWS S3)", "#c9d1d9", False),
        ("  │    HTTP Status: 404 | Confidence: CONFIRMED | Match: NoSuchBucket", "#f85149", False),
        ("  │    Action: URGENT: Dangling CNAME points to unclaimed AWS S3 resource.", "#e3b341", False),
        ("  │    Remediation: Immediately delete DNS CNAME or claim bucket on AWS S3.", "#e3b341", False),
        ("  ├─ [CRITICAL VULNERABILITY: SUBDOMAIN TAKEOVER] developer-docs.fintech-global-mesh.com", "#f85149", True),
        ("  │    Points To: fintechmesh.github.io (GitHub Pages)", "#c9d1d9", False),
        ("  │    HTTP Status: 404 | Confidence: CONFIRMED | Match: There isn't a GitHub Pages site here", "#f85149", False),
        ("  │    Action: URGENT: Dangling CNAME points to unclaimed GitHub Pages repo.", "#e3b341", False),
        ("  │    Remediation: Claim GitHub repository 'fintechmesh' or delete CNAME entry.", "#e3b341", False),
        ("  ├─ [OK - SECURE] checkout.fintech-global-mesh.com -> cloudflare.net (Generic / Third-Party)", "#3fb950", True),
        ("  └─ Audited Records: 3 | Vulnerable Dangling CNAMEs: 2 | Confirmed Takeovers: 2", "#f85149", True),
    ]
    render_terminal(
        "edith - takeover-sentinel - Dangling DNS & Cloud Takeover",
        lines_2,
        "/home/daytona/workspace/edith-attack-surface-defense/docs/images/edith_subdomain_takeover.png"
    )

    # 3. Perimeter Ports & Sensitive Paths
    lines_3 = [
        ("EDITH [EVEN DEAD, I'M THE HERO] v1.0.0 - SHADOW ASSET & PERIMETER SCANNER", "#58a6ff", True),
        ("Perimeter active port probing, unauthenticated datastores & configuration leaks", "#8b949e", False),
        ("=" * 78, "#30363d", False),
        ("", "#c9d1d9", False),
        ("[PHASE 3] Shadow IT Perimeter Port & Exposed Sensitive Endpoint Scanner", "#d2a8ff", True),
        ("  Host Target: perimeter-gateway-01.fintech-global-mesh.com", "#39c5bb", True),
        ("    ├─ Port 9200/TCP (Elasticsearch): [CRITICAL] - Unauthenticated database/cluster access", "#f85149", True),
        ("    ├─ Port 6379/TCP (Redis Cache): [CRITICAL] - Unauthenticated in-memory data store / RCE", "#f85149", True),
        ("    ├─ Port 5601/TCP (Kibana Dashboard): [HIGH] - Exposed analytics dashboard without SSO", "#e3b341", True),
        ("    ├─ Port 443/TCP (Custom Service): [LOW] - Standard perimeter TCP listener", "#3fb950", False),
        ("    ├─ URI /.git/HEAD [HTTP 200]: [CRITICAL] - Exposed Git repository - full source compromise", "#f85149", True),
        ("    ├─ URI /.env [HTTP 200]: [CRITICAL] - Exposed production environment file with keys", "#f85149", True),
        ("    ├─ URI /swagger.json [HTTP 200]: [MEDIUM] - Publicly exposed API specification", "#e3b341", False),
        ("  └─ Total Perimeter Probes: 7 | Critical Vulnerabilities: 4 | High Leaks: 1", "#f85149", True),
        ("", "#c9d1d9", False),
        ("[PHASE 4] DNS Hygiene, Zone Walking & Spoofing Posture Audit", "#d2a8ff", True),
        ("  ├─ DMARC Policy Enforcement: [WARN] (MEDIUM) - DMARC set to p=none (no rejection)", "#e3b341", False),
        ("  ├─ SPF Sender Validation: [WARN] (MEDIUM) - Permissive '?all' neutral directive in use", "#e3b341", False),
        ("  ├─ CAA Record Protection: [WARN] (MEDIUM) - Missing CAA records (Any public CA can issue)", "#e3b341", False),
        ("  ├─ DNSSEC Zone Walking: [FAIL] (HIGH) - Legacy NSEC records present (Zone walking exposure)", "#f85149", True),
        ("  └─ DNS Hygiene Audits Complete: 4 Checks Conducted", "#58a6ff", False),
    ]
    render_terminal(
        "edith - shadow-asset-scanner - Perimeter Ports & Sensitive Leaks",
        lines_3,
        "/home/daytona/workspace/edith-attack-surface-defense/docs/images/edith_perimeter_ports.png"
    )

    # 4. Executive Scorecard Screenshot
    lines_4 = [
        ("╔══════════════════════════════════════════════════════════════════════════════╗", "#58a6ff", True),
        ("║         EDITH EXTERNAL ATTACK SURFACE EXECUTIVE RISK SCORECARD               ║", "#58a6ff", True),
        ("╚══════════════════════════════════════════════════════════════════════════════╝", "#58a6ff", True),
        ("", "#c9d1d9", False),
        ("Target Entity: fintech-global-mesh.com", "#c9d1d9", True),
        ("Perimeter Resilience Score: 0/100 (F - CRITICAL_EXPOSURE)", "#f85149", True),
        ("External Exposure Index (EEI™): 100/100", "#f85149", True),
        ("Vulnerability Count: 8 Critical | 3 High | 4 Medium | 3 Low", "#e3b341", True),
        ("", "#c9d1d9", False),
        ("Enterprise Regulatory Compliance Status:", "#d2a8ff", True),
        ("  • NIST SP 800-53 Rev. 5: [NON_COMPLIANT]", "#f85149", True),
        ("  • RBI Cyber Security Framework for Banks & FinTechs: [NON_COMPLIANT]", "#f85149", True),
        ("  • CERT-In Cyber Security Directions (Section 70B): [MANDATORY_ACTION_REQUIRED]", "#f85149", True),
        ("  • ISO/IEC 27001:2022: [ACTION_REQUIRED]", "#e3b341", True),
        ("", "#c9d1d9", False),
        ("Prioritized Executive Containment Actions:", "#39c5bb", True),
        ("  1. URGENT: Deprovision dangling CNAME records pointing to unclaimed S3/Azure/GitHub.", "#e3b341", False),
        ("  2. URGENT: Block public ingress to unauthenticated databases (Elasticsearch, Redis).", "#e3b341", False),
        ("  3. URGENT: Invalidate exposed .git / .env credentials and configure WAF access rules.", "#e3b341", False),
        ("  4. HIGH: Enforce centralized DNS governance over shadow staging and dev subdomains.", "#e3b341", False),
        ("", "#c9d1d9", False),
        ("[✔] EDITH Reconnaissance Protocol Completed Successfully.", "#3fb950", True),
    ]
    render_terminal(
        "edith - scorecard - Executive External Exposure Index (EEI™)",
        lines_4,
        "/home/daytona/workspace/edith-attack-surface-defense/docs/images/edith_executive_scorecard.png"
    )

if __name__ == "__main__":
    generate_all_screenshots()
