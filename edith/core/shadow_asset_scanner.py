"""
EDITH Shadow Asset Scanner: Internet Perimeter Port & Exposed Sensitive Service Hunter
MITRE ATT&CK: Reconnaissance - Active Scanning (T1595.001, T1190)
Author: Mr. Girish Ramesh Kukreja
"""

from typing import Dict, List, Any, Optional

SENSITIVE_PERIMETER_PORTS = {
    9200: {"service": "Elasticsearch", "risk": "CRITICAL", "description": "Unauthenticated database/cluster access"},
    6379: {"service": "Redis Cache", "risk": "CRITICAL", "description": "Unauthenticated in-memory data store / RCE vector"},
    27017: {"service": "MongoDB", "risk": "CRITICAL", "description": "Unauthenticated NoSQL document store"},
    5601: {"service": "Kibana Dashboard", "risk": "HIGH", "description": "Exposed analytics dashboard without perimeter SSO"},
    8080: {"service": "Jenkins CI / Spring Actuator", "risk": "HIGH", "description": "Exposed CI/CD pipeline or admin controller"},
    9000: {"service": "Portainer / SonarQube", "risk": "HIGH", "description": "Exposed container management daemon"},
    3389: {"service": "RDP (Remote Desktop)", "risk": "CRITICAL", "description": "Direct internet-facing RDP brute-force vector"},
    22: {"service": "SSH Admin", "risk": "MEDIUM", "description": "Public-facing SSH listener"}
}

SENSITIVE_PATHS = {
    "/.git/HEAD": {"risk": "CRITICAL", "description": "Exposed Git repository directory - full source code compromise"},
    "/.env": {"risk": "CRITICAL", "description": "Exposed production environment file containing DB & API keys"},
    "/swagger.json": {"risk": "MEDIUM", "description": "Publicly exposed API specification / shadow endpoint map"},
    "/openapi.json": {"risk": "MEDIUM", "description": "Publicly exposed OpenAPI contract"},
    "/actuator/env": {"risk": "CRITICAL", "description": "Spring Boot Actuator environment dump containing runtime secrets"},
    "/actuator/health": {"risk": "LOW", "description": "Unauthenticated infrastructure health telemetry"}
}

class ShadowAssetScanner:
    def __init__(self):
        self.scanned_endpoints: List[Dict[str, Any]] = []

    def audit_service(self, host: str, port: int, banner: Optional[str] = None, is_open: bool = True) -> Dict[str, Any]:
        """Audits an open network port for perimeter exposure risks."""
        host = host.lower().strip()
        port_info = SENSITIVE_PERIMETER_PORTS.get(port, {
            "service": "Custom Service",
            "risk": "LOW",
            "description": "Standard perimeter TCP listener"
        })

        risk = port_info["risk"] if is_open else "INFO"
        remediation = (
            f"Restrict TCP port {port} ({port_info['service']}) behind VPN / zero-trust boundary firewall."
            if is_open and port_info["risk"] in ("CRITICAL", "HIGH")
            else "Ensure TLS 1.3 encryption and least-privilege IP allowlisting."
        )

        finding = {
            "host": host,
            "port": port,
            "service": port_info["service"],
            "risk": risk,
            "is_open": is_open,
            "description": port_info["description"],
            "banner": banner or "N/A",
            "remediation": remediation,
            "mitre_technique": "T1595.001"
        }
        self.scanned_endpoints.append(finding)
        return finding

    def audit_exposed_path(self, host: str, path: str, status_code: int, content_snippet: Optional[str] = None) -> Dict[str, Any]:
        """Audits exposed web URIs and sensitive configuration artifacts."""
        host = host.lower().strip()
        path_info = SENSITIVE_PATHS.get(path, {
            "risk": "MEDIUM",
            "description": "Potentially sensitive URI resource"
        })

        is_exposed = status_code in (200, 206)
        risk = path_info["risk"] if is_exposed else "INFO"
        remediation = (
            f"Block public access to {path} via reverse proxy / WAF rules immediately."
            if is_exposed
            else "Path is properly locked down."
        )

        finding = {
            "host": host,
            "path": path,
            "status_code": status_code,
            "is_exposed": is_exposed,
            "risk": risk,
            "description": path_info["description"],
            "snippet": (content_snippet[:80] + "...") if content_snippet and len(content_snippet) > 80 else content_snippet,
            "remediation": remediation,
            "mitre_technique": "T1190"
        }
        self.scanned_endpoints.append(finding)
        return finding

    def scan_asset(self, host: str, open_ports: List[int], exposed_paths: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Scans a host across ports and sensitive paths."""
        port_results = [self.audit_service(host, p, is_open=True) for p in open_ports]
        path_results = [
            self.audit_exposed_path(host, p.get("path", ""), p.get("status", 404), p.get("snippet"))
            for p in exposed_paths
        ]

        critical_risks = sum(1 for r in port_results + path_results if r["risk"] == "CRITICAL")
        high_risks = sum(1 for r in port_results + path_results if r["risk"] == "HIGH")

        return {
            "host": host,
            "total_checks": len(port_results) + len(path_results),
            "critical_risks": critical_risks,
            "high_risks": high_risks,
            "port_findings": port_results,
            "path_findings": path_results
        }
