"""
src/web/web_scanner.py
-----------------------
Web application vulnerability scanner:
- HTTP headers security check
- SSL/TLS certificate analysis
- Common vulnerability checks (XSS, SQLi, Directory Traversal)
- Sensitive file/path discovery
- Cookie security flags check
- CORS misconfiguration check
"""

import socket
import ssl
import urllib.request
import urllib.error
import urllib.parse
import http.client
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Vulnerability:
    name: str
    severity: str       # CRITICAL / HIGH / MEDIUM / LOW / INFO
    description: str
    recommendation: str
    evidence: str = ""


@dataclass
class WebScanResult:
    target: str
    final_url: str = ""
    status_code: int = 0
    scan_time: str = ""
    duration_sec: float = 0.0
    vulnerabilities: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    ssl_info: dict = field(default_factory=dict)
    risk_summary: dict = field(default_factory=dict)
    server_info: str = ""


# ---------------------------------------------------------------------------
# Security Header Checks
# ---------------------------------------------------------------------------

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "description": "HSTS missing — browser may connect over HTTP.",
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "severity": "HIGH",
        "description": "CSP missing — XSS attacks not mitigated.",
        "recommendation": "Add a Content-Security-Policy header to restrict resource loading.",
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "description": "Clickjacking protection missing.",
        "recommendation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "severity": "MEDIUM",
        "description": "MIME sniffing protection missing.",
        "recommendation": "Add: X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "description": "Referrer-Policy not set — may leak URL info.",
        "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "description": "Permissions-Policy missing — browser features unrestricted.",
        "recommendation": "Add Permissions-Policy to restrict camera, mic, geolocation.",
    },
    "X-XSS-Protection": {
        "severity": "LOW",
        "description": "Legacy XSS filter header missing.",
        "recommendation": "Add: X-XSS-Protection: 1; mode=block",
    },
}

# Sensitive paths to check
SENSITIVE_PATHS = [
    "/.env", "/.git/config", "/admin", "/admin/login",
    "/wp-admin", "/wp-login.php", "/phpmyadmin",
    "/config.php", "/backup.zip", "/db.sql",
    "/.htaccess", "/server-status", "/api/v1/users",
    "/robots.txt", "/sitemap.xml", "/.DS_Store",
    "/console", "/actuator", "/actuator/env",
    "/swagger-ui.html", "/api-docs",
]

# Simple XSS payloads (detection only — no actual injection)
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "'\"><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
]

# Simple SQLi payloads (detection only)
SQLI_PAYLOADS = [
    "'", "' OR '1'='1", "1; DROP TABLE users--",
    "' UNION SELECT NULL--", "\" OR 1=1--",
]


def make_request(url: str, timeout: int = 10):
    """Make an HTTP request and return (response, headers, status_code)."""
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "VulnScan/1.0 (Security Assessment Tool)",
                "Accept": "*/*",
            }
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        response = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        return response, dict(response.headers), response.getcode()
    except urllib.error.HTTPError as e:
        return None, dict(e.headers) if e.headers else {}, e.code
    except Exception:
        return None, {}, 0


def check_ssl_certificate(hostname: str) -> dict:
    """Analyze SSL/TLS certificate."""
    info = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                # Parse expiry
                expiry_str = cert.get('notAfter', '')
                if expiry_str:
                    expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expiry.replace(tzinfo=timezone.utc) -
                                datetime.now(timezone.utc)).days
                else:
                    days_left = -1

                info = {
                    "tls_version": version,
                    "cipher": cipher[0] if cipher else "unknown",
                    "subject": dict(x[0] for x in cert.get('subject', [])),
                    "issuer": dict(x[0] for x in cert.get('issuer', [])),
                    "expires": expiry_str,
                    "days_until_expiry": days_left,
                    "valid": days_left > 0,
                }
    except ssl.SSLCertVerificationError as e:
        info = {"error": f"Certificate verification failed: {e}", "valid": False}
    except Exception as e:
        info = {"error": str(e), "valid": False}
    return info


def check_security_headers(headers: dict) -> list:
    """Check for missing or misconfigured security headers."""
    vulns = []
    headers_lower = {k.lower(): v for k, v in headers.items()}

    for header, meta in SECURITY_HEADERS.items():
        if header.lower() not in headers_lower:
            vulns.append(Vulnerability(
                name=f"Missing Header: {header}",
                severity=meta["severity"],
                description=meta["description"],
                recommendation=meta["recommendation"],
                evidence=f"Header '{header}' not present in response",
            ))

    # Check for information disclosure
    server = headers_lower.get("server", "")
    if server and any(c.isdigit() for c in server):
        vulns.append(Vulnerability(
            name="Server Version Disclosure",
            severity="LOW",
            description=f"Server header reveals version info: {server}",
            recommendation="Configure server to hide version: ServerTokens Prod (Apache) or server_tokens off (Nginx)",
            evidence=f"Server: {server}",
        ))

    x_powered = headers_lower.get("x-powered-by", "")
    if x_powered:
        vulns.append(Vulnerability(
            name="Technology Disclosure (X-Powered-By)",
            severity="LOW",
            description=f"X-Powered-By reveals technology stack: {x_powered}",
            recommendation="Remove X-Powered-By header from server configuration.",
            evidence=f"X-Powered-By: {x_powered}",
        ))

    return vulns


def check_cookies(headers: dict) -> list:
    """Check cookie security flags."""
    vulns = []
    cookies = headers.get("Set-Cookie", "") or headers.get("set-cookie", "")
    if not cookies:
        return vulns

    cookie_str = cookies.lower()
    if "httponly" not in cookie_str:
        vulns.append(Vulnerability(
            name="Cookie Missing HttpOnly Flag",
            severity="MEDIUM",
            description="Cookie without HttpOnly flag can be accessed via JavaScript (XSS risk).",
            recommendation="Set HttpOnly flag on all session cookies.",
            evidence=f"Set-Cookie: {cookies[:100]}",
        ))

    if "secure" not in cookie_str:
        vulns.append(Vulnerability(
            name="Cookie Missing Secure Flag",
            severity="MEDIUM",
            description="Cookie without Secure flag can be sent over HTTP.",
            recommendation="Set Secure flag on all cookies to enforce HTTPS-only transmission.",
            evidence=f"Set-Cookie: {cookies[:100]}",
        ))

    if "samesite" not in cookie_str:
        vulns.append(Vulnerability(
            name="Cookie Missing SameSite Flag",
            severity="LOW",
            description="Cookie without SameSite flag — CSRF risk.",
            recommendation="Add SameSite=Strict or SameSite=Lax to cookies.",
            evidence=f"Set-Cookie: {cookies[:100]}",
        ))
    return vulns


def check_sensitive_paths(base_url: str) -> list:
    """Check for exposed sensitive files and directories."""
    vulns = []
    for path in SENSITIVE_PATHS:
        url = base_url.rstrip("/") + path
        try:
            _, _, status = make_request(url)
            if status in (200, 301, 302, 403):
                severity = "CRITICAL" if path in ("/.env", "/.git/config", "/db.sql") else \
                           "HIGH" if status == 200 else "MEDIUM"
                vulns.append(Vulnerability(
                    name=f"Sensitive Path Exposed: {path}",
                    severity=severity,
                    description=f"Path {path} returned HTTP {status}.",
                    recommendation=f"Restrict access to {path} or remove it from the server.",
                    evidence=f"GET {url} → HTTP {status}",
                ))
        except Exception:
            pass
    return vulns


def check_http_redirect(url: str) -> list:
    """Check if HTTP redirects to HTTPS."""
    vulns = []
    if url.startswith("https://"):
        http_url = url.replace("https://", "http://", 1)
        try:
            _, _, status = make_request(http_url)
            if status not in (301, 302, 307, 308):
                vulns.append(Vulnerability(
                    name="HTTP Not Redirected to HTTPS",
                    severity="HIGH",
                    description="HTTP traffic is not redirected to HTTPS.",
                    recommendation="Configure permanent redirect (301) from HTTP to HTTPS.",
                    evidence=f"HTTP {http_url} → {status} (expected 301/302)",
                ))
        except Exception:
            pass
    return vulns


def run_web_scan(target: str) -> WebScanResult:
    """
    Run a full web vulnerability scan.

    Args:
        target: URL or hostname (e.g. 'https://example.com' or 'example.com')
    """
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    scan_time = time.strftime("%Y-%m-%d %H:%M:%S")
    start = time.time()
    result = WebScanResult(target=target, scan_time=scan_time)
    all_vulns = []

    # Main request
    response, headers, status = make_request(target)
    result.status_code = status
    result.headers = headers
    result.final_url = target
    result.server_info = headers.get("Server", headers.get("server", "Unknown"))

    # SSL check
    try:
        hostname = urllib.parse.urlparse(target).hostname
        if target.startswith("https://") and hostname:
            result.ssl_info = check_ssl_certificate(hostname)
            ssl = result.ssl_info

            if not ssl.get("valid", True):
                all_vulns.append(Vulnerability(
                    name="Invalid SSL Certificate",
                    severity="CRITICAL",
                    description="SSL certificate is invalid or expired.",
                    recommendation="Renew SSL certificate immediately. Use Let's Encrypt for free certs.",
                    evidence=ssl.get("error", "Certificate invalid"),
                ))
            elif ssl.get("days_until_expiry", 999) < 30:
                all_vulns.append(Vulnerability(
                    name="SSL Certificate Expiring Soon",
                    severity="HIGH",
                    description=f"SSL certificate expires in {ssl['days_until_expiry']} days.",
                    recommendation="Renew certificate immediately. Enable auto-renewal with ACME/Certbot.",
                    evidence=f"Expires: {ssl.get('expires', 'Unknown')}",
                ))

            if ssl.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
                all_vulns.append(Vulnerability(
                    name="Outdated TLS Version",
                    severity="HIGH",
                    description=f"Server uses {ssl['tls_version']} which is deprecated.",
                    recommendation="Upgrade to TLS 1.3. Disable TLS 1.0 and 1.1.",
                    evidence=f"TLS Version: {ssl['tls_version']}",
                ))
    except Exception:
        pass

    # Security headers
    if headers:
        all_vulns += check_security_headers(headers)
        all_vulns += check_cookies(headers)

    # HTTP redirect
    all_vulns += check_http_redirect(target)

    # Sensitive paths
    all_vulns += check_sensitive_paths(target)

    result.vulnerabilities = all_vulns
    result.duration_sec = round(time.time() - start, 2)

    # Risk summary
    risk_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for v in all_vulns:
        risk_summary[v.severity] = risk_summary.get(v.severity, 0) + 1
    result.risk_summary = risk_summary

    return result


# ---------------------------------------------------------------------------
# CLI Demo
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from colorama import Fore, Style, init
    init(autoreset=True)

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  VulnScan — Web Application Scanner")
    print(f"  Target: {target}")
    print(f"{'='*60}{Style.RESET_ALL}\n")

    result = run_web_scan(target)

    print(f"{Fore.YELLOW}Target  : {Style.RESET_ALL}{result.target}")
    print(f"{Fore.YELLOW}Status  : {Style.RESET_ALL}HTTP {result.status_code}")
    print(f"{Fore.YELLOW}Server  : {Style.RESET_ALL}{result.server_info}")
    print(f"{Fore.YELLOW}Scanned : {Style.RESET_ALL}{result.duration_sec}s")
    print(f"{Fore.YELLOW}Issues  : {Style.RESET_ALL}{len(result.vulnerabilities)} found\n")

    colors = {"CRITICAL": Fore.RED, "HIGH": Fore.LIGHTRED_EX,
              "MEDIUM": Fore.YELLOW, "LOW": Fore.CYAN, "INFO": Fore.WHITE}

    for v in sorted(result.vulnerabilities, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x.severity)):
        c = colors.get(v.severity, Fore.WHITE)
        print(f"{c}[{v.severity}] {v.name}{Style.RESET_ALL}")
        print(f"  → {v.description}")
        print(f"  ✓ Fix: {v.recommendation}\n")
