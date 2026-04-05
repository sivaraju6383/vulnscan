"""
tests/test_vulnscan.py
Unit tests for VulnScan modules.
Run with: pytest tests/ -v
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.network.port_scanner import scan_port, resolve_host, COMMON_PORTS, PORT_RISKS
from src.web.web_scanner import check_security_headers, check_cookies, Vulnerability
from src.reports.report_generator import generate_json_report, generate_html_report
import json


class TestPortScanner:
    def test_resolve_known_host(self):
        ip = resolve_host("localhost")
        assert ip in ("127.0.0.1", "::1", "")

    def test_resolve_invalid_host(self):
        ip = resolve_host("this.host.does.not.exist.invalid")
        assert ip == ""

    def test_scan_closed_port(self):
        result = scan_port("127.0.0.1", 19999, timeout=0.5)
        assert result.state in ("closed", "filtered")
        assert result.port == 19999

    def test_common_ports_not_empty(self):
        assert len(COMMON_PORTS) > 10

    def test_port_risks_coverage(self):
        dangerous = [21, 23, 445, 3389, 6379, 27017]
        for port in dangerous:
            assert port in PORT_RISKS
            assert PORT_RISKS[port]["level"] in ("CRITICAL", "HIGH")

    def test_telnet_is_critical(self):
        assert PORT_RISKS[23]["level"] == "CRITICAL"

    def test_smb_is_critical(self):
        assert PORT_RISKS[445]["level"] == "CRITICAL"

    def test_redis_is_critical(self):
        assert PORT_RISKS[6379]["level"] == "CRITICAL"


class TestWebScanner:
    def test_missing_all_security_headers(self):
        vulns = check_security_headers({})
        names = [v.name for v in vulns]
        assert any("Strict-Transport-Security" in n for n in names)
        assert any("Content-Security-Policy" in n for n in names)
        assert any("X-Frame-Options" in n for n in names)

    def test_present_headers_not_flagged(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
            "X-XSS-Protection": "1; mode=block",
        }
        vulns = check_security_headers(headers)
        header_vulns = [v for v in vulns if "Missing Header" in v.name]
        assert len(header_vulns) == 0

    def test_server_version_disclosure(self):
        vulns = check_security_headers({"Server": "Apache/2.4.51"})
        names = [v.name for v in vulns]
        assert any("Version Disclosure" in n for n in names)

    def test_cookie_missing_flags(self):
        vulns = check_cookies({"Set-Cookie": "session=abc123; Path=/"})
        names = [v.name for v in vulns]
        assert any("HttpOnly" in n for n in names)
        assert any("Secure" in n for n in names)
        assert any("SameSite" in n for n in names)

    def test_cookie_all_flags_present(self):
        vulns = check_cookies({
            "Set-Cookie": "session=abc; HttpOnly; Secure; SameSite=Strict"
        })
        assert len(vulns) == 0

    def test_vulnerability_severity_levels(self):
        v = Vulnerability("Test", "CRITICAL", "desc", "fix")
        assert v.severity == "CRITICAL"


class TestReportGenerator:
    def _make_mock_network_result(self):
        from src.network.port_scanner import ScanResult, PortResult
        r = ScanResult(
            target="192.168.1.1", ip="192.168.1.1",
            scan_time="2024-01-01 12:00:00",
            duration_sec=2.5, total_scanned=25,
            risk_summary={"CRITICAL": 1, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0},
        )
        r.open_ports = [
            PortResult(port=22, state="open", service="SSH",
                      risk_level="MEDIUM", risk_reason="SSH exposed"),
            PortResult(port=3306, state="open", service="MySQL",
                      risk_level="CRITICAL", risk_reason="MySQL exposed"),
        ]
        return r

    def test_json_report_network(self):
        result = self._make_mock_network_result()
        report = generate_json_report(result, "network")
        data = json.loads(report)
        assert data["scan_type"] == "Network Port Scan"
        assert len(data["open_ports"]) == 2
        assert data["risk_summary"]["CRITICAL"] == 1

    def test_html_report_network(self):
        result = self._make_mock_network_result()
        report = generate_html_report(result, "network")
        assert "VulnScan" in report
        assert "192.168.1.1" in report
        assert "CRITICAL" in report
        assert "<table" in report
