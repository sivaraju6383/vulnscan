"""
src/reports/report_generator.py
--------------------------------
Generate HTML and JSON scan reports.
"""

import json
import time


SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_COLORS = {
    "CRITICAL": "#ff4757",
    "HIGH":     "#ff6b35",
    "MEDIUM":   "#ffa502",
    "LOW":      "#2ed573",
    "INFO":     "#1e90ff",
}


def generate_json_report(scan_result, scan_type: str) -> str:
    """Generate JSON report from scan result."""
    if scan_type == "network":
        data = {
            "scan_type": "Network Port Scan",
            "target": scan_result.target,
            "ip": scan_result.ip,
            "scan_time": scan_result.scan_time,
            "duration_sec": scan_result.duration_sec,
            "total_scanned": scan_result.total_scanned,
            "risk_summary": scan_result.risk_summary,
            "open_ports": [
                {
                    "port": p.port,
                    "service": p.service,
                    "risk_level": p.risk_level,
                    "risk_reason": p.risk_reason,
                    "banner": p.banner,
                    "response_time_ms": p.response_time_ms,
                }
                for p in scan_result.open_ports
            ],
        }
    else:
        data = {
            "scan_type": "Web Application Scan",
            "target": scan_result.target,
            "status_code": scan_result.status_code,
            "scan_time": scan_result.scan_time,
            "duration_sec": scan_result.duration_sec,
            "server": scan_result.server_info,
            "ssl_info": scan_result.ssl_info,
            "risk_summary": scan_result.risk_summary,
            "vulnerabilities": [
                {
                    "name": v.name,
                    "severity": v.severity,
                    "description": v.description,
                    "recommendation": v.recommendation,
                    "evidence": v.evidence,
                }
                for v in scan_result.vulnerabilities
            ],
        }
    return json.dumps(data, indent=2)


def generate_html_report(scan_result, scan_type: str) -> str:
    """Generate a styled HTML report."""
    title = "Network Scan Report" if scan_type == "network" else "Web Scan Report"
    generated = time.strftime("%Y-%m-%d %H:%M:%S")

    # Build risk summary badges
    risk_badges = ""
    summary = scan_result.risk_summary
    for level in SEVERITY_ORDER:
        count = summary.get(level, 0)
        color = SEVERITY_COLORS[level]
        risk_badges += f'<span style="background:{color};color:#fff;padding:4px 12px;border-radius:4px;margin:4px;font-size:0.8rem;font-weight:700;">{level}: {count}</span>'

    # Build findings table
    findings_html = ""
    if scan_type == "network":
        for p in scan_result.open_ports:
            color = SEVERITY_COLORS.get(p.risk_level, "#888")
            findings_html += f"""
            <tr>
                <td style="font-weight:700">{p.port}</td>
                <td>{p.service}</td>
                <td><span style="background:{color};color:#fff;padding:2px 8px;border-radius:3px;font-size:0.75rem">{p.risk_level}</span></td>
                <td>{p.risk_reason}</td>
                <td style="font-size:0.75rem;color:#888">{p.banner[:60] if p.banner else '-'}</td>
            </tr>"""
    else:
        sorted_vulns = sorted(scan_result.vulnerabilities,
                              key=lambda x: SEVERITY_ORDER.index(x.severity))
        for v in sorted_vulns:
            color = SEVERITY_COLORS.get(v.severity, "#888")
            findings_html += f"""
            <tr>
                <td><span style="background:{color};color:#fff;padding:2px 8px;border-radius:3px;font-size:0.75rem">{v.severity}</span></td>
                <td style="font-weight:600">{v.name}</td>
                <td>{v.description}</td>
                <td style="color:#2ed573">{v.recommendation}</td>
            </tr>"""

    headers_html = """<th>Port</th><th>Service</th><th>Risk</th><th>Reason</th><th>Banner</th>""" \
        if scan_type == "network" else \
        """<th>Severity</th><th>Vulnerability</th><th>Description</th><th>Recommendation</th>"""

    return f"""<!DOCTYPE html>
<html><head>
<meta charset="UTF-8">
<title>VulnScan — {title}</title>
<style>
  body {{ font-family: 'Segoe UI', sans-serif; background: #0a0f1e; color: #c8d6e5; margin: 0; padding: 2rem; }}
  h1 {{ color: #00d4ff; letter-spacing: 3px; text-transform: uppercase; }}
  .meta {{ background: #0d1b2a; border: 1px solid #1a3a5c; border-radius: 8px; padding: 1rem 1.5rem; margin: 1rem 0; }}
  .meta span {{ color: #00d4ff; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  th {{ background: #0d1b2a; color: #00d4ff; padding: 0.75rem 1rem; text-align: left; font-size: 0.8rem; letter-spacing: 1px; text-transform: uppercase; }}
  td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #1a3a5c; font-size: 0.85rem; }}
  tr:hover td {{ background: rgba(0,212,255,0.05); }}
  .footer {{ margin-top: 2rem; color: #4a7a9b; font-size: 0.75rem; text-align: center; }}
</style>
</head><body>
<h1>🔍 VulnScan — {title}</h1>
<div class="meta">
  <p>Target: <span>{scan_result.target}</span></p>
  <p>Scan Time: <span>{scan_result.scan_time}</span></p>
  <p>Duration: <span>{scan_result.duration_sec}s</span></p>
  <p>Generated: <span>{generated}</span></p>
</div>
<div style="margin:1rem 0">{risk_badges}</div>
<table>
  <thead><tr>{headers_html}</tr></thead>
  <tbody>{findings_html}</tbody>
</table>
<div class="footer">Generated by VulnScan v1.0 — For authorized security testing only</div>
</body></html>"""
