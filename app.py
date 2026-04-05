"""
app.py — VulnScan Web Interface
Flask web app for network and web vulnerability scanning
"""

import sys, os, json, threading
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, render_template, request, jsonify, Response
from src.network.port_scanner import run_port_scan, COMMON_PORTS
from src.web.web_scanner import run_web_scan
from src.reports.report_generator import generate_json_report, generate_html_report

app = Flask(__name__)
scan_cache = {}  # store recent scan results

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan/network', methods=['POST'])
def network_scan():
    data = request.json
    target = data.get('target', '').strip()
    port_range = data.get('port_range', 'common')

    if not target:
        return jsonify({'error': 'Target is required'}), 400

    if port_range == 'common':
        ports = list(COMMON_PORTS.keys())
    elif port_range == 'top100':
        ports = list(COMMON_PORTS.keys()) + list(range(1, 100))
        ports = sorted(set(ports))
    else:
        try:
            start, end = port_range.split('-')
            ports = list(range(int(start), int(end)+1))
        except:
            ports = list(COMMON_PORTS.keys())

    try:
        result = run_port_scan(target, ports=ports, max_workers=50, timeout=0.8)
        scan_id = f"net_{target}_{result.scan_time.replace(' ','_').replace(':','-')}"
        scan_cache[scan_id] = ('network', result)

        return jsonify({
            'scan_id': scan_id,
            'target': result.target,
            'ip': result.ip,
            'scan_time': result.scan_time,
            'duration_sec': result.duration_sec,
            'total_scanned': result.total_scanned,
            'risk_summary': result.risk_summary,
            'open_ports': [
                {
                    'port': p.port,
                    'service': p.service,
                    'risk_level': p.risk_level,
                    'risk_reason': p.risk_reason,
                    'banner': p.banner,
                    'response_time_ms': p.response_time_ms,
                }
                for p in result.open_ports
            ],
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan/web', methods=['POST'])
def web_scan():
    data = request.json
    target = data.get('target', '').strip()

    if not target:
        return jsonify({'error': 'Target is required'}), 400

    try:
        result = run_web_scan(target)
        scan_id = f"web_{target}_{result.scan_time.replace(' ','_').replace(':','-')}"
        scan_cache[scan_id] = ('web', result)

        return jsonify({
            'scan_id': scan_id,
            'target': result.target,
            'status_code': result.status_code,
            'scan_time': result.scan_time,
            'duration_sec': result.duration_sec,
            'server_info': result.server_info,
            'ssl_info': result.ssl_info,
            'risk_summary': result.risk_summary,
            'vulnerabilities': [
                {
                    'name': v.name,
                    'severity': v.severity,
                    'description': v.description,
                    'recommendation': v.recommendation,
                    'evidence': v.evidence,
                }
                for v in result.vulnerabilities
            ],
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/<scan_id>/<fmt>')
def download_report(scan_id, fmt):
    if scan_id not in scan_cache:
        return jsonify({'error': 'Scan not found'}), 404
    scan_type, result = scan_cache[scan_id]
    if fmt == 'json':
        content = generate_json_report(result, scan_type)
        return Response(content, mimetype='application/json',
                       headers={'Content-Disposition': f'attachment;filename=vulnscan_{scan_id}.json'})
    elif fmt == 'html':
        content = generate_html_report(result, scan_type)
        return Response(content, mimetype='text/html',
                       headers={'Content-Disposition': f'attachment;filename=vulnscan_{scan_id}.html'})
    return jsonify({'error': 'Invalid format'}), 400


if __name__ == '__main__':
    app.run(debug=True, port=5001)
