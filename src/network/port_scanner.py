"""
src/network/port_scanner.py
---------------------------
Network vulnerability scanner:
- TCP port scanning (common + custom ranges)
- Service/banner grabbing
- CVE risk mapping per open port
- OS fingerprinting hints
- Scan result reporting
"""

import socket
import concurrent.futures
import time
from dataclasses import dataclass, field
from typing import Optional

# Common ports and their services
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC",
    135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB", 9200: "Elasticsearch", 5601: "Kibana",
}

# Risk levels per port (based on common vulnerabilities)
PORT_RISKS = {
    21:    {"level": "HIGH",   "reason": "FTP transmits credentials in plaintext. Use SFTP instead."},
    22:    {"level": "MEDIUM", "reason": "SSH exposed. Ensure key-based auth, disable root login."},
    23:    {"level": "CRITICAL","reason": "Telnet is unencrypted. Replace with SSH immediately."},
    25:    {"level": "MEDIUM", "reason": "SMTP open. Check for open relay vulnerability."},
    53:    {"level": "MEDIUM", "reason": "DNS exposed. Check for zone transfer vulnerability."},
    80:    {"level": "MEDIUM", "reason": "HTTP unencrypted. Redirect to HTTPS."},
    110:   {"level": "HIGH",   "reason": "POP3 transmits credentials in plaintext."},
    135:   {"level": "HIGH",   "reason": "MSRPC exposed. Common attack vector on Windows."},
    139:   {"level": "HIGH",   "reason": "NetBIOS exposed. Risk of information disclosure."},
    143:   {"level": "HIGH",   "reason": "IMAP transmits in plaintext. Use IMAPS (993)."},
    443:   {"level": "LOW",    "reason": "HTTPS. Verify TLS version and cipher suites."},
    445:   {"level": "CRITICAL","reason": "SMB exposed! EternalBlue/WannaCry attack vector."},
    1433:  {"level": "CRITICAL","reason": "MSSQL exposed to internet. Restrict access immediately."},
    3306:  {"level": "CRITICAL","reason": "MySQL exposed to internet. Bind to localhost only."},
    3389:  {"level": "CRITICAL","reason": "RDP exposed! BlueKeep vulnerability. Use VPN instead."},
    5432:  {"level": "HIGH",   "reason": "PostgreSQL exposed. Restrict to trusted IPs only."},
    5900:  {"level": "HIGH",   "reason": "VNC exposed. Use strong password + VPN."},
    6379:  {"level": "CRITICAL","reason": "Redis exposed with NO AUTH by default!"},
    8080:  {"level": "MEDIUM", "reason": "HTTP alternate port. Check for admin panels."},
    27017: {"level": "CRITICAL","reason": "MongoDB exposed with NO AUTH by default!"},
    9200:  {"level": "CRITICAL","reason": "Elasticsearch exposed — data leak risk!"},
}

RISK_COLORS = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
    "INFO":     "🔵",
}


@dataclass
class PortResult:
    port: int
    state: str          # open / closed / filtered
    service: str = ""
    banner: str = ""
    risk_level: str = "INFO"
    risk_reason: str = ""
    response_time_ms: float = 0.0


@dataclass
class ScanResult:
    target: str
    ip: str = ""
    scan_time: str = ""
    duration_sec: float = 0.0
    open_ports: list = field(default_factory=list)
    total_scanned: int = 0
    risk_summary: dict = field(default_factory=dict)


def resolve_host(target: str) -> str:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return ""


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab service banner."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        # Send HTTP GET for web ports
        if port in (80, 8080, 8000, 8888):
            s.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        elif port == 21:
            pass  # FTP sends banner on connect
        else:
            s.send(b"\r\n")
        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        s.close()
        return banner[:200]  # limit length
    except Exception:
        return ""


def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """Scan a single TCP port."""
    start = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        elapsed = (time.time() - start) * 1000
        s.close()

        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            risk = PORT_RISKS.get(port, {"level": "INFO", "reason": "Unknown service."})
            banner = grab_banner(host, port)
            return PortResult(
                port=port,
                state="open",
                service=service,
                banner=banner,
                risk_level=risk["level"],
                risk_reason=risk["reason"],
                response_time_ms=round(elapsed, 2),
            )
        else:
            return PortResult(port=port, state="closed")
    except Exception:
        return PortResult(port=port, state="filtered")


def run_port_scan(
    target: str,
    ports: Optional[list] = None,
    max_workers: int = 100,
    timeout: float = 1.0,
) -> ScanResult:
    """
    Run a multi-threaded port scan.

    Args:
        target:      Hostname or IP address.
        ports:       List of ports to scan. Defaults to common ports.
        max_workers: Thread pool size.
        timeout:     Per-port connection timeout.
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    ip = resolve_host(target)
    scan_time = time.strftime("%Y-%m-%d %H:%M:%S")
    start = time.time()

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, ip or target, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result.state == "open":
                open_ports.append(result)

    duration = round(time.time() - start, 2)
    open_ports.sort(key=lambda x: x.port)

    # Risk summary
    risk_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for p in open_ports:
        risk_summary[p.risk_level] = risk_summary.get(p.risk_level, 0) + 1

    return ScanResult(
        target=target,
        ip=ip,
        scan_time=scan_time,
        duration_sec=duration,
        open_ports=open_ports,
        total_scanned=len(ports),
        risk_summary=risk_summary,
    )


# ---------------------------------------------------------------------------
# CLI Demo
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from colorama import Fore, Style, init
    init(autoreset=True)

    target = sys.argv[1] if len(sys.argv) > 1 else "scanme.nmap.org"

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  VulnScan — Network Port Scanner")
    print(f"  Target: {target}")
    print(f"{'='*60}{Style.RESET_ALL}\n")

    result = run_port_scan(target)

    print(f"{Fore.YELLOW}Host    : {Style.RESET_ALL}{result.target} ({result.ip})")
    print(f"{Fore.YELLOW}Scanned : {Style.RESET_ALL}{result.total_scanned} ports in {result.duration_sec}s")
    print(f"{Fore.YELLOW}Open    : {Style.RESET_ALL}{len(result.open_ports)} ports\n")

    if not result.open_ports:
        print(f"{Fore.GREEN}✓ No open ports found on common ports.{Style.RESET_ALL}")
    else:
        print(f"{'PORT':<8} {'SERVICE':<15} {'RISK':<10} REASON")
        print("-" * 70)
        for p in result.open_ports:
            icon = RISK_COLORS.get(p.risk_level, "🔵")
            color = Fore.RED if p.risk_level in ("CRITICAL", "HIGH") else \
                    Fore.YELLOW if p.risk_level == "MEDIUM" else Fore.GREEN
            print(f"{color}{p.port:<8} {p.service:<15} {icon} {p.risk_level:<8}{Style.RESET_ALL} {p.risk_reason}")
            if p.banner:
                print(f"         Banner: {p.banner[:80]}")

    print(f"\n{Fore.CYAN}Risk Summary:{Style.RESET_ALL}")
    for level, count in result.risk_summary.items():
        if count > 0:
            print(f"  {RISK_COLORS[level]} {level}: {count}")
