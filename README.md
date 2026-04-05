# 🔍 VulnScan — Network & Web Vulnerability Scanner

A Python-based vulnerability scanner with a Flask web interface that performs:
- **Network port scanning** with risk assessment
- **Web application security scanning** (headers, SSL, cookies, sensitive paths)
- **Downloadable HTML & JSON reports**

---

## 📁 Project Structure

```
vulnscan/
├── src/
│   ├── network/          # TCP port scanner with CVE risk mapping
│   ├── web/              # Web app vulnerability scanner
│   └── reports/          # HTML & JSON report generator
├── templates/            # Flask HTML interface
├── tests/                # Unit tests
├── app.py                # Flask web application
└── requirements.txt
```

---

## 🚀 Getting Started

```bash
pip install -r requirements.txt
python app.py
```
Open browser → **http://localhost:5001**

---

## 🔑 Features

### Network Scanner
- Multi-threaded TCP port scanning (100 threads)
- Service/banner grabbing
- Risk level per port (CRITICAL/HIGH/MEDIUM/LOW)
- CVE-based risk reasons

### Web Scanner
- Security headers check (HSTS, CSP, X-Frame-Options, etc.)
- SSL/TLS certificate analysis
- Cookie security flags (HttpOnly, Secure, SameSite)
- Sensitive path discovery (.env, .git, /admin, etc.)
- Server version disclosure detection

### Reports
- Download as JSON or HTML
- Color-coded risk summary

---

## 🧪 Run Tests

```bash
pytest tests/ -v
```

---

## ⚠️ Legal Notice

Only scan systems you **own** or have **explicit written permission** to test.
Unauthorized scanning is **illegal** under the Computer Fraud and Abuse Act (CFAA)
and similar laws worldwide.

---

## 📚 References

- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [NIST NVD — CVE Database](https://nvd.nist.gov/)
- [Mozilla Security Headers](https://observatory.mozilla.org/)

---

## 📄 License

MIT License
