# Log Threat Checker 🛡️

A fast, lightweight, and modular HTTP server log analyzer designed for security auditing and threat detection. Built with clean **Object-Oriented Programming (OOP)** patterns in pure Python with **zero external dependencies**.

---

## ⚡ Features

- **Automated Signature Detection**:
  - **SQL Injections**: Detects `UNION SELECT`, boolean bypasses (`1=1`), time-based payloads (`SLEEP`, `BENCHMARK`, `WAITFOR DELAY`), and schema reconnaissance.
  - **Cross-Site Scripting (XSS)**: Identifies reflected scripts, DOM event handlers (`onerror=`, `onload=`), `document.cookie` leaks, and `javascript:` URIs.
  - **Path Traversal / LFI**: Detects directory traversal (`../`, `..%2f`), `/etc/passwd` requests, and access to sensitive files (`.env`, `.git/config`, `backup.zip`, `phpmyadmin`).
  - **Automated Scanners**: Recognizes scanner user-agents (e.g. `sqlmap`, `Nikto`, `Nmap`, `Gobuster`, `WPScan`, `nuclei`, `curl`, `python-requests`).
  - **Brute-Force Detection**: Flags repeated unauthorized login attempts (`POST /login` with HTTP status `401`).
- **Object-Oriented Architecture**:
  - Base `log_entry` data model holding normalized fields.
  - Polymorphic filter classes (`log_ip`, `log_datafilter`) using inheritance and `super()`.
  - Independent `log_engine` orchestrator.
- **CLI Interface**:
  - Flexible filtering by target IP or date range.
  - Default full-audit mode.
- **Structured JSON Export**:
  - Exports detected security incidents into formatted `.json` reports for SIEM or automation pipelines.

---

## 🚀 Getting Started

### Prerequisites
- Python 3.8 or higher.
- Standard library only (`re`, `datetime`, `argparse`, `json`). No `pip install` required!

### Usage Examples

```bash
# 1. Full security audit (analyzes all entries and prints all detected threats)
python3 checker.py access.log

# 2. Filter threats by specific IP address
python3 checker.py access.log --ip 10.0.0.99

# 3. Filter threats by specific date (DD.MM.YY format)
python3 checker.py access.log --date 26.11.26

# 4. Save analysis results to a structured JSON report
python3 checker.py access.log --ip 10.0.0.99 -o report.json
```

---

## 📊 Sample JSON Output

```json
{
    "total_lines": 502,
    "total_threats": 7,
    "threats": [
        {
            "ip": "10.0.0.99",
            "time": "26/Nov/2026:01:11:14 +0500",
            "threat": "SQL-Injection",
            "method": "GET",
            "url": "/products.php?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users",
            "status": 200,
            "user_agent": "sqlmap/1.7#stable"
        }
    ]
}
```

---

## 🏗️ Architecture Overview

```text
               [ access.log ]
                      │
                      ▼
┌───────────────────────────────────────────────┐
│                 log_engine                    │
│   Reads file, orchestrates parsing & filters  │
└─────────────────────┬─────────────────────────┘
                      │ creates
                      ▼
┌───────────────────────────────────────────────┐
│                 log_entry                     │
│   Normalized record & base threat_detect()    │
└─────────────────────┬─────────────────────────┘
                      │ inherited by
         ┌────────────┴────────────┐
         ▼                         ▼
┌──────────────────┐      ┌──────────────────┐
│      log_ip      │      │  log_datafilter  │
│ Filters by target│      │ Filters by date  │
│   IP address     │      │   via datetime   │
└──────────────────┘      └──────────────────┘
```

---

## 📝 License
This project is open-source under the MIT License.
