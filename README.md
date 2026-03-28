# 🔒 ArmorLinux — Automated Server Hardening Tool

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![Bash](https://img.shields.io/badge/Bash-5.0+-green?logo=gnubash)
![License](https://img.shields.io/badge/License-MIT-green)

> **Fusion: Linux + Cybersecurity + Compliance Automation**

Automated Linux server hardening tool implementing CIS benchmarks, DISA STIGs, and custom security policies. Features SSH hardening, kernel parameter tuning, service auditing, file permission scanning, and compliance reporting.

## ✨ Features

- **CIS Benchmark Compliance** — Auto-check & remediate CIS Level 1/2 controls
- **SSH Hardening** — Auto-configure sshd_config with best practices
- **Kernel Hardening** — Sysctl parameter tuning for security
- **Service Auditing** — Disable unnecessary services, check for vulnerabilities
- **User & Password Policy** — PAM configuration, password complexity, sudo audit
- **File Permission Scanner** — Find world-writable files, SUID/SGID binaries
- **Audit Configuration** — Configure auditd rules for compliance
- **Network Hardening** — Disable IPv6 if unused, configure TCP wrappers
- **Security Score** — Overall hardening score with remediation suggestions
- **Rollback Support** — Undo changes with automatic backups

## 🚀 Quick Start

```bash
pip install -r requirements.txt
# Audit current security posture
sudo python -m src.main audit --level 2
# Apply hardening
sudo python -m src.main harden --profile cis-level1 --dry-run
# SSH hardening
sudo python -m src.main harden-ssh
# Generate compliance report
sudo python -m src.main report --format html --output report.html
```

## 📦 Structure

```
ArmorLinux/
├── src/
│   ├── main.py
│   ├── auditors/
│   │   ├── cis_auditor.py        # CIS benchmark checks
│   │   ├── ssh_auditor.py        # SSH configuration audit
│   │   ├── kernel_auditor.py     # Kernel parameter checks
│   │   ├── service_auditor.py    # Service enumeration
│   │   ├── user_auditor.py       # User/password policy
│   │   └── filesystem_auditor.py # File permissions
│   ├── hardening/
│   │   ├── ssh_hardener.py       # SSH hardening
│   │   ├── kernel_hardener.py    # Sysctl tuning
│   │   ├── service_hardener.py   # Service management
│   │   └── audit_config.py       # Auditd configuration
│   ├── reporting/
│   │   └── compliance_report.py  # Report generation
│   └── utils/
│       └── backup.py             # Config backup/rollback
├── profiles/
│   ├── cis-level1.yaml
│   └── cis-level2.yaml
├── scripts/
│   └── quick-harden.sh
├── requirements.txt
└── LICENSE
```
