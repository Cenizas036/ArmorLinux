"""
ArmorLinux — Server Hardening Tool  
CIS benchmark auditing and automated hardening.
"""

import subprocess
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from enum import Enum
from datetime import datetime

logger = logging.getLogger("ArmorLinux.Auditor")


class ComplianceStatus(Enum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warning"
    SKIP = "skipped"
    ERROR = "error"


@dataclass
class AuditCheck:
    id: str
    title: str
    description: str
    level: int  # 1 or 2
    status: ComplianceStatus = ComplianceStatus.SKIP
    current_value: str = ""
    expected_value: str = ""
    remediation: str = ""
    category: str = ""
    risk: str = "medium"


class CISAuditor:
    """Audits system against CIS benchmarks."""

    def audit(self, level: int = 1) -> list[AuditCheck]:
        """Run all CIS benchmark checks."""
        checks = []
        
        checks.extend(self._audit_filesystem())
        checks.extend(self._audit_services())
        checks.extend(self._audit_network())
        checks.extend(self._audit_auth())
        checks.extend(self._audit_logging())
        checks.extend(self._audit_ssh())
        checks.extend(self._audit_kernel())

        if level >= 2:
            checks.extend(self._audit_level2())

        return checks

    def _audit_filesystem(self) -> list[AuditCheck]:
        """CIS Section 1: Filesystem Configuration."""
        checks = []

        # 1.1.1 - Disable unused filesystems
        unused_fs = ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf"]
        for fs in unused_fs:
            check = AuditCheck(
                id=f"1.1.1.{unused_fs.index(fs)+1}",
                title=f"Ensure mounting of {fs} filesystems is disabled",
                description=f"The {fs} filesystem type should be disabled",
                level=1,
                category="filesystem",
            )
            try:
                result = subprocess.run(
                    ["modprobe", "-n", "-v", fs],
                    capture_output=True, text=True, timeout=5,
                )
                if "install /bin/true" in result.stdout or "install /bin/false" in result.stdout:
                    check.status = ComplianceStatus.PASS
                    check.current_value = "disabled"
                else:
                    check.status = ComplianceStatus.FAIL
                    check.current_value = "enabled"
                    check.remediation = f"echo 'install {fs} /bin/true' >> /etc/modprobe.d/CIS.conf"
            except Exception:
                check.status = ComplianceStatus.SKIP
                check.current_value = "Could not check (not running on Linux)"

            checks.append(check)

        # 1.4 - /tmp partition
        tmp_check = AuditCheck(
            id="1.1.2", title="Ensure /tmp is configured as a separate partition",
            description="Having /tmp as a separate partition enables noexec,nosuid options",
            level=1, category="filesystem",
        )
        try:
            result = subprocess.run(["findmnt", "/tmp"], capture_output=True, text=True)
            if result.returncode == 0:
                tmp_check.status = ComplianceStatus.PASS
                tmp_check.current_value = "Separate partition"
            else:
                tmp_check.status = ComplianceStatus.FAIL
                tmp_check.remediation = "Configure /tmp as a separate partition in /etc/fstab"
        except FileNotFoundError:
            tmp_check.status = ComplianceStatus.SKIP
        checks.append(tmp_check)

        # World-writable files
        writable_check = AuditCheck(
            id="6.1.10", title="Ensure no world-writable files exist",
            description="World-writable files can be modified by any user",
            level=1, category="filesystem", risk="high",
        )
        try:
            result = subprocess.run(
                ["find", "/", "-xdev", "-type", "f", "-perm", "-0002", "-maxdepth", "3"],
                capture_output=True, text=True, timeout=30,
            )
            writable_files = [f for f in result.stdout.strip().split("\n") if f]
            if not writable_files:
                writable_check.status = ComplianceStatus.PASS
            else:
                writable_check.status = ComplianceStatus.FAIL
                writable_check.current_value = f"{len(writable_files)} world-writable files found"
                writable_check.remediation = "chmod o-w <file> for each world-writable file"
        except Exception:
            writable_check.status = ComplianceStatus.SKIP
        checks.append(writable_check)

        # SUID/SGID binaries
        suid_check = AuditCheck(
            id="6.1.13", title="Audit SUID/SGID executables",
            description="SUID/SGID binaries can be exploited for privilege escalation",
            level=1, category="filesystem", risk="high",
        )
        try:
            result = subprocess.run(
                ["find", "/", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")",
                 "-maxdepth", "4"],
                capture_output=True, text=True, timeout=30,
            )
            suid_files = [f for f in result.stdout.strip().split("\n") if f]
            suid_check.current_value = f"{len(suid_files)} SUID/SGID binaries"
            suid_check.status = ComplianceStatus.WARN
        except Exception:
            suid_check.status = ComplianceStatus.SKIP
        checks.append(suid_check)

        return checks

    def _audit_ssh(self) -> list[AuditCheck]:
        """Audit SSH configuration."""
        checks = []
        sshd_config = Path("/etc/ssh/sshd_config")

        ssh_settings = {
            "5.2.1": ("Protocol", "2", "Use SSH Protocol 2"),
            "5.2.2": ("LogLevel", "INFO", "Set SSH LogLevel to INFO"),
            "5.2.3": ("X11Forwarding", "no", "Disable X11 forwarding"),
            "5.2.4": ("MaxAuthTries", "4", "Set MaxAuthTries to 4 or less"),
            "5.2.5": ("IgnoreRhosts", "yes", "Ignore .rhosts files"),
            "5.2.6": ("HostbasedAuthentication", "no", "Disable host-based auth"),
            "5.2.7": ("PermitRootLogin", "no", "Disable root SSH login"),
            "5.2.8": ("PermitEmptyPasswords", "no", "Disallow empty passwords"),
            "5.2.9": ("PermitUserEnvironment", "no", "Disallow user environment"),
            "5.2.10": ("ClientAliveInterval", "300", "Set client alive interval"),
            "5.2.11": ("ClientAliveCountMax", "0", "Set client alive count max"),
            "5.2.12": ("LoginGraceTime", "60", "Set login grace time"),
        }

        if sshd_config.exists():
            config_text = sshd_config.read_text()
        else:
            config_text = ""

        for check_id, (setting, expected, title) in ssh_settings.items():
            check = AuditCheck(
                id=check_id, title=f"Ensure {title}",
                description=f"SSH parameter {setting} should be set to {expected}",
                level=1, category="ssh",
            )

            if config_text:
                match = re.search(rf'^\s*{setting}\s+(\S+)', config_text, re.MULTILINE | re.IGNORECASE)
                if match:
                    current = match.group(1)
                    check.current_value = current
                    check.expected_value = expected
                    if current.lower() == expected.lower():
                        check.status = ComplianceStatus.PASS
                    else:
                        check.status = ComplianceStatus.FAIL
                        check.remediation = f"Set '{setting} {expected}' in /etc/ssh/sshd_config"
                else:
                    check.status = ComplianceStatus.FAIL
                    check.current_value = "Not set"
                    check.remediation = f"Add '{setting} {expected}' to /etc/ssh/sshd_config"
            else:
                check.status = ComplianceStatus.SKIP
                check.current_value = "sshd_config not found"

            checks.append(check)

        return checks

    def _audit_services(self) -> list[AuditCheck]:
        checks = [AuditCheck(id="2.1.1", title="Ensure unnecessary services are disabled",
                             description="Disable services not required", level=1, category="services")]
        return checks

    def _audit_network(self) -> list[AuditCheck]:
        checks = [AuditCheck(id="3.1.1", title="Ensure IP forwarding is disabled",
                             description="IP forwarding should be disabled unless routing", level=1, category="network")]
        return checks

    def _audit_auth(self) -> list[AuditCheck]:
        checks = [AuditCheck(id="5.1.1", title="Ensure password policies are configured",
                             description="Strong password policies", level=1, category="auth")]
        return checks

    def _audit_logging(self) -> list[AuditCheck]:
        checks = [AuditCheck(id="4.1.1", title="Ensure auditd is installed and running",
                             description="System auditing", level=1, category="logging")]
        return checks

    def _audit_kernel(self) -> list[AuditCheck]:
        checks = [AuditCheck(id="3.3.1", title="Ensure ASLR is enabled",
                             description="Address Space Layout Randomization", level=1, category="kernel")]
        return checks

    def _audit_level2(self) -> list[AuditCheck]:
        return [AuditCheck(id="L2.1", title="Level 2 additional checks",
                           description="Extended security checks", level=2, category="advanced")]


class SecurityScorer:
    """Calculates overall security score from audit results."""

    def score(self, checks: list[AuditCheck]) -> dict:
        total = len(checks)
        if total == 0:
            return {"score": 0, "grade": "F", "summary": {}}

        passed = sum(1 for c in checks if c.status == ComplianceStatus.PASS)
        failed = sum(1 for c in checks if c.status == ComplianceStatus.FAIL)
        warned = sum(1 for c in checks if c.status == ComplianceStatus.WARN)

        evaluated = passed + failed + warned
        score = (passed / max(evaluated, 1)) * 100

        grades = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]
        grade = next(g for threshold, g in grades if score >= threshold)

        # Category breakdown
        categories = {}
        for check in checks:
            cat = check.category or "other"
            if cat not in categories:
                categories[cat] = {"pass": 0, "fail": 0, "total": 0}
            categories[cat]["total"] += 1
            if check.status == ComplianceStatus.PASS:
                categories[cat]["pass"] += 1
            elif check.status == ComplianceStatus.FAIL:
                categories[cat]["fail"] += 1

        return {
            "score": round(score, 1),
            "grade": grade,
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "warnings": warned,
            "categories": categories,
            "critical_failures": [c for c in checks if c.status == ComplianceStatus.FAIL and c.risk == "high"],
        }
