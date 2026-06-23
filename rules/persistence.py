import re
from .base_rule import BaseRule, Finding, RuleResult, Severity


class PersistenceRule(BaseRule):
    """Detectează mecanisme de persistență în sistem."""

    PATTERNS = [
        (
            r'HKLM\\.*\\CurrentVersion\\Run',
            "Referință la cheia de registry Run (HKLM) — auto-start la boot",
            Severity.CRITICAL,
        ),
        (
            r'HKCU\\.*\\CurrentVersion\\Run',
            "Referință la cheia de registry Run (HKCU) — auto-start la login",
            Severity.CRITICAL,
        ),
        (
            r'Software\\Microsoft\\Windows\\CurrentVersion\\Run',
            "Cale registry pentru auto-start Windows",
            Severity.CRITICAL,
        ),
        (
            r'\\Start\s*Menu\\Programs\\Startup',
            "Referință la directorul Startup — fișierele de aici se execută la login",
            Severity.HIGH,
        ),
        (
            r'shell:startup',
            "Referință shell:startup — director de auto-pornire Windows",
            Severity.HIGH,
        ),
        (
            r'schtasks\s+/create',
            "Creare de task programat (schtasks) — persistență prin scheduler",
            Severity.HIGH,
        ),
        (
            r'SchTasks',
            "Referință la Task Scheduler Windows",
            Severity.MEDIUM,
        ),
        (
            r'sc\s+(create|config)\s+',
            "Creare/configurare serviciu Windows — persistență la nivel de sistem",
            Severity.HIGH,
        ),
        (
            r'crontab',
            "Referință la crontab — programare de task-uri periodice (Linux)",
            Severity.MEDIUM,
        ),
        (
            r'/etc/cron\.',
            "Referință la directorul cron — persistență Linux",
            Severity.HIGH,
        ),
        (
            r'systemctl\s+(enable|start)',
            "Activare serviciu systemd — persistență la nivel de sistem",
            Severity.HIGH,
        ),
        (
            r'\.service\b.*\[Install\]',
            "Fișier unit systemd — creare serviciu persistent",
            Severity.HIGH,
        ),
        (
            r'\.bashrc|\.bash_profile|\.profile|\.zshrc',
            "Modificare fișier de profil shell — cod executat la login",
            Severity.MEDIUM,
        ),
        (
            r'init\.d/',
            "Referință la /etc/init.d/ — script de inițializare la boot",
            Severity.HIGH,
        ),
    ]

    @property
    def name(self) -> str:
        return "Mecanisme de Persistență"

    @property
    def description(self) -> str:
        return "Caută tehnici prin care malware-ul se reinstalează după restart"

    def analyze(self, content: str) -> RuleResult:
        result = self._create_result()
        lines = content.splitlines()

        for line_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for pattern, desc, severity in self.PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    result.findings.append(Finding(
                        line_number=line_idx,
                        description=desc,
                        severity=severity,
                        matched_text=stripped,
                    ))
                    break

        return result
