import re
from .base_rule import BaseRule, Finding, RuleResult, Severity


class NetworkIndicatorsRule(BaseRule):
    """Detectează indicatori de comunicare în rețea (IP-uri, URL-uri, domenii)."""

    SUSPICIOUS_PORTS = {
        4444, 5555, 1337, 31337, 8080, 9090, 6666, 6667,
        12345, 54321, 65535,
    }

    @property
    def name(self) -> str:
        return "Indicatori de Rețea"

    @property
    def description(self) -> str:
        return "Caută adrese IP, URL-uri și domenii suspecte hardcodate în cod"

    def analyze(self, content: str) -> RuleResult:
        result = self._create_result()
        lines = content.splitlines()

        for line_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            ip_matches = re.findall(
                r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', line
            )
            for ip in ip_matches:
                octets = ip.split(".")
                if all(0 <= int(o) <= 255 for o in octets):
                    if ip in ("127.0.0.1", "0.0.0.0", "255.255.255.255"):
                        continue

                    if ip.startswith("192.168.") or ip.startswith("10."):
                        severity = Severity.LOW
                    else:
                        severity = Severity.HIGH

                    result.findings.append(Finding(
                        line_number=line_idx,
                        description=f"Adresă IP hardcodată: {ip}",
                        severity=severity,
                        matched_text=line.strip(),
                    ))

            url_matches = re.findall(
                r'(https?://[^\s\'"<>]+)', line
            )
            for url in url_matches:
                result.findings.append(Finding(
                    line_number=line_idx,
                    description=f"URL hardcodat: {url[:80]}",
                    severity=Severity.MEDIUM,
                    matched_text=url[:80],
                ))

            port_matches = re.findall(
                r'[,:\s](\d{2,5})\s*\)', line
            )
            for port_str in port_matches:
                try:
                    port = int(port_str)
                    if port in self.SUSPICIOUS_PORTS:
                        result.findings.append(Finding(
                            line_number=line_idx,
                            description=(
                                f"Port suspect detectat: {port} "
                                f"— frecvent asociat cu backdoors"
                            ),
                            severity=Severity.HIGH,
                            matched_text=line.strip(),
                        ))
                except ValueError:
                    pass

            domain_matches = re.findall(
                r'["\']([a-zA-Z0-9-]+\.(onion|bit|tk|ml|ga|cf|top|xyz|buzz|pw))["\']',
                line
            )
            for domain, tld in domain_matches:
                result.findings.append(Finding(
                    line_number=line_idx,
                    description=(
                        f"Domeniu suspect: {domain} "
                        f"— TLD '.{tld}' frecvent folosit de malware"
                    ),
                    severity=Severity.HIGH,
                    matched_text=line.strip(),
                ))

        return result
