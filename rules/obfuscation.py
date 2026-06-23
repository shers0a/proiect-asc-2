import re
from .base_rule import BaseRule, Finding, RuleResult, Severity


class ObfuscationRule(BaseRule):
    """Detectează tehnici de obfuscare a codului."""

    @property
    def name(self) -> str:
        return "Detectare Obfuscare"

    @property
    def description(self) -> str:
        return "Caută string-uri codificate Base64, secvențe hex, și alte tehnici de obfuscare"

    def analyze(self, content: str) -> RuleResult:
        result = self._create_result()
        lines = content.splitlines()

        for line_idx, line in enumerate(lines, start=1):
            base64_matches = re.findall(
                r'["\']([A-Za-z0-9+/]{40,}={0,2})["\']', line
            )
            for match in base64_matches:
                result.findings.append(Finding(
                    line_number=line_idx,
                    description=(
                        f"String Base64 lung detectat ({len(match)} caractere) "
                        f"— posibil cod sau date ascunse"
                    ),
                    severity=Severity.HIGH,
                    matched_text=match[:60] + "..." if len(match) > 60 else match,
                ))

            hex_matches = re.findall(
                r'((?:\\x[0-9a-fA-F]{2}){4,})', line
            )
            for match in hex_matches:
                num_bytes = match.count("\\x")
                result.findings.append(Finding(
                    line_number=line_idx,
                    description=(
                        f"Secvență hexazecimală detectată ({num_bytes} bytes) "
                        f"— posibil shellcode sau string ascuns"
                    ),
                    severity=Severity.HIGH if num_bytes >= 8 else Severity.MEDIUM,
                    matched_text=match[:60] + "..." if len(match) > 60 else match,
                ))

            chr_chains = re.findall(
                r'(chr\(\d+\)\s*\+\s*(?:chr\(\d+\)\s*\+?\s*){2,})', line
            )
            for match in chr_chains:
                num_chars = match.count("chr(")
                result.findings.append(Finding(
                    line_number=line_idx,
                    description=(
                        f"Lanț de chr() detectat ({num_chars} caractere) "
                        f"— reconstruire dinamică de string"
                    ),
                    severity=Severity.MEDIUM,
                    matched_text=match[:60] + "..." if len(match) > 60 else match,
                ))

            if re.search(r'base64\s*\.\s*b64decode', line):
                result.findings.append(Finding(
                    line_number=line_idx,
                    description="Apel base64.b64decode() — decodare de date ascunse",
                    severity=Severity.MEDIUM,
                    matched_text=line.strip(),
                ))

            if re.search(r'bytes\.fromhex\s*\(', line):
                result.findings.append(Finding(
                    line_number=line_idx,
                    description="Apel bytes.fromhex() — reconstruire de bytes din hex",
                    severity=Severity.MEDIUM,
                    matched_text=line.strip(),
                ))

            codec_match = re.search(r'\.decode\s*\(\s*["\']rot_?13["\']\s*\)', line)
            if codec_match:
                result.findings.append(Finding(
                    line_number=line_idx,
                    description="Decodare ROT13 — tehnică simplă de obfuscare",
                    severity=Severity.MEDIUM,
                    matched_text=line.strip(),
                ))

        return result
