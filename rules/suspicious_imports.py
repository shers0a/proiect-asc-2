import re
from .base_rule import BaseRule, Finding, RuleResult, Severity


class SuspiciousImportsRule(BaseRule):
    """Detectează importuri de module frecvent folosite de malware."""

    SUSPECT_MODULES = {
        "subprocess":  (Severity.HIGH,   "Permite execuția de comenzi sistem"),
        "os":          (Severity.MEDIUM, "Acces la funcții ale sistemului de operare"),
        "shutil":      (Severity.MEDIUM, "Permite copierea/mutarea/ștergerea fișierelor"),
        "socket":      (Severity.HIGH,   "Comunicare în rețea la nivel scăzut"),
        "http.client": (Severity.MEDIUM, "Poate trimite cereri HTTP"),
        "urllib":      (Severity.MEDIUM, "Poate descărca fișiere din internet"),
        "requests":    (Severity.MEDIUM, "Bibliotecă populară pentru cereri HTTP"),
        "ftplib":      (Severity.HIGH,   "Transfer de fișiere prin FTP"),
        "smtplib":     (Severity.HIGH,   "Poate trimite email-uri (exfiltrare date)"),
        "ctypes":      (Severity.HIGH,   "Acces direct la funcții C / memorie"),
        "winreg":      (Severity.HIGH,   "Modificare registry Windows"),
        "mmap":        (Severity.HIGH,   "Mapare memorie — folosit în injecție de cod"),
        "Crypto":      (Severity.HIGH,   "Bibliotecă criptografică (posibil ransomware)"),
        "cryptography":(Severity.MEDIUM, "Criptare / decriptare date"),
        "importlib":   (Severity.MEDIUM, "Import dinamic de module"),
        "marshal":     (Severity.HIGH,   "Serializare bytecode Python"),
        "pickle":      (Severity.HIGH,   "Deserializare nesigură — poate executa cod"),
    }

    @property
    def name(self) -> str:
        return "Importuri Suspecte"

    @property
    def description(self) -> str:
        return "Verifică dacă fișierul importă module frecvent asociate cu malware"

    def analyze(self, content: str) -> RuleResult:
        result = self._create_result()
        lines = content.splitlines()

        import_pattern = re.compile(
            r'^\s*(?:import|from)\s+([\w.]+)', re.MULTILINE
        )

        for line_idx, line in enumerate(lines, start=1):
            match = import_pattern.match(line.strip())
            if not match:
                continue

            module_name = match.group(1)

            for suspect, (severity, explanation) in self.SUSPECT_MODULES.items():
                if module_name == suspect or module_name.startswith(suspect + "."):
                    result.findings.append(Finding(
                        line_number=line_idx,
                        description=f"Import suspect: '{module_name}' — {explanation}",
                        severity=severity,
                        matched_text=line.strip(),
                    ))
                    break

        return result
