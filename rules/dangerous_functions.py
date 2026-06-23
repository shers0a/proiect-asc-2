import re
from .base_rule import BaseRule, Finding, RuleResult, Severity


class DangerousFunctionsRule(BaseRule):
    """Detectează apeluri de funcții periculoase care pot executa cod arbitrar."""

    DANGEROUS_CALLS = [
        (
            r'\beval\s*\(',
            "Apel eval() — execută cod Python dintr-un string",
            Severity.CRITICAL,
        ),
        (
            r'\bexec\s*\(',
            "Apel exec() — execută cod Python arbitrar",
            Severity.CRITICAL,
        ),
        (
            r'\bcompile\s*\(',
            "Apel compile() — compilează cod Python din string",
            Severity.MEDIUM,
        ),
        (
            r'\b__import__\s*\(',
            "Apel __import__() — import dinamic de module (obfuscare)",
            Severity.HIGH,
        ),
        (
            r'\bgetattr\s*\(.*,\s*["\']',
            "Apel getattr() cu string — acces dinamic la atribute (obfuscare)",
            Severity.MEDIUM,
        ),
        (
            r'os\s*\.\s*system\s*\(',
            "Apel os.system() — execută comenzi în shell",
            Severity.HIGH,
        ),
        (
            r'os\s*\.\s*popen\s*\(',
            "Apel os.popen() — execută comenzi și citește output-ul",
            Severity.HIGH,
        ),
        (
            r'subprocess\s*\.\s*(?:call|run|Popen|check_output)\s*\(',
            "Apel subprocess — execuție de proces extern",
            Severity.HIGH,
        ),
        (
            r'os\s*\.\s*remove\s*\(',
            "Apel os.remove() — ștergere fișier",
            Severity.MEDIUM,
        ),
        (
            r'shutil\s*\.\s*rmtree\s*\(',
            "Apel shutil.rmtree() — ștergere recursivă director",
            Severity.HIGH,
        ),
        (
            r'os\s*\.\s*chmod\s*\(',
            "Apel os.chmod() — modificare permisiuni fișier",
            Severity.MEDIUM,
        ),
        (
            r'pickle\s*\.\s*loads?\s*\(',
            "Apel pickle.load/loads() — deserializare nesigură, poate executa cod",
            Severity.CRITICAL,
        ),
        (
            r'marshal\s*\.\s*loads?\s*\(',
            "Apel marshal.load/loads() — deserializare bytecode Python",
            Severity.HIGH,
        ),
        (
            r'yaml\s*\.\s*load\s*\(',
            "Apel yaml.load() fără Loader — posibilă execuție de cod",
            Severity.HIGH,
        ),
        (
            r'ctypes\s*\.\s*(?:windll|cdll|CDLL|WinDLL)',
            "Acces la biblioteci native prin ctypes — posibil shellcode",
            Severity.HIGH,
        ),
        (
            r'ctypes\s*\.\s*cast\s*\(',
            "Apel ctypes.cast() — manipulare pointer-uri de memorie",
            Severity.HIGH,
        ),
    ]

    @property
    def name(self) -> str:
        return "Funcții Periculoase"

    @property
    def description(self) -> str:
        return "Caută apeluri de funcții care pot executa cod arbitrar sau manipula sistemul"

    def analyze(self, content: str) -> RuleResult:
        result = self._create_result()
        lines = content.splitlines()

        for line_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for pattern, desc, severity in self.DANGEROUS_CALLS:
                if re.search(pattern, line):
                    result.findings.append(Finding(
                        line_number=line_idx,
                        description=desc,
                        severity=severity,
                        matched_text=stripped,
                    ))

        return result
