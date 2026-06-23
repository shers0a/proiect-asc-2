import os
from dataclasses import dataclass, field
from typing import List

from rules import ALL_RULES
from rules.base_rule import RuleResult


@dataclass
class ScanResult:
    """
    Rezultatul complet al scanării unui singur fișier.

    Attributes:
        file_path:    Calea către fișierul scanat.
        rule_results: Lista de rezultate, câte una per regulă aplicată.
        error:        Mesaj de eroare dacă fișierul nu a putut fi citit.
    """
    file_path:    str
    rule_results: List[RuleResult] = field(default_factory=list)
    error:        str = ""

    @property
    def total_score(self) -> int:
        """Scorul total = suma scorurilor tuturor regulilor."""
        return sum(r.score for r in self.rule_results)

    @property
    def total_findings(self) -> int:
        """Numărul total de descoperiri din toate regulile."""
        return sum(len(r.findings) for r in self.rule_results)

    @property
    def verdict(self) -> str:
        """
        Verdictul final bazat pe scorul total:
            0 -  19  →  ✅ CURAT        (Clean)
           20 -  49  →  ⚠️ SUSPECT      (Suspicious)
           50 -  99  →  🔴 PERICULOS    (Dangerous)
          100+       →  🚨 MALWARE      (Malicious)
        """
        score = self.total_score
        if score < 20:
            return "CURAT"
        elif score < 50:
            return "SUSPECT"
        elif score < 100:
            return "PERICULOS"
        else:
            return "MALWARE"


def scan_file(file_path: str) -> ScanResult:
    """
    Scanează un singur fișier aplicând toate regulile de detecție.

    Args:
        file_path: Calea către fișierul de scanat.

    Returns:
        ScanResult cu toate descoperirile și scorul calculat.
    """
    result = ScanResult(file_path=file_path)

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except (IOError, OSError) as e:
        result.error = f"Nu s-a putut citi fișierul: {e}"
        return result

    for rule in ALL_RULES:
        rule_result = rule.analyze(content)
        result.rule_results.append(rule_result)

    return result


def scan_directory(dir_path: str, extensions: tuple = None) -> List[ScanResult]:
    """
    Scanează recursiv un director, aplicând regulile pe fiecare fișier.

    Args:
        dir_path:   Calea către directorul de scanat.
        extensions: Tuple de extensii acceptate (ex: ('.py', '.js')).
                    Dacă None, scanează .py, .js, .bat, .sh, .ps1, .vbs.

    Returns:
        Listă de ScanResult, câte unul per fișier scanat.
    """
    if extensions is None:
        extensions = (".py", ".js", ".bat", ".sh", ".ps1", ".vbs", ".rb", ".pl")

    results = []

    for root, dirs, files in os.walk(dir_path):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d != "__pycache__"]

        for filename in sorted(files):
            if not filename.lower().endswith(extensions):
                continue

            full_path = os.path.join(root, filename)
            results.append(scan_file(full_path))

    return results
