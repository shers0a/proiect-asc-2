import os
from dataclasses import dataclass, field
from typing import List

from rules import ALL_RULES
from rules.base_rule import RuleResult


@dataclass
class ScanResult:
    file_path:    str
    rule_results: List[RuleResult] = field(default_factory=list)
    error:        str = ""

    @property
    def total_score(self) -> int:
        return sum(r.score for r in self.rule_results)

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.rule_results)

    @property
    def verdict(self) -> str:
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
