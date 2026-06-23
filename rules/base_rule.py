from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Severity(Enum):
    """Nivelul de severitate al unei descoperiri."""
    LOW      = 1
    MEDIUM   = 2
    HIGH     = 3
    CRITICAL = 4


SEVERITY_SCORES = {
    Severity.LOW:      5,
    Severity.MEDIUM:  10,
    Severity.HIGH:    20,
    Severity.CRITICAL: 35,
}


@dataclass
class Finding:
    """
    O singură descoperire (finding) raportată de o regulă.

    Attributes:
        line_number:  Numărul liniei în fișier (1-indexed), sau 0 dacă
                      nu e legat de o linie specifică.
        description:  Descriere scurtă a ceea ce s-a detectat.
        severity:     Nivelul de gravitate (LOW → CRITICAL).
        matched_text: Fragmentul exact de text care a declanșat regula.
    """
    line_number:  int
    description:  str
    severity:     Severity
    matched_text: str = ""


@dataclass
class RuleResult:
    """
    Rezultatul aplicării unei singure reguli asupra unui fișier.

    Attributes:
        rule_name:   Numele regulii (ex: "Importuri Suspecte").
        description: Ce verifică regula.
        findings:    Lista de descoperiri găsite.
    """
    rule_name:   str
    description: str
    findings:    List[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Calculează scorul total pentru această regulă."""
        return sum(SEVERITY_SCORES[f.severity] for f in self.findings)


class BaseRule(ABC):
    """
    Clasă abstractă — baza tuturor regulilor de detecție.

    Subclasele trebuie să definească:
        - name        : str   — numele regulii
        - description : str   — ce verifică
        - analyze(content) -> RuleResult
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Numele regulii (ex: 'Importuri Suspecte')."""
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        """Descriere scurtă a ceea ce verifică regula."""
        ...

    @abstractmethod
    def analyze(self, content: str) -> RuleResult:
        """
        Analizează conținutul unui fișier și returnează rezultatul.

        Args:
            content: Conținutul complet al fișierului (text).

        Returns:
            RuleResult cu toate descoperirile găsite.
        """
        ...

    def _create_result(self) -> RuleResult:
        """Creează un RuleResult gol cu numele și descrierea regulii."""
        return RuleResult(
            rule_name=self.name,
            description=self.description,
        )
