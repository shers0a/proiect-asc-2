from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Severity(Enum):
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
    line_number:  int
    description:  str
    severity:     Severity
    matched_text: str = ""


@dataclass
class RuleResult:
    rule_name:   str
    description: str
    findings:    List[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(SEVERITY_SCORES[f.severity] for f in self.findings)


class BaseRule(ABC):

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        ...

    @abstractmethod
    def analyze(self, content: str) -> RuleResult:
        ...

    def _create_result(self) -> RuleResult:
        return RuleResult(
            rule_name=self.name,
            description=self.description,
        )
