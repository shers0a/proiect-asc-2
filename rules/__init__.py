from .suspicious_imports import SuspiciousImportsRule
from .obfuscation import ObfuscationRule
from .network_indicators import NetworkIndicatorsRule
from .persistence import PersistenceRule
from .dangerous_functions import DangerousFunctionsRule

ALL_RULES = [
    SuspiciousImportsRule(),
    ObfuscationRule(),
    NetworkIndicatorsRule(),
    PersistenceRule(),
    DangerousFunctionsRule(),
]
