from rules.base_rule import Severity, RuleResult
from scanner import ScanResult
from typing import List


class Colors:
    """Coduri ANSI pentru colorarea textului în terminal."""
    RESET     = "\033[0m"
    BOLD      = "\033[1m"
    DIM       = "\033[2m"

    RED       = "\033[91m"
    GREEN     = "\033[92m"
    YELLOW    = "\033[93m"
    BLUE      = "\033[94m"
    MAGENTA   = "\033[95m"
    CYAN      = "\033[96m"
    WHITE     = "\033[97m"

    BG_RED    = "\033[41m"
    BG_GREEN  = "\033[42m"
    BG_YELLOW = "\033[43m"

    @staticmethod
    def disable():
        """Dezactivează culorile (pentru redirect în fișier)."""
        for attr in dir(Colors):
            if attr.isupper() and not attr.startswith("_"):
                setattr(Colors, attr, "")


SEVERITY_COLORS = {
    Severity.LOW:      Colors.BLUE,
    Severity.MEDIUM:   Colors.YELLOW,
    Severity.HIGH:     Colors.RED,
    Severity.CRITICAL: Colors.BOLD + Colors.RED,
}

SEVERITY_LABELS = {
    Severity.LOW:      "LOW     ",
    Severity.MEDIUM:   "MEDIUM  ",
    Severity.HIGH:     "HIGH    ",
    Severity.CRITICAL: "CRITICAL",
}

VERDICT_STYLES = {
    "CURAT":     Colors.BG_GREEN  + Colors.WHITE + Colors.BOLD,
    "SUSPECT":   Colors.BG_YELLOW + Colors.WHITE + Colors.BOLD,
    "PERICULOS": Colors.BG_RED    + Colors.WHITE + Colors.BOLD,
    "MALWARE":   Colors.BG_RED    + Colors.WHITE + Colors.BOLD,
}


def print_header():
    """Afișează header-ul programului."""
    print()
    print(f"{Colors.CYAN}{Colors.BOLD}{'═' * 65}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}   🛡️  ANTI-MALWARE  —  Analizator Static de Cod{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{'═' * 65}{Colors.RESET}")
    print()


def print_separator():
    """Afișează o linie separatoare."""
    print(f"{Colors.DIM}{'─' * 65}{Colors.RESET}")


def print_file_report(scan_result: ScanResult):
    """
    Afișează raportul complet pentru un singur fișier scanat.

    Args:
        scan_result: Rezultatul scanării fișierului.
    """
    print(f"\n{Colors.BOLD}📄 Fișier: {Colors.CYAN}{scan_result.file_path}{Colors.RESET}")
    print_separator()

    if scan_result.error:
        print(f"  {Colors.RED}❌ Eroare: {scan_result.error}{Colors.RESET}")
        print()
        return

    has_findings = False

    for rule_result in scan_result.rule_results:
        if not rule_result.findings:
            continue

        has_findings = True
        print(f"\n  {Colors.BOLD}🔍 {rule_result.rule_name}{Colors.RESET}")
        print(f"  {Colors.DIM}   {rule_result.description}{Colors.RESET}")
        print()

        for finding in rule_result.findings:
            severity_color = SEVERITY_COLORS[finding.severity]
            severity_label = SEVERITY_LABELS[finding.severity]

            line_info = f"L{finding.line_number:>4}" if finding.line_number > 0 else "     "
            print(
                f"  {Colors.DIM}{line_info}{Colors.RESET}  "
                f"[{severity_color}{severity_label}{Colors.RESET}]  "
                f"{finding.description}"
            )

            if finding.matched_text:
                print(
                    f"         {Colors.DIM}→ {finding.matched_text}{Colors.RESET}"
                )

        print(
            f"\n  {Colors.DIM}   Scor regulă: "
            f"{Colors.YELLOW}{rule_result.score} puncte{Colors.RESET}"
        )

    if not has_findings:
        print(f"  {Colors.GREEN}✅ Nicio problemă detectată.{Colors.RESET}")

    print()
    print_separator()

    score = scan_result.total_score
    verdict = scan_result.verdict
    verdict_style = VERDICT_STYLES.get(verdict, "")
    findings_count = scan_result.total_findings

    print(
        f"  {Colors.BOLD}Scor total:{Colors.RESET}  "
        f"{Colors.YELLOW}{Colors.BOLD}{score}{Colors.RESET} / 100+"
    )
    print(
        f"  {Colors.BOLD}Descoperiri:{Colors.RESET} "
        f"{findings_count} probleme găsite"
    )
    print(
        f"  {Colors.BOLD}Verdict:{Colors.RESET}     "
        f"{verdict_style} {verdict} {Colors.RESET}"
    )
    print()


def print_summary(results: List[ScanResult]):
    """
    Afișează un rezumat final dacă s-au scanat mai multe fișiere.

    Args:
        results: Lista de rezultate ale scanării.
    """
    if len(results) <= 1:
        return

    print(f"\n{Colors.CYAN}{Colors.BOLD}{'═' * 65}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}   📊  REZUMAT SCANARE{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{'═' * 65}{Colors.RESET}")
    print()

    total_findings = 0
    total_score = 0

    for result in results:
        if result.error:
            status = f"{Colors.RED}❌ Eroare{Colors.RESET}"
        else:
            verdict = result.verdict
            style = VERDICT_STYLES.get(verdict, "")
            status = f"{style} {verdict} {Colors.RESET} (scor: {result.total_score})"

        filename = result.file_path
        print(f"  {Colors.DIM}•{Colors.RESET} {filename:.<45} {status}")

        total_findings += result.total_findings
        total_score += result.total_score

    print()
    print(f"  {Colors.BOLD}Total fișiere scanate:{Colors.RESET} {len(results)}")
    print(f"  {Colors.BOLD}Total descoperiri:{Colors.RESET}     {total_findings}")
    print(f"  {Colors.BOLD}Scor cumulativ:{Colors.RESET}        {total_score}")
    print()
