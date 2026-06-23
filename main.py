#!/usr/bin/env python3

import sys
import os
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if sys.stdout.encoding != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8")
if sys.stderr.encoding != "utf-8":
    sys.stderr.reconfigure(encoding="utf-8")

from scanner import scan_file, scan_directory
from report import print_header, print_file_report, print_summary, Colors


def main():
    """Funcția principală — parsează argumentele și lansează scanarea."""

    parser = argparse.ArgumentParser(
        description="🛡️ Anti-Malware: Analizator Static de Cod",
        epilog="Exemplu: python main.py samples/malware_example.py",
    )
    parser.add_argument(
        "target",
        help="Calea către fișierul sau directorul de scanat",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Dezactivează culorile (util pentru redirect în fișier)",
    )

    args = parser.parse_args()

    if args.no_color:
        Colors.disable()

    target = args.target
    if not os.path.exists(target):
        print(f"\n❌ Eroare: '{target}' nu există.\n")
        sys.exit(1)

    print_header()

    if os.path.isfile(target):
        result = scan_file(target)
        print_file_report(result)
    elif os.path.isdir(target):
        print(f"  {Colors.BOLD}📁 Scanare director:{Colors.RESET} {target}\n")
        results = scan_directory(target)

        if not results:
            print(f"  {Colors.YELLOW}⚠️  Niciun fișier compatibil găsit în director.{Colors.RESET}\n")
            sys.exit(0)

        for result in results:
            print_file_report(result)

        print_summary(results)
    else:
        print(f"\n❌ Eroare: '{target}' nu este un fișier sau director valid.\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
