def aduna(a, b):
    """Adună două numere."""
    return a + b


def scade(a, b):
    """Scade b din a."""
    return a - b


def inmulteste(a, b):
    """Înmulțește două numere."""
    return a * b


def imparte(a, b):
    """Împarte a la b. Returnează None dacă b este 0."""
    if b == 0:
        print("Eroare: împărțire la zero!")
        return None
    return a / b


def calculator():
    """Calculator simplu interactiv."""
    print("=== Calculator Simplu ===")
    print("Operații: +, -, *, /")
    print("Tastați 'exit' pentru a ieși.\n")

    while True:
        expresie = input("Introduceți expresia (ex: 5 + 3): ")

        if expresie.lower() == "exit":
            print("La revedere!")
            break

        try:
            parti = expresie.split()
            if len(parti) != 3:
                print("Format invalid. Folosiți: numar operatie numar")
                continue

            num1 = float(parti[0])
            op = parti[1]
            num2 = float(parti[2])

            if op == "+":
                rezultat = aduna(num1, num2)
            elif op == "-":
                rezultat = scade(num1, num2)
            elif op == "*":
                rezultat = inmulteste(num1, num2)
            elif op == "/":
                rezultat = imparte(num1, num2)
            else:
                print(f"Operație necunoscută: {op}")
                continue

            if rezultat is not None:
                print(f"Rezultat: {rezultat}\n")

        except ValueError:
            print("Eroare: introduceți numere valide.")


if __name__ == "__main__":
    calculator()
