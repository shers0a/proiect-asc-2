# 📖 Documentație Completă — Anti-Malware: Analizator Static de Cod

Acest document explică detaliat ce face fiecare fișier, clasă, funcție și bucată de cod din proiect.

---

## 📁 Structura Proiectului

```
anti_malware/
├── main.py                         ← Punct de intrare al programului
├── scanner.py                      ← Motor de scanare (orchestrare reguli)
├── report.py                       ← Afișare rezultate cu culori ANSI
├── rules/
│   ├── __init__.py                 ← Exportă lista completă de reguli
│   ├── base_rule.py                ← Clasă abstractă + structuri de date
│   ├── suspicious_imports.py       ← Regulă: importuri suspecte
│   ├── obfuscation.py              ← Regulă: tehnici de obfuscare
│   ├── network_indicators.py       ← Regulă: indicatori de rețea (IP, URL)
│   ├── persistence.py              ← Regulă: mecanisme de persistență
│   └── dangerous_functions.py      ← Regulă: funcții periculoase
└── samples/
    ├── clean_example.py            ← Exemplu de script benign (test)
    └── malware_example.py          ← Exemplu cu pattern-uri malware (test)
```

---

## 🔹 `main.py` — Punct de Intrare

### Ce face:
Acesta este fișierul pe care îl rulezi direct (`python main.py <target>`). Parsează argumentele din linia de comandă, determină dacă targetul este un fișier sau director, lansează scanarea și afișează rezultatele.

### Bucăți de cod:

#### Import-uri și configurare PATH
```python
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
```
Adaugă directorul curent în `sys.path` pentru ca Python să găsească modulele locale (`scanner`, `report`, `rules`) indiferent de unde rulezi scriptul.

#### Forțare UTF-8 pe Windows
```python
if sys.stdout.encoding != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8")
```
Pe Windows, consola poate folosi alte codificări (ex: `cp1252`). Acest cod forțează UTF-8 ca să nu crape la emoji-uri și caractere speciale românești.

#### `main()`
- Creează un parser `argparse` cu 2 argumente:
  - `target` (obligatoriu) — calea către fișier sau director
  - `--no-color` (opțional) — dezactivează culorile ANSI
- Verifică dacă targetul există pe disc
- Dacă e fișier → apelează `scan_file()` + `print_file_report()`
- Dacă e director → apelează `scan_directory()` + afișează raportul pentru fiecare fișier + `print_summary()`

#### Bloc `if __name__ == "__main__":`
Asigură că `main()` se execută doar când rulezi direct fișierul, nu când îl importezi din alt modul.

---

## 🔹 `scanner.py` — Motorul de Scanare

### Ce face:
Orchestrează aplicarea tuturor regulilor de detecție asupra fișierelor. Citește conținutul unui fișier, aplică fiecare regulă pe rând și colectează rezultatele. Calculează scorul total și emite un verdict.

### Clase:

#### `ScanResult` (dataclass)
Stochează rezultatul complet al scanării unui fișier.

| Câmp | Tip | Rol |
|------|-----|-----|
| `file_path` | `str` | Calea către fișierul scanat |
| `rule_results` | `List[RuleResult]` | Lista rezultatelor, câte una per regulă |
| `error` | `str` | Mesaj de eroare dacă fișierul nu a putut fi citit |

**Proprietăți calculate:**

- **`total_score`** — Însumează scorurile tuturor regulilor aplicate. Scorul este un număr întreg care crește cu fiecare descoperire.
- **`total_findings`** — Numără câte descoperiri (findings) au fost raportate în total de toate regulile.
- **`verdict`** — Clasifică fișierul pe baza scorului total:
  - `0–19` → `CURAT` (script benign, fără indicii de malware)
  - `20–49` → `SUSPECT` (are elemente care merită investigate)
  - `50–99` → `PERICULOS` (indicii puternice de comportament malițios)
  - `100+` → `MALWARE` (aproape sigur cod malițios)

### Funcții:

#### `scan_file(file_path: str) -> ScanResult`
1. Creează un obiect `ScanResult` gol
2. Deschide fișierul și îi citește conținutul ca text (encoding UTF-8, ignoră erorile de decodare)
3. Dacă fișierul nu poate fi citit (permisiuni, fișier inexistent) → setează `result.error` și returnează
4. Iterează prin `ALL_RULES` (lista de reguli importată din `rules/__init__.py`)
5. Pentru fiecare regulă, apelează `rule.analyze(content)` și adaugă rezultatul în `rule_results`

#### `scan_directory(dir_path: str, extensions: tuple) -> List[ScanResult]`
1. Dacă nu se specifică extensii, folosește implicit: `.py`, `.js`, `.bat`, `.sh`, `.ps1`, `.vbs`, `.rb`, `.pl`
2. Parcurge recursiv directorul cu `os.walk()`
3. Ignoră directoarele ascunse (care încep cu `.`) și `__pycache__`
4. Pentru fiecare fișier cu extensia potrivită, apelează `scan_file()` și colectează rezultatele

---

## 🔹 `report.py` — Generarea Raportului

### Ce face:
Afișează rezultatele scanării în terminal, formatate cu culori ANSI. Fiecare descoperire are un nivel de severitate vizual (culori diferite) și un verdict final cu fundal colorat.

### Clasa `Colors`
Definește constante cu secvențe escape ANSI pentru culori de text și fundal:
- `RESET` — resetează formatarea la default
- `BOLD`, `DIM` — text îngroșat / estompat
- `RED`, `GREEN`, `YELLOW`, `BLUE`, `MAGENTA`, `CYAN`, `WHITE` — culori text
- `BG_RED`, `BG_GREEN`, `BG_YELLOW` — culori fundal

**Metoda `disable()`** — Iterează prin toate atributele cu litere mari ale clasei și le setează pe string gol (`""`). Efectul: textul va fi afișat fără coduri ANSI, util când redirecționezi output-ul într-un fișier.

### Dicționare de mapare

- **`SEVERITY_COLORS`** — Mapează fiecare nivel `Severity` la o culoare ANSI (LOW→albastru, MEDIUM→galben, HIGH→roșu, CRITICAL→roșu bold)
- **`SEVERITY_LABELS`** — Mapează fiecare nivel la un label aliniat pe 8 caractere (pentru afișare tabulară)
- **`VERDICT_STYLES`** — Mapează fiecare verdict la o combinație de culoare de fundal + text alb bold

### Funcții:

#### `print_header()`
Afișează banner-ul programului cu o linie de `═`, titlul "ANTI-MALWARE" cu emoji, și încă o linie de `═`.

#### `print_separator()`
Afișează o linie orizontală de `─` (65 de caractere), în culoare DIM.

#### `print_file_report(scan_result: ScanResult)`
1. Afișează header-ul fișierului (calea sa)
2. Dacă există eroare la citire → afișează eroarea și se oprește
3. Iterează prin `rule_results`:
   - Sare peste regulile fără descoperiri
   - Afișează numele și descrierea regulii
   - Pentru fiecare finding: afișează numărul liniei, nivelul de severitate (colorat), descrierea, și textul potrivit
   - Afișează scorul regulii
4. Dacă nu s-a găsit nimic → afișează "✅ Nicio problemă detectată"
5. La final afișează scorul total, numărul de descoperiri și verdictul (cu fundal colorat)

#### `print_summary(results: List[ScanResult])`
Afișează un rezumat global când s-au scanat mai multe fișiere:
- Tabel cu fiecare fișier, verdictul și scorul
- Total fișiere scanate, total descoperiri, scor cumulativ
- Se apelează doar dacă sunt 2+ fișiere

---

## 🔹 `rules/__init__.py` — Registrul de Reguli

### Ce face:
Importă toate cele 5 reguli de detecție și le instanțiază într-o listă `ALL_RULES`. Aceasta este lista pe care `scanner.py` o parcurge la scanare.

### `ALL_RULES`
```python
ALL_RULES = [
    SuspiciousImportsRule(),
    ObfuscationRule(),
    NetworkIndicatorsRule(),
    PersistenceRule(),
    DangerousFunctionsRule(),
]
```
Ordinea contează doar pentru afișare (descoperirile se afișează în ordinea în care apar regulile în listă).

---

## 🔹 `rules/base_rule.py` — Fundația Sistemului de Reguli

### Ce face:
Definește clasele de bază pe care le moștenesc toate regulile. Este „scheletul" sistemului — definește conceptele de severitate, descoperire (finding), rezultat al regulii, și interfața abstractă.

### `Severity` (Enum)
4 niveluri de gravitate cu valori numerice:

| Nivel | Valoare | Semnificație |
|-------|---------|-------------|
| `LOW` | 1 | Informativ — probabil inofensiv |
| `MEDIUM` | 2 | Suspect — merită investigat |
| `HIGH` | 3 | Periculos — indiciu puternic |
| `CRITICAL` | 4 | Critic — aproape sigur malware |

### `SEVERITY_SCORES` (dict)
Asociază fiecare nivel cu un punctaj numeric:
- LOW = 5 puncte
- MEDIUM = 10 puncte
- HIGH = 20 puncte
- CRITICAL = 35 puncte

Aceste scoruri se adună pentru a produce scorul total al unui fișier.

### `Finding` (dataclass)
Reprezintă o singură descoperire (un lucru suspect detectat de o regulă):

| Câmp | Tip | Rol |
|------|-----|-----|
| `line_number` | `int` | Numărul liniei unde s-a găsit (1-indexed), sau 0 |
| `description` | `str` | Descriere scurtă a problemei |
| `severity` | `Severity` | Nivelul de gravitate |
| `matched_text` | `str` | Fragmentul exact de cod care a declanșat regula |

### `RuleResult` (dataclass)
Rezultatul aplicării unei reguli:

| Câmp | Tip | Rol |
|------|-----|-----|
| `rule_name` | `str` | Numele regulii (ex: "Importuri Suspecte") |
| `description` | `str` | Ce verifică regula |
| `findings` | `List[Finding]` | Lista de descoperiri |

**Proprietatea `score`** — Calculează scorul total al regulii prin însumarea punctajelor tuturor findings-urilor.

### `BaseRule` (clasă abstractă)
Interfață pe care toate regulile concrete trebuie să o implementeze:

- **`name`** (property abstractă) — returnează numele regulii
- **`description`** (property abstractă) — returnează descrierea
- **`analyze(content: str) -> RuleResult`** (metodă abstractă) — primește conținutul unui fișier ca string, îl analizează, și returnează un `RuleResult`
- **`_create_result()`** (metodă utilitar) — creează un `RuleResult` gol cu numele și descrierea regulii pre-completate

---

## 🔹 `rules/suspicious_imports.py` — Regulă: Importuri Suspecte

### Ce face:
Scanează fișierul linie cu linie și caută instrucțiuni `import` sau `from ... import` care referențiază module frecvent folosite de malware.

### `SUSPECT_MODULES` (dict)
Dicționar care mapează numele unui modul Python la un tuple `(severitate, explicație)`:

| Modul | Severitate | De ce e suspect |
|-------|-----------|----------------|
| `subprocess` | HIGH | Permite execuția de comenzi sistem |
| `os` | MEDIUM | Acces la funcții ale OS-ului |
| `shutil` | MEDIUM | Copiere/mutare/ștergere fișiere |
| `socket` | HIGH | Comunicare în rețea la nivel scăzut |
| `http.client` | MEDIUM | Cereri HTTP |
| `urllib` | MEDIUM | Descărcare fișiere |
| `requests` | MEDIUM | Cereri HTTP (bibliotecă externă) |
| `ftplib` | HIGH | Transfer FTP |
| `smtplib` | HIGH | Trimitere email (exfiltrare date) |
| `ctypes` | HIGH | Acces direct la funcții C / memorie |
| `winreg` | HIGH | Modificare registry Windows |
| `mmap` | HIGH | Mapare memorie (injecție de cod) |
| `Crypto` | HIGH | Criptografie (posibil ransomware) |
| `cryptography` | MEDIUM | Criptare/decriptare |
| `importlib` | MEDIUM | Import dinamic de module |
| `marshal` | HIGH | Serializare bytecode Python |
| `pickle` | HIGH | Deserializare nesigură |

### `analyze(content)`
1. Compilează un regex care detectează linii `import X` sau `from X import ...`
2. Iterează linie cu linie prin conținut
3. Pentru fiecare linie care match-uiește pattern-ul de import:
   - Extrage numele modulului importat
   - Verifică dacă modulul (sau rădăcina lui, ex: `Crypto.Cipher` → `Crypto`) apare în dicționar
   - Dacă da → creează un `Finding` cu severitatea și explicația corespunzătoare

---

## 🔹 `rules/obfuscation.py` — Regulă: Detectare Obfuscare

### Ce face:
Caută tehnici prin care malware-ul ascunde string-uri și cod pentru a evita detecția.

### `analyze(content)` — 6 verificări:

#### 1. String-uri Base64 lungi
**Regex:** Caută string-uri între ghilimele care conțin doar caractere Base64 valide (`A-Z`, `a-z`, `0-9`, `+`, `/`), cu posibil `=` la final, de minim 40 de caractere.
**Severitate:** HIGH

#### 2. Secvențe de escape hexazecimale
**Regex:** Caută pattern-uri `\x41\x42\x43...` cu minim 4 secvențe consecutive.
**Severitate:** HIGH dacă sunt ≥8 bytes, altfel MEDIUM

#### 3. Lanțuri de chr()
**Regex:** Caută pattern-uri `chr(72)+chr(101)+chr(108)...` cu minim 3 apeluri chr() înlănțuite.
**Severitate:** MEDIUM

#### 4. Apel `base64.b64decode`
**Regex:** Detectează apeluri la `base64.b64decode()`.
**Severitate:** MEDIUM

#### 5. Apel `bytes.fromhex()`
**Regex:** Detectează conversia din string hex la bytes.
**Severitate:** MEDIUM

#### 6. Decodare ROT13
**Regex:** Detectează `.decode('rot13')` sau `.decode('rot_13')`.
**Severitate:** MEDIUM

---

## 🔹 `rules/network_indicators.py` — Regulă: Indicatori de Rețea

### Ce face:
Caută semne că codul comunică cu servere externe (C2 — Command & Control), prin adrese IP hardcodate, URL-uri, domenii suspecte sau porturi asociate cu backdoors.

### `SUSPICIOUS_PORTS` (set)
Porturi frecvent folosite de malware: `4444`, `5555`, `1337`, `31337`, `8080`, `9090`, `6666`, `6667`, `12345`, `54321`, `65535`.

### `analyze(content)` — 4 verificări per linie (ignoră linii care încep cu `#`):

#### 1. Adrese IP (IPv4) hardcodate
- Regex caută pattern-ul `X.X.X.X` (1-3 cifre per octet)
- Validează că fiecare octet e 0–255
- Ignoră IP-uri locale: `127.0.0.1`, `0.0.0.0`, `255.255.255.255`
- IP-uri private (`192.168.*`, `10.*`) → severitate LOW
- Restul → severitate HIGH

#### 2. URL-uri HTTP/HTTPS
- Regex caută `http://` sau `https://` urmat de text non-whitespace
- Severitate: MEDIUM
- Trunchiază URL-ul la 80 caractere

#### 3. Porturi suspecte
- Regex caută numere de 2-5 cifre urmate de `)` (pattern tipic în apeluri de funcții)
- Verifică dacă portul este în `SUSPICIOUS_PORTS`
- Severitate: HIGH

#### 4. Domenii suspecte
- Regex caută domenii între ghilimele cu TLD-uri asociate malware-ului: `.onion`, `.bit`, `.tk`, `.ml`, `.ga`, `.cf`, `.top`, `.xyz`, `.buzz`, `.pw`
- Severitate: HIGH

---

## 🔹 `rules/persistence.py` — Regulă: Mecanisme de Persistență

### Ce face:
Caută indicii că malware-ul încearcă să se reinstaleze automat după un restart al sistemului.

### `PATTERNS` (listă de tuple)
14 pattern-uri regex organizate pe categorii:

| Categorie | Ce caută | Severitate |
|-----------|---------|-----------|
| **Windows Registry** | Chei `HKLM\...\Run`, `HKCU\...\Run`, `CurrentVersion\Run` | CRITICAL |
| **Windows Startup** | Directorul `Start Menu\Programs\Startup`, `shell:startup` | HIGH |
| **Windows Task Scheduler** | Comanda `schtasks /create`, referințe la `SchTasks` | HIGH / MEDIUM |
| **Windows Services** | Comanda `sc create` sau `sc config` | HIGH |
| **Linux Cron** | `crontab`, directoarele `/etc/cron.*` | MEDIUM / HIGH |
| **Linux Systemd** | `systemctl enable/start`, fișiere `.service` | HIGH |
| **Shell Profiles** | `.bashrc`, `.bash_profile`, `.profile`, `.zshrc` | MEDIUM |
| **Init Scripts** | Referințe la `init.d/` | HIGH |

### `analyze(content)`
- Ignoră liniile de comentariu (care încep cu `#`)
- Pentru fiecare linie, verifică toate pattern-urile cu `re.IGNORECASE`
- La prima potrivire pe o linie, creează un Finding și trece la linia următoare (`break`)

---

## 🔹 `rules/dangerous_functions.py` — Regulă: Funcții Periculoase

### Ce face:
Detectează apeluri de funcții Python care permit execuția de cod arbitrar, manipularea sistemului de fișiere, deserializare nesigură sau acces la memorie.

### `DANGEROUS_CALLS` (listă de tuple)
16 pattern-uri organizate pe categorii:

| Categorie | Funcții detectate | Severitate |
|-----------|------------------|-----------|
| **Execuție cod Python** | `eval()`, `exec()`, `compile()`, `__import__()`, `getattr()` cu string | CRITICAL / HIGH / MEDIUM |
| **Comenzi sistem** | `os.system()`, `os.popen()`, `subprocess.call/run/Popen/check_output()` | HIGH |
| **Manipulare fișiere** | `os.remove()`, `shutil.rmtree()`, `os.chmod()` | MEDIUM / HIGH |
| **Deserializare** | `pickle.load/loads()`, `marshal.load/loads()`, `yaml.load()` | CRITICAL / HIGH |
| **Memorie / cod nativ** | `ctypes.windll/cdll/CDLL/WinDLL`, `ctypes.cast()` | HIGH |

### `analyze(content)`
- Ignoră liniile de comentariu
- Pentru fiecare linie, verifică **toate** pattern-urile (nu face `break` — o linie poate conține mai multe funcții periculoase)
- Fiecare potrivire generează un Finding separat

---

## 🔹 `samples/clean_example.py` — Script de Test Benign

### Ce face:
Un calculator simplu interactiv cu 4 operații (`+`, `-`, `*`, `/`). Folosit pentru a testa că analizatorul clasifică corect scripturile inofensive ca `CURAT`.

### Funcții:
- **`aduna(a, b)`** — returnează `a + b`
- **`scade(a, b)`** — returnează `a - b`
- **`inmulteste(a, b)`** — returnează `a * b`
- **`imparte(a, b)`** — returnează `a / b` sau `None` dacă `b == 0`
- **`calculator()`** — Loop interactiv: cere input de la utilizator, parsează expresia (format: `numar operator numar`), apelează funcția corespunzătoare, afișează rezultatul. Se oprește la `exit`.

---

## 🔹 `samples/malware_example.py` — Script de Test Malware (Simulat)

### Ce face:
Conține intenționat **toate tipurile de pattern-uri** pe care analizatorul le caută. Este 100% inofensiv — nu execută nimic periculos, doar definește variabile cu valori suspecte. Scopul: testarea regulilor de detecție.

### Secțiuni:

#### Importuri suspecte
Importă `os`, `socket`, `subprocess`, `base64`, `ctypes`, `pickle`, `marshal` — toate module din lista de suspiciuni.

#### Obfuscare
- String Base64 lung (`payload_encoded`) — decodează textul "print("Acesta este un test inofensiv!")"
- Secvență hex (`shellcode_fake`) — de fapt scrie "Hello World"
- Lanț de chr() (`hidden_string`) — construiește string-ul "test"
- `bytes.fromhex()` — convertește "Hello" din hex

#### Funcții periculoase
- `eval("2 + 2")` — evaluează o expresie matematică simplă
- `exec("x = 42")` — execută o atribuire simplă
- `pickle.dumps()` / `pickle.loads()` — serializează/deserializează un dict simplu

#### Indicatori de rețea
- IP-uri publice fictive: `185.143.223.47`, `91.234.56.78`
- URL-uri cu domenii suspecte: `.tk`, `.xyz`
- Domenii `.onion` și `.tk`
- Porturi de backdoor: `4444`, `31337`

#### Persistență
- Cale registry Windows `Run`
- Directorul `Startup`
- Comandă `schtasks /create`
- Referințe `crontab`, `/etc/cron.d/`
- Modificare `~/.bashrc`

#### Funcția `main()`
Doar afișează un mesaj informativ că este un fișier de test.

---

## 🔄 Fluxul Complet de Execuție

```
1. Utilizatorul rulează: python main.py samples/malware_example.py

2. main.py:
   ├── Parsează argumentele (argparse)
   ├── Verifică că fișierul există
   ├── Afișează header-ul (print_header)
   └── Apelează scan_file("samples/malware_example.py")

3. scanner.py → scan_file():
   ├── Citește conținutul fișierului
   └── Pentru fiecare regulă din ALL_RULES:
       ├── SuspiciousImportsRule.analyze(content) → RuleResult
       ├── ObfuscationRule.analyze(content) → RuleResult
       ├── NetworkIndicatorsRule.analyze(content) → RuleResult
       ├── PersistenceRule.analyze(content) → RuleResult
       └── DangerousFunctionsRule.analyze(content) → RuleResult

4. Fiecare regulă:
   ├── Iterează linie cu linie prin conținut
   ├── Aplică regex-urile specifice
   └── Creează Finding pentru fiecare potrivire

5. report.py → print_file_report():
   ├── Afișează descoperirile grupate per regulă
   ├── Calculează scorul total (suma scorurilor)
   └── Emite verdictul (CURAT / SUSPECT / PERICULOS / MALWARE)
```

---

## 📊 Sistemul de Scoring

| Eveniment | Puncte |
|-----------|--------|
| Finding cu severitate LOW | +5 |
| Finding cu severitate MEDIUM | +10 |
| Finding cu severitate HIGH | +20 |
| Finding cu severitate CRITICAL | +35 |

**Praguri verdict:**

| Scor Total | Verdict | Emoji |
|-----------|---------|-------|
| 0 – 19 | CURAT | ✅ |
| 20 – 49 | SUSPECT | ⚠️ |
| 50 – 99 | PERICULOS | 🔴 |
| 100+ | MALWARE | 🚨 |
