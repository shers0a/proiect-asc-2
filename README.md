# 🛡️ Anti-Malware — Analizator Static de Cod

## Descriere

Program Python care analizează static fișiere sursă pentru a detecta pattern-uri asociate cu malware. Scanează codul și caută:

- **Importuri suspecte** — module frecvent folosite de malware (`subprocess`, `socket`, `ctypes`, `pickle`)
- **Tehnici de obfuscare** — string-uri Base64, secvențe hexazecimale, lanțuri `chr()`
- **Indicatori de rețea** — adrese IP hardcodate, URL-uri, domenii suspecte, porturi de backdoor
- **Mecanisme de persistență** — chei de registry, startup folder, cron jobs, servicii
- **Funcții periculoase** — `eval()`, `exec()`, `os.system()`, `pickle.loads()`

Rezultatul: un **raport de risc** cu scor, detalii per regulă, și verdict final.

## Structura Proiectului

```
anti_malware/
├── main.py                         # Punct de intrare (CLI)
├── scanner.py                      # Orchestrare scanare
├── report.py                       # Generare raport colorat
├── rules/
│   ├── __init__.py                 # Exportă toate regulile
│   ├── base_rule.py                # Clasă abstractă + Finding
│   ├── suspicious_imports.py       # Regulă: importuri suspecte
│   ├── obfuscation.py              # Regulă: detectare obfuscare
│   ├── network_indicators.py       # Regulă: indicatori rețea
│   ├── persistence.py              # Regulă: mecanisme persistență
│   └── dangerous_functions.py      # Regulă: funcții periculoase
├── samples/
│   ├── clean_example.py            # Exemplu fișier curat
│   └── malware_example.py          # Exemplu fișier suspect (inofensiv!)
└── README.md                       # Această documentație
```

## Utilizare

### Scanare fișier individual
```bash
python main.py samples/malware_example.py
```

### Scanare director
```bash
python main.py samples/
```

### Fără culori (pentru redirect în fișier)
```bash
python main.py samples/malware_example.py --no-color > raport.txt
```

## Cum funcționează

### 1. Regulile de detecție
Fiecare regulă moștenește clasa `BaseRule` și implementează metoda `analyze()`.
Aceasta primește conținutul unui fișier și returnează o listă de **findings** (descoperiri).

### 2. Niveluri de severitate
| Nivel    | Puncte | Semnificație                      |
|----------|--------|-----------------------------------|
| LOW      | 5      | Informativ — probabil inofensiv   |
| MEDIUM   | 10     | Suspect — merită investigat       |
| HIGH     | 20     | Periculos — indiciu puternic      |
| CRITICAL | 35     | Aproape sigur malware             |

### 3. Verdictul final
| Scor     | Verdict     | Descriere                              |
|----------|-------------|----------------------------------------|
| 0 – 19   | ✅ CURAT    | Fișierul pare inofensiv                |
| 20 – 49  | ⚠️ SUSPECT  | Conține elemente suspecte              |
| 50 – 99  | 🔴 PERICULOS| Indicii puternice de malware           |
| 100+     | 🚨 MALWARE  | Foarte probabil cod malițios           |

## Cerințe

- **Python 3.7+** (fără dependențe externe)
- Toate modulele folosite fac parte din biblioteca standard Python

## Notă importantă

⚠️ Fișierele din `samples/` sunt **complet inofensive**. `malware_example.py` conține doar string-uri și pattern-uri care simulează tehnici de malware, fără a executa nimic periculos.
