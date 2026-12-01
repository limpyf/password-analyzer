# 🔒 Password Strength Analyzer

A CLI utility that estimates password strength and checks the password against known leaks
([Have I Been Pwned](https://haveibeenpwned.com/Passwords) and a local list of the 10,000 most common passwords).

![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)
![Code Style](https://img.shields.io/badge/code%20style-black-black.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## 📸 Demo

### Compromised password
![Compromised](assets/compromised.svg)

### Weak password
![Weak](assets/weak.svg)

### Moderate password
![Moderate](assets/moderate.svg)

### Strong password
![Strong](assets/strong.svg)

## 🚀 Features

- **Leak check via Have I Been Pwned** (k-anonymity: the password never leaves your computer) with the number of breaches it was seen in.
- **Offline leak check** against the 10,000 most common passwords (`data/common-passwords.txt`).
- **Pattern detection**: common words and passwords (also with substitutions like `P@ssw0rd`), repeated characters (`aaaa`), sequences (`abc`, `123`, `qwerty`), a year at the end (`1999`, `2024`).
- **Entropy estimate** that accounts for these patterns, next to the naive one.
- **Verdicts**: `WEAK`, `MODERATE`, `STRONG`, and `COMPROMISED` for leaked passwords — never use those.
- Hidden password input (`getpass`); the password is never passed as a command-line argument.
- Colorful output powered by `rich`; unit tests with `pytest`.

## 🛠 Installation

Requires Python 3.8+.

```bash
git clone https://github.com/limpyf/password-analyzer.git
cd password-analyzer
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## ▶️ Usage

```bash
python main.py            # check with Have I Been Pwned + local list
python main.py --offline  # no network requests, local list only
```

The password is typed at a hidden prompt. There is intentionally no `-p/--password` option:
a password given as an argument is saved in the shell history (bash, PowerShell) and is visible
to other users and processes in the process list.

### Example output

```
Enter password (hidden):
╭────────────────────────────── Analysis Result ───────────────────────────────╮
│ Verdict: COMPROMISED - never use this password                               │
│                                                                              │
│ CRITICAL: found in 585,195 breaches (Have I Been Pwned)                      │
│ Length is acceptable, but 12+ characters are better                          │
│ Based on a common password or word                                           │
│ Low entropy: 27.43 bits                                                      │
│                                                                              │
│ Entropy: 27.43 bits (naive estimate: 65.7 bits)                              │
╰──────────────────────────────────────────────────────────────────────────────╯
```

(`Password1!` — the naive formula calls it 65.7 bits, but it is a common word plus two characters.)

If the network is unavailable, the program does not fail: it prints
`Online leak check skipped (network unavailable)` and continues with the local checks.

## 🔐 How the leak check works (k-anonymity)

1. The program computes the SHA-1 hash of the password locally, e.g.
   `Password1!` → `32CA9FC1A0F5B6330E3F4C8C1BBECDE9BEDB9573`.
2. Only the **first 5 characters** of the hash (`32CA9`) are sent to
   `https://api.pwnedpasswords.com/range/32CA9`.
3. The server returns all hash suffixes that start with this prefix (hundreds of them),
   each with the number of times it was seen in breaches.
4. The program looks for the remaining 35 characters of the hash in that list **on your computer**.

So the server receives only a 5-character prefix that is shared by hundreds of different
passwords. Neither the password nor its full hash is sent anywhere. The request also uses the
`Add-Padding` header, so the size of the response does not reveal anything either.
With `--offline` no request is made at all.

The password is not saved to disk or logged; it exists only in the memory of the running process.

## ⚠️ Limitations

- **Entropy is a rough estimate.** The naive formula (`length × log2(alphabet size)`) assumes every
  character is random. The adjusted value replaces detected words and patterns with their much smaller
  entropy, but the detection is simple: it does not know names, dates other than years at the end,
  most non-English words, or many keyboard patterns. For a serious estimate use
  [zxcvbn](https://github.com/dwolfhub/zxcvbn-python).
- Scoring is simple: up to 40 points for length and 10 for each character class
  (lowercase, uppercase, digits, special), minus penalties for detected patterns. The maximum is 80/100.
- A password not found in leaks is not automatically safe — it may still be easy to guess.
- The online check depends on the availability of the Have I Been Pwned API.

## 🧪 Tests

```bash
pytest
```

The tests cover length and character classes (including `-`, `_` and spaces as special characters),
entropy on known values, pattern detection, the `COMPROMISED` verdict, the HIBP check with a mocked
server response, and behaviour without network. Tests never access the internet.

## 📁 Project structure

```
analyzer.py              # analysis logic, returns plain data (no output)
main.py                  # CLI: input and rich output
data/common-passwords.txt
tests/test_analyzer.py
```

## 📄 Credits & License

- Common passwords list: [SecLists](https://github.com/danielmiessler/SecLists)
  (`Passwords/Common-Credentials/10k-most-common.txt`, MIT License).
- Leak data: [Have I Been Pwned — Pwned Passwords](https://haveibeenpwned.com/Passwords).

This project is licensed under the [MIT License](LICENSE).
