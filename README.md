# 🔒 Password Strength Analyzer

A CLI utility for assessing password strength based on entropy and checking against a database of common leaks.

![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Code Style](https://img.shields.io/badge/code%20style-black-black.svg)

## 📸 Demo
### Weak Password
![Weak](assets/weak.png)

### Moderate Password
![Moderate](assets/moderate.png)

### Strong Password
![Strong](assets/strong.png)

## 🚀 Features

- **Entropy Analysis**: Calculates bit complexity of the password.
- **Leak Check**: Compares password hash against a database of popular weak passwords.
- **Beautiful UI**: Colorful output and progress bars powered by the `rich` library.
- **Security**: Passwords are not stored; only their SHA1 hashes are compared.

## 🛠 Installation

1. Clone the repository:
```bash
git clone https://github.com/YOUR_USERNAME/pwd-analyzer.git
cd pwd-analyzer
```