# 🔐 Secure Password Manager
**Syntecxhub Cybersecurity Internship — Week 1, Project 2**

A local password manager that stores credentials securely on disk using AES encryption (via Fernet/PBKDF2).

---

## Features
- **Add** passwords for any website or app
- **Retrieve** saved passwords instantly
- **Delete** entries you no longer need
- **Search** by site name or username
- **List all** saved passwords
- **Change master password** at any time
- All data encrypted with **AES-128** — unreadable without your master password

---

## How It Works
```
Master Password
      ↓
PBKDF2-HMAC-SHA256 (480,000 iterations) → AES Key
      ↓
All passwords stored in vault.enc (encrypted JSON)
      ↓
Only decrypted when correct master password is entered
```

---

## Installation

1. Make sure Python 3.8+ is installed
2. Install dependencies:
```bash
pip install -r requirements.txt
```

---

## Usage
```bash
python password_manager.py
```

**First run** — you'll be asked to create a master password.  
**Next runs** — enter your master password to unlock the vault.

---

## Files
| File | Description |
|------|-------------|
| `password_manager.py` | Main application |
| `vault.enc` | Encrypted password vault (created on first use) |
| `vault.salt` | Salt file for key derivation (created on first use) |
| `requirements.txt` | Python dependencies |

> ⚠️ Never share or delete `vault.salt` — without it you cannot decrypt your vault.

---

## Security Details
- **Encryption**: AES-128-CBC with HMAC-SHA256 authentication via `cryptography` library (Fernet)
- **Key Derivation**: PBKDF2-HMAC-SHA256 with 480,000 iterations
- **Salt**: Random 16-byte salt stored in `vault.salt`
- **Storage**: Encrypted JSON file (`vault.enc`)

---

## Author
**Silwalkg** — Syntecxhub Cybersecurity Internship

## GitHub Repository
Repository name: `Syntecxhub_Password_Manager`
