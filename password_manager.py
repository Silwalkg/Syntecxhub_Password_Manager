"""
Password Manager - Syntecxhub Cybersecurity Internship
Project 2: Local Password Manager with AES Encryption
"""

import os
import json
import base64
import hashlib
import getpass
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# ──────────────────────────────────────────────
#  ENCRYPTION HELPERS
# ──────────────────────────────────────────────

STORAGE_FILE = "vault.enc"
SALT_FILE     = "vault.salt"


def generate_salt() -> bytes:
    """Generate a random 16-byte salt and save it to disk."""
    salt = os.urandom(16)
    with open(SALT_FILE, "wb") as f:
        f.write(salt)
    return salt


def load_salt() -> bytes:
    """Load existing salt from disk."""
    with open(SALT_FILE, "rb") as f:
        return f.read()


def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte AES key from the master password using PBKDF2-HMAC-SHA256.
    This makes brute-force attacks very slow.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480_000,   # NIST recommended minimum (2023)
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return key


def get_fernet(master_password: str) -> Fernet:
    """Return a Fernet cipher using the master password."""
    if os.path.exists(SALT_FILE):
        salt = load_salt()
    else:
        salt = generate_salt()
    key = derive_key(master_password, salt)
    return Fernet(key)


# ──────────────────────────────────────────────
#  VAULT READ / WRITE
# ──────────────────────────────────────────────

def load_vault(fernet: Fernet) -> dict:
    """Decrypt and load the password vault from disk."""
    if not os.path.exists(STORAGE_FILE):
        return {}
    with open(STORAGE_FILE, "rb") as f:
        encrypted_data = f.read()
    try:
        decrypted_data = fernet.decrypt(encrypted_data)
        return json.loads(decrypted_data.decode())
    except Exception:
        print("\n  [ERROR] Wrong master password or vault is corrupted.\n")
        return None


def save_vault(fernet: Fernet, vault: dict) -> None:
    """Encrypt and save the password vault to disk."""
    data = json.dumps(vault, indent=2).encode()
    encrypted_data = fernet.encrypt(data)
    with open(STORAGE_FILE, "wb") as f:
        f.write(encrypted_data)


# ──────────────────────────────────────────────
#  PASSWORD OPERATIONS
# ──────────────────────────────────────────────

def check_password_strength(password: str) -> tuple[bool, str]:
    """
    Check password strength. Returns (is_strong_enough, feedback_message).
    Requires at least 8 chars, one uppercase, one lowercase, one digit,
    one special character.
    """
    import re
    issues = []
    if len(password) < 8:
        issues.append("at least 8 characters")
    if not re.search(r"[A-Z]", password):
        issues.append("one uppercase letter")
    if not re.search(r"[a-z]", password):
        issues.append("one lowercase letter")
    if not re.search(r"\d", password):
        issues.append("one digit")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=\[\]\\;'/`~]", password):
        issues.append("one special character (!@#$%^&* etc.)")

    if not issues:
        return True, "Strong"
    elif len(issues) <= 2:
        return False, "Weak — missing: " + ", ".join(issues)
    else:
        return False, "Very weak — missing: " + ", ".join(issues)


def add_password(vault: dict) -> None:
    """Add a new password entry to the vault."""
    print("\n  ── Add New Password ──")
    site     = input("  Website / App name : ").strip()
    username = input("  Username / Email   : ").strip()
    password = getpass.getpass("  Password           : ")

    if not site or not username or not password:
        print("  [!] All fields are required.")
        return

    # Password strength check
    is_strong, feedback = check_password_strength(password)
    if not is_strong:
        print(f"  [!] Password strength: {feedback}")
        proceed = input("  Save anyway? (y/n): ").strip().lower()
        if proceed != "y":
            print("  Cancelled.")
            return

    if site in vault:
        overwrite = input(f"  Entry for '{site}' already exists. Overwrite? (y/n): ").lower()
        if overwrite != "y":
            print("  Cancelled.")
            return

    vault[site] = {"username": username, "password": password}
    print(f"  [✓] Password for '{site}' saved successfully.")


def retrieve_password(vault: dict) -> None:
    """Retrieve and display a password entry."""
    print("\n  ── Retrieve Password ──")
    site = input("  Website / App name : ").strip()

    if site in vault:
        entry = vault[site]
        print(f"\n  Site     : {site}")
        print(f"  Username : {entry['username']}")
        reveal = input("  Reveal password? (y/N): ").strip().lower()
        if reveal == "y":
            print(f"  Password : {entry['password']}")
        else:
            print("  Password : ********")
    else:
        print(f"  [!] No entry found for '{site}'.")


def delete_password(vault: dict) -> None:
    """Delete a password entry from the vault."""
    print("\n  ── Delete Password ──")
    site = input("  Website / App name : ").strip()

    if site in vault:
        confirm = input(f"  Are you sure you want to delete '{site}'? (y/n): ").lower()
        if confirm == "y":
            del vault[site]
            print(f"  [✓] Entry for '{site}' deleted.")
        else:
            print("  Cancelled.")
    else:
        print(f"  [!] No entry found for '{site}'.")


def search_passwords(vault: dict) -> None:
    """Search password entries by keyword."""
    print("\n  ── Search Passwords ──")
    keyword = input("  Enter search keyword : ").strip().lower()

    results = {site: entry for site, entry in vault.items()
               if keyword in site.lower() or keyword in entry["username"].lower()}

    if results:
        print(f"\n  Found {len(results)} result(s):\n")
        reveal = input("  Reveal passwords? (y/N): ").strip().lower()
        for site, entry in results.items():
            print(f"  Site     : {site}")
            print(f"  Username : {entry['username']}")
            if reveal == "y":
                print(f"  Password : {entry['password']}")
            else:
                print(f"  Password : ********")
            print("  " + "─" * 30)
    else:
        print(f"  [!] No entries found matching '{keyword}'.")


def list_all_passwords(vault: dict) -> None:
    """List all saved password entries."""
    print("\n  ── All Saved Passwords ──")
    if not vault:
        print("  Vault is empty.")
        return

    print(f"\n  Total entries: {len(vault)}\n")
    reveal = input("  Reveal passwords? (y/N): ").strip().lower()
    for i, (site, entry) in enumerate(vault.items(), 1):
        print(f"  [{i}] {site}")
        print(f"       Username : {entry['username']}")
        if reveal == "y":
            print(f"       Password : {entry['password']}")
        else:
            print(f"       Password : ********")
        print()


def change_master_password(fernet: Fernet, vault: dict) -> Fernet:
    """Change the master password and re-encrypt the vault."""
    print("\n  ── Change Master Password ──")
    new_password  = getpass.getpass("  New master password    : ")
    confirm_password = getpass.getpass("  Confirm new password   : ")

    if new_password != confirm_password:
        print("  [!] Passwords do not match. Cancelled.")
        return fernet

    # Generate new salt and re-derive key
    salt    = generate_salt()
    new_key = derive_key(new_password, salt)
    new_fernet = Fernet(new_key)

    save_vault(new_fernet, vault)
    print("  [✓] Master password changed successfully.")
    return new_fernet


# ──────────────────────────────────────────────
#  SETUP (first-time use)
# ──────────────────────────────────────────────

def setup_vault() -> str:
    """First-time setup: create a new vault with a master password."""
    print("\n  No vault found. Let's create one.")
    print("  ─────────────────────────────────────")
    while True:
        password = getpass.getpass("  Create master password : ")
        confirm  = getpass.getpass("  Confirm master password: ")
        if password == confirm:
            if len(password) < 8:
                print("  [!] Password must be at least 8 characters.")
                continue
            print("  [✓] Vault created successfully.")
            return password
        else:
            print("  [!] Passwords do not match. Try again.")


# ──────────────────────────────────────────────
#  MAIN MENU
# ──────────────────────────────────────────────

def print_banner():
    print("""
  ╔══════════════════════════════════════════╗
  ║       🔐  SECURE PASSWORD MANAGER        ║
  ║         Syntecxhub Internship            ║
  ╚══════════════════════════════════════════╝
    """)


def print_menu():
    print("""
  ┌─────────────────────────────┐
  │  1. Add Password            │
  │  2. Retrieve Password       │
  │  3. Delete Password         │
  │  4. Search Passwords        │
  │  5. List All Passwords      │
  │  6. Change Master Password  │
  │  7. Exit                    │
  └─────────────────────────────┘""")


def main():
    print_banner()

    # First time setup or login
    if not os.path.exists(STORAGE_FILE):
        master_password = setup_vault()
    else:
        master_password = getpass.getpass("  Enter master password : ")

    # Build Fernet cipher and load vault
    fernet = get_fernet(master_password)
    vault  = load_vault(fernet)

    if vault is None:
        # Wrong password
        input("\n  Press Enter to exit...")
        return

    print(f"\n  [✓] Vault unlocked. {len(vault)} entries loaded.")

    # Main loop
    while True:
        print_menu()
        choice = input("\n  Choose an option (1-7): ").strip()

        if choice == "1":
            add_password(vault)
            save_vault(fernet, vault)

        elif choice == "2":
            retrieve_password(vault)

        elif choice == "3":
            delete_password(vault)
            save_vault(fernet, vault)

        elif choice == "4":
            search_passwords(vault)

        elif choice == "5":
            list_all_passwords(vault)

        elif choice == "6":
            fernet = change_master_password(fernet, vault)

        elif choice == "7":
            print("\n  Goodbye! Stay secure. 🔒\n")
            break

        else:
            print("  [!] Invalid option. Please choose 1-7.")


if __name__ == "__main__":
    main()
