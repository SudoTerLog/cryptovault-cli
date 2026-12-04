# CryptoVault CLI

A lightweight command-line utility written in Python for secure symmetric file encryption, decryption, and SHA-256 integrity verification.

## Features
* **Strong Encryption:** Uses `Fernet` (AES-128 in CBC mode with PKCS7 padding and HMAC-SHA256 authentication).
* **Key Derivation:** Derives cryptographic keys from user passwords using `PBKDF2HMAC` (SHA-256, 480,000 iterations) with a unique 16-byte random salt per file.
* **File Integrity:** Calculates streaming SHA-256 checksums in 4KB chunks for memory efficiency.
* **Safe CLI Input:** Uses `getpass` to prevent password input from showing in the terminal.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

**Encrypt a file:**
```bash
python cryptovault.py encrypt document.txt
```

**Decrypt a file:**
```bash
python cryptovault.py decrypt document.txt.enc
```

**Calculate SHA-256 hash:**
```bash
python cryptovault.py hash document.txt
```
