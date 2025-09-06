# CryptoWipe (Prototype) — Cryptographic Erasure for Files (AES‑256‑GCM) with Signed Certificates

A cross‑platform Python CLI that **demonstrates Cryptographic Erasure (CE)** at the file level:
- Encrypts a target file with **AES‑256‑GCM**.
- **Destroys the ephemeral data‑encryption key (DEK)** by overwriting the temporary key file and deleting it (prototype demonstration).
- Generates a **digitally signed JSON certificate** (authoritative, tamper‑evident).
- Generates a **human‑readable PDF** plus a **detached signature** (`.pdf.sig`) using the same signing key.
- Includes a `verify.py` tool for **third‑party verification** of the JSON signature and optional PDF signature.

> ⚖️ **Important**: This is a *file‑level prototype* to teach the CE concept. It does **not** claim to sanitize whole disks or reclaim historical copies that might exist in OS caches, cloud sync history, shadow copies, or journaling filesystems. For operational sanitization policies, consult your organization’s standards and testing procedures.

---

## Installation

```bash
# 1) Create and activate a virtual environment (recommended)
python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 2) Install dependencies
pip install -r requirements.txt
```

## Usage

### 1) Initialize a signing key pair (ECDSA P‑256)
```bash
python wipe.py init-keys --out-dir keys
```
This writes `keys/signer_private_key.pem` and `keys/signer_public_key.pem`.

### 2) Wipe a file using Cryptographic Erasure
```bash
python wipe.py wipe path/to/secret.txt   --signing-key keys/signer_private_key.pem   --cert-dir certs   --operator "Your Name / Org"
```
What happens:
1. A **random 256‑bit AES key** is generated and (for demonstration) written to a temporary file next to the target (e.g., `secret.txt.erasekey.tmp`).  
2. The file is read and encrypted with **AES‑256‑GCM** using a fresh 96‑bit nonce; the **original file is overwritten** with the resulting bytes (`nonce + ciphertext + tag`).  
3. A **certificate JSON** is created containing metadata and the SHA‑256 hash of the encrypted file. The JSON payload is **digitally signed** with your ECDSA P‑256 key.  
4. A **PDF certificate** is produced and then **detached‑signed**; you get `certificate_….pdf` and `certificate_….pdf.sig`.  
5. The temporary AES key file is **securely overwritten with random data and deleted**. This constitutes the *cryptographic erase* of the plaintext content, because without the key, the ciphertext is computationally infeasible to recover.

### 3) Verify a certificate (third‑party)
```bash
# Verify signed JSON; also recompute the encrypted file hash
python verify.py certificate.json --public-key keys/signer_public_key.pem --encrypted-file path/to/secret.txt

# Optionally also verify the PDF’s detached signature
python verify.py certificate.json --public-key keys/signer_public_key.pem   --pdf certificate.pdf --pdf-sig certificate.pdf.sig
```

## 10‑Day Plan (Quick Reference)
- **Days 1–3:** Read the “Cryptographic Erase” section of NIST SP 800‑88, do a short AES/GCM refresher, and run `test_crypto.py` to ensure your environment works.
- **Days 4–7:** Build and refine `wipe.py` (file encryption, key destruction, certificate JSON+PDF, CLI).
- **Days 8–10:** Test on sample files, use `verify.py` for third‑party validation, write your README/slides, and record your demo.

## Security Notes & Limitations
- **Streaming:** For simplicity, the prototype loads the file into memory. For very large files, update to a streaming AES‑GCM approach.
- **Key Handling:** The ephemeral AES key is intentionally persisted to a temp file and then *secure‑deleted* to demonstrate CE. In production, consider *keeping the DEK only in memory* (or storing it in an HSM) and destroying it without ever persisting.  
- **Filesystem/Journaling/Backups:** This demo overwrites the target file’s *current* content. Prior copies (e.g., filesystem journals, shadow copies, backups, cloud sync history) are **out of scope** for this prototype.
- **Signature Algorithm:** Uses **ECDSA P‑256 / SHA‑256** (FIPS 186‑5). Keep your private key secure (e.g., file permissions, hardware tokens for production).

## Files
- `wipe.py` – main CLI (init keys, wipe file, issue certificates and signatures)
- `verify.py` – verification CLI for JSON (and optional PDF detached signature)
- `test_crypto.py` – basic “Hello Crypto” example
- `requirements.txt` – dependencies

## License
MIT (prototype). See header in files.
