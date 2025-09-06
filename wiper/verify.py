#!/usr/bin/env python3
# Verify JSON certificate signatures (and optional PDF detached signature)
import argparse, json, base64, hashlib, os, sys
import glob
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

def sha256_hex(b: bytes) -> str:
    import hashlib
    return hashlib.sha256(b).hexdigest()

def load_public_key(path: str):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_public_key(data)

def verify_json(cert_json_path: str, public_key_path: str, encrypted_file_path: str | None):
    with open(cert_json_path, "r", encoding="utf-8") as f:
        cert = json.load(f)

    sig_b64u = cert.get("signature_b64u")
    if not sig_b64u:
        print("[!] JSON has no 'signature_b64u'", file=sys.stderr)
        return False

    # Recreate payload by removing the signature and the embedded public key (not part of the signed payload)
    payload = dict(cert)
    payload.pop("signature_b64u", None)
    payload.pop("public_key_pem", None)
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",",":")).encode("utf-8")

    pub = load_public_key(public_key_path)
    try:
        pub.verify(base64.urlsafe_b64decode(sig_b64u), payload_bytes, ec.ECDSA(hashes.SHA256()))
        sig_ok = True
    except InvalidSignature:
        sig_ok = False

    hash_ok = None
    if encrypted_file_path:
        with open(encrypted_file_path, "rb") as f:
            enc_bytes = f.read()
        calc = sha256_hex(enc_bytes)
        expected = payload.get("encrypted_file_sha256")
        hash_ok = (calc == expected)

    return sig_ok, hash_ok

def verify_pdf(pdf_path: str, sig_path: str, public_key_path: str):
    with open(sig_path, "r", encoding="utf-8") as f:
        sig_b64u = f.read().strip()
    with open(pdf_path, "rb") as f:
        pdf_bytes = f.read()
    pub = load_public_key(public_key_path)
    try:
        pub.verify(base64.urlsafe_b64decode(sig_b64u), pdf_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False

def main():
    ap = argparse.ArgumentParser(description="Verify CryptoWipe certificates (JSON and optional PDF detached signature)")
    ap.add_argument("certificate_json", help="Path (supports wildcards) to JSON certificate")
    ap.add_argument("--public-key", required=True, help="Path to signer_public_key.pem")
    ap.add_argument("--encrypted-file", help="Path (supports wildcards) to the encrypted file (to recompute and compare SHA-256)")
    ap.add_argument("--pdf", help="Path (supports wildcards) to the PDF certificate to verify (detached signature)")
    ap.add_argument("--pdf-sig", help="Path (supports wildcards) to the .pdf.sig file")
    args = ap.parse_args()

    def expand_one(p):
        if not p:
            return None
        m = sorted(glob.glob(p))
        if not m:
            raise FileNotFoundError(f"No files matched: {p}")
        return m[-1]  # pick the last/newest match

    cert_json = expand_one(args.certificate_json)
    enc_file = expand_one(args.encrypted_file)
    pdf_path = expand_one(args.pdf)
    pdf_sig_path = expand_one(args.pdf_sig)

    sig_ok, hash_ok = verify_json(cert_json, args.public_key, enc_file)
    print(f"JSON signature valid? {bool(sig_ok)}")
    if hash_ok is not None:
        print(f"Encrypted file hash matches certificate? {bool(hash_ok)}")

    if pdf_path and pdf_sig_path:
        pdf_ok = verify_pdf(pdf_path, pdf_sig_path, args.public_key)
        print(f"PDF detached signature valid? {bool(pdf_ok)}")

