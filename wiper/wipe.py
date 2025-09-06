#!/usr/bin/env python3
# MIT License (prototype). Use at your own risk.
# CryptoWipe — File‑level Cryptographic Erasure demo with signed certificates.
# - AES‑256‑GCM encryption of target file
# - Ephemeral DEK persisted to temp file then securely overwritten and deleted
# - Signed JSON certificate and PDF certificate (+ detached signature)
#
# Dependencies:
#   pip install cryptography fpdf2
#
# Usage:
#   python wipe.py init-keys --out-dir keys
#   python wipe.py wipe <path> --signing-key keys/signer_private_key.pem --cert-dir certs --operator "Officer X"
#
import argparse, os, sys, json, base64, hashlib, getpass, pathlib, datetime, stat, textwrap, io

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

from fpdf import FPDF

IS_WINDOWS = os.name == "nt"

def now_iso():
    # include timezone offset
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def ensure_dir(p: str):
    pathlib.Path(p).mkdir(parents=True, exist_ok=True)

# ---------- Signing keys (ECDSA P-256) ----------
def init_keys(out_dir: str):
    ensure_dir(out_dir)
    priv_path = os.path.join(out_dir, "signer_private_key.pem")
    pub_path  = os.path.join(out_dir, "signer_public_key.pem")

    if os.path.exists(priv_path) or os.path.exists(pub_path):
        print(f"[!] Refusing to overwrite existing keys in {out_dir}. Remove them or choose another --out-dir.", file=sys.stderr)
        sys.exit(1)

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    # Serialize keys
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),  # prototype; use passphrase/HSM for production
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(priv_path, "wb") as f:
        f.write(priv_pem)
    with open(pub_path, "wb") as f:
        f.write(pub_pem)

    # Restrict permissions on POSIX
    if not IS_WINDOWS:
        os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(pub_path,  stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)

    print(f"[+] Wrote {priv_path} and {pub_path}")

def load_private_key(path: str):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=None)

def pubkey_fingerprint_hex(public_key) -> str:
    # sha256 of SubjectPublicKeyInfo DER
    der = public_key.public_bytes(encoding=serialization.Encoding.DER,
                                  format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return sha256_hex(der)

def sign_bytes(private_key, payload: bytes) -> str:
    sig = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return base64.urlsafe_b64encode(sig).decode("ascii")

def verify_signature(public_key, payload: bytes, sig_b64u: str) -> bool:
    try:
        public_key.verify(base64.urlsafe_b64decode(sig_b64u), payload, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False

# ---------- Secure delete ----------
def secure_delete(path: str):
    """Overwrite file with random data (2 passes), fsync, then unlink. Prototype only."""
    if not os.path.exists(path):
        return
    try:
        size = os.path.getsize(path)
        with open(path, "r+b", buffering=0) as f:
            for _ in range(2):
                f.seek(0)
                remaining = size
                chunk = 1024 * 1024
                while remaining > 0:
                    n = min(chunk, remaining)
                    f.write(os.urandom(n))
                    remaining -= n
                f.flush()
                os.fsync(f.fileno())
        # On Windows, remove read-only flag if any
        if IS_WINDOWS:
            os.chmod(path, stat.S_IWRITE)
        os.remove(path)
    except Exception as e:
        print(f"[!] Secure delete failed for {path}: {e}", file=sys.stderr)
        raise

# ---------- Crypto Erase (encrypt & destroy key) ----------
def encrypt_and_overwrite(target_path: str):
    """Encrypts file with AES-256-GCM; returns (metadata dict, encrypted_bytes)."""
    # Generate AES-256 key (DEK)
    dek = AESGCM.generate_key(bit_length=256)

    # Persist key to temp (for demo) then later secure-delete
    temp_key_path = f"{target_path}.erasekey.tmp"
    with open(temp_key_path, "wb") as f:
        f.write(dek)

    # Read the file
    with open(target_path, "rb") as f:
        plaintext = f.read()

    # Encrypt
    aesgcm = AESGCM(dek)
    nonce = os.urandom(12)  # 96-bit nonce (SP 800-38D)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)  # ciphertext || tag

    # Overwrite original file with nonce + ciphertext
    payload = nonce + ciphertext
    with open(target_path, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())

    meta = {
        "original_size_bytes": len(plaintext),
        "encrypted_size_bytes": len(payload),
        "nonce_hex": nonce.hex(),
        "ciphertext_sha256": sha256_hex(payload),
        "temp_key_path": temp_key_path,
    }
    return meta

# ---------- Certificate generation ----------
def certificate_payload_dict(target_path: str, enc_meta: dict, operator: str, signing_pub_fpr: str):
    tz = datetime.datetime.now(datetime.timezone.utc).astimezone().tzinfo
    return {
        "schema": "org.example.cryptowipe.cert.v1",
        "issued_at": now_iso(),
        "timezone": str(tz),
        "operator": operator or getpass.getuser(),
        "file": os.path.abspath(target_path),
        "algorithm": "AES-256-GCM (Cryptographic Erase demonstration)",
        "nist_claim": "Implements the CE concept by destroying the only copy of the DEK after encrypting data.",
        "original_size_bytes": enc_meta["original_size_bytes"],
        "encrypted_size_bytes": enc_meta["encrypted_size_bytes"],
        "encrypted_file_sha256": enc_meta["ciphertext_sha256"],
        "signing_algorithm": "ECDSA P-256 with SHA-256",
        "signing_pubkey_fingerprint_sha256": signing_pub_fpr,
        "policy_references": [
            "NIST SP 800-88 (Cryptographic Erase as a Purge method)",
            "FIPS 197 (AES)",
            "NIST SP 800-38D (GCM)",
            "FIPS 186-5 (Digital Signatures: ECDSA)"
        ],
    }

def write_json_certificate(cert_dir: str, payload: dict, signature_b64u: str, public_key_pem: bytes):
    ensure_dir(cert_dir)
    stem = "certificate_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(cert_dir, f"{stem}.json")
    obj = dict(payload)
    obj["signature_b64u"] = signature_b64u
    obj["public_key_pem"] = public_key_pem.decode("ascii")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
    return json_path, stem

def write_pdf_certificate(cert_dir: str, stem: str, payload: dict, signature_b64u: str, pub_fpr: str):
    ensure_dir(cert_dir)
    pdf_path = os.path.join(cert_dir, f"{stem}.pdf")

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_margins(left=15, top=15, right=15)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    avail_w = pdf.w - pdf.l_margin - pdf.r_margin  # fixed printable width

    # Helpers
    def chunks(s: str, n: int):
        if not s:
            return ["-"]
        return [s[i:i+n] for i in range(0, len(s), n)]

    def print_title(text: str):
        pdf.set_font("Helvetica", "B", 16)
        pdf.set_xy(pdf.l_margin, pdf.get_y())
        pdf.multi_cell(avail_w, 8, text, align="C")

    def print_section(title: str):
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_xy(pdf.l_margin, pdf.get_y())
        pdf.cell(avail_w, 7, title, ln=1)

    def print_kv(label: str, value: str, v_font_size=9, hard_chunk=90):
        # label on its own line
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_xy(pdf.l_margin, pdf.get_y())
        pdf.cell(avail_w, 6, label, ln=1)

        # value: pre-chunk if it's an unbroken long string (hex/base64/paths)
        pdf.set_font("Helvetica", "", v_font_size)
        s = str(value)
        if (" " not in s) and (len(s) > hard_chunk):
            s = "\n".join(chunks(s, hard_chunk))
        pdf.set_xy(pdf.l_margin, pdf.get_y())
        pdf.multi_cell(avail_w, 5, s)

    # ===== Build PDF =====
    print_title("Certificate of Cryptographic Erasure (Prototype)")

    # Header block
    print_section("Summary")
    print_kv("Issued at", f"{payload['issued_at']} ({payload['timezone']})", v_font_size=10, hard_chunk=100)
    print_kv("Operator", payload['operator'], v_font_size=10, hard_chunk=100)
    print_kv("File", payload['file'], v_font_size=10, hard_chunk=100)
    print_kv("Method", payload['algorithm'], v_font_size=10, hard_chunk=100)

    # Technical Details
    print_section("Technical Details")
    print_kv("Original Size (bytes)", str(payload["original_size_bytes"]))
    print_kv("Encrypted Size (bytes)", str(payload["encrypted_size_bytes"]))
    print_kv("Encrypted File SHA-256", payload["encrypted_file_sha256"])
    print_kv("Signing Algorithm", payload["signing_algorithm"])
    print_kv("Signer PubKey Fingerprint (SHA-256)", pub_fpr)

    # Signature (JSON payload)
    print_section("Signature (JSON payload)")
    sig_lines = "\n".join(chunks(signature_b64u, 76))
    pdf.set_font("Helvetica", "", 8)
    pdf.set_xy(pdf.l_margin, pdf.get_y())
    pdf.multi_cell(avail_w, 4.5, sig_lines)

    # Policy References
    print_section("Policy References")
    pdf.set_font("Helvetica", "", 10)
    for ref in payload["policy_references"]:
        pdf.set_xy(pdf.l_margin, pdf.get_y())
        pdf.multi_cell(avail_w, 5, f"- {ref}")

    pdf.output(pdf_path)
    return pdf_path




def detached_sign_bytes(private_key, b: bytes) -> str:
    sig = private_key.sign(b, ec.ECDSA(hashes.SHA256()))
    return base64.urlsafe_b64encode(sig).decode("ascii")

def write_detached_signature(cert_dir: str, stem: str, private_key, target_path: str):
    with open(target_path, "rb") as f:
        data = f.read()
    sig_b64u = detached_sign_bytes(private_key, data)
    sig_path = os.path.join(cert_dir, f"{stem}.pdf.sig")
    with open(sig_path, "w", encoding="utf-8") as f:
        f.write(sig_b64u)
    return sig_path

# ---------- CLI ----------
def cmd_init_keys(args):
    init_keys(args.out_dir)

def cmd_wipe(args):
    # Load signing key
    priv = load_private_key(args.signing_key)
    pub = priv.public_key()
    pub_pem = pub.public_bytes(encoding=serialization.Encoding.PEM,
                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_fpr = pubkey_fingerprint_hex(pub)

    target = args.path
    if not os.path.isfile(target):
        print(f"[!] Not a file: {target}", file=sys.stderr)
        sys.exit(2)

    print(f"[+] Wiping file via Cryptographic Erasure: {target}")
    enc_meta = encrypt_and_overwrite(target)

    # Build certificate payload and sign (JSON canonicalization with sort_keys/compact separators)
    payload = certificate_payload_dict(target, enc_meta, args.operator, pub_fpr)
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",",":")).encode("utf-8")
    sig_b64u = sign_bytes(priv, payload_bytes)

    # Write JSON
    json_path, stem = write_json_certificate(args.cert_dir, payload, sig_b64u, pub_pem)
    print(f"[+] Wrote JSON certificate: {json_path}")

    # Write PDF and detached signature over PDF bytes
    pdf_path = write_pdf_certificate(args.cert_dir, stem, payload, sig_b64u, pub_fpr)
    pdf_sig_path = write_detached_signature(args.cert_dir, stem, priv, pdf_path)
    print(f"[+] Wrote PDF certificate: {pdf_path}")
    print(f"[+] Wrote PDF detached signature: {pdf_sig_path}")

    # Securely delete the temporary DEK file
    secure_delete(enc_meta["temp_key_path"])
    print(f"[+] Temporary key destroyed: {enc_meta['temp_key_path']} (secure overwrite + delete)")

    print("[✓] Cryptographic Erasure complete. Keep the certificate files for your records.")

def build_parser():
    p = argparse.ArgumentParser(description="CryptoWipe — file-level Cryptographic Erasure with signed certificates (prototype)")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-keys", help="Generate ECDSA P-256 signing key pair")
    p_init.add_argument("--out-dir", default="keys", help="Directory to write PEM files")
    p_init.set_defaults(func=cmd_init_keys)

    p_wipe = sub.add_parser("wipe", help="Encrypt target file, destroy key, and issue signed certificates")
    p_wipe.add_argument("path", help="Path to target file")
    p_wipe.add_argument("--signing-key", required=True, help="Path to signer_private_key.pem")
    p_wipe.add_argument("--cert-dir", default="certs", help="Directory for certificate outputs")
    p_wipe.add_argument("--operator", default=None, help="Name/organization to record on the certificate")
    p_wipe.set_defaults(func=cmd_wipe)

    return p

def main(argv=None):
    argv = argv or sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)

if __name__ == "__main__":
    main()
