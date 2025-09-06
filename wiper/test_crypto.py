"""Hello Crypto — minimal smoke test for AES‑GCM using cryptography.

Run:
    python test_crypto.py
"""
import os, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def main():
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    message = b"Hello World"
    ct = aesgcm.encrypt(nonce, message, None)
    pt = AESGCM(key).decrypt(nonce, ct, None)
    print("Ciphertext (b64):", base64.urlsafe_b64encode(ct).decode())
    print("Round‑trip OK?", pt == message)

if __name__ == "__main__":
    main()
