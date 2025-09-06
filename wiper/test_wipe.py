import unittest
import os
import shutil
import stat
import json
from cryptography.hazmat.primitives import serialization
from wipe import (
    init_keys,
    load_private_key,
    sign_bytes,
    verify_signature,
    secure_delete,
    encrypt_and_overwrite,
    certificate_payload_dict,
    write_json_certificate,
    write_pdf_certificate,
    detached_sign_bytes,
    write_detached_signature,
    pubkey_fingerprint_hex
)
from verify import verify_json, verify_pdf

class TestWiper(unittest.TestCase):
    def setUp(self):
        self.test_dir = "test_data"
        os.makedirs(self.test_dir, exist_ok=True)
        self.keys_dir = os.path.join(self.test_dir, "keys")
        self.certs_dir = os.path.join(self.test_dir, "certs")
        self.file_to_wipe = os.path.join(self.test_dir, "test_file.txt")
        with open(self.file_to_wipe, "w") as f:
            f.write("This is a test file.")

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_end_to_end_wipe_and_verify(self):
        # 1. Init keys
        init_keys(self.keys_dir)
        priv_key_path = os.path.join(self.keys_dir, "signer_private_key.pem")
        pub_key_path = os.path.join(self.keys_dir, "signer_public_key.pem")

        # 2. Wipe the file
        priv_key = load_private_key(priv_key_path)
        pub_key = priv_key.public_key()
        pub_fpr = pubkey_fingerprint_hex(pub_key)
        enc_meta = encrypt_and_overwrite(self.file_to_wipe)
        payload = certificate_payload_dict(self.file_to_wipe, enc_meta, "test_operator", pub_fpr)
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",",":")).encode("utf-8")
        sig_b64u = sign_bytes(priv_key, payload_bytes)
        pub_pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        json_path, stem = write_json_certificate(self.certs_dir, payload, sig_b64u, pub_pem)
        pdf_path = write_pdf_certificate(self.certs_dir, stem, payload, sig_b64u, pub_fpr)
        pdf_sig_path = write_detached_signature(self.certs_dir, stem, priv_key, pdf_path)
        secure_delete(enc_meta["temp_key_path"])

        # 3. Verify
        # JSON
        sig_ok, hash_ok = verify_json(json_path, pub_key_path, self.file_to_wipe)
        self.assertTrue(sig_ok)
        self.assertTrue(hash_ok)

        # PDF
        self.assertTrue(verify_pdf(pdf_path, pdf_sig_path, pub_key_path))

        # Check that temp key is gone
        self.assertFalse(os.path.exists(enc_meta["temp_key_path"]))

    def test_secure_delete(self):
        file_to_delete = os.path.join(self.test_dir, "delete_me.txt")
        with open(file_to_delete, "w") as f:
            f.write("some data")
        self.assertTrue(os.path.exists(file_to_delete))
        secure_delete(file_to_delete)
        self.assertFalse(os.path.exists(file_to_delete))
        # test that it doesn't raise on non-existent file
        secure_delete(file_to_delete)


    def test_signing(self):
        init_keys(self.keys_dir)
        priv_key_path = os.path.join(self.keys_dir, "signer_private_key.pem")
        priv_key = load_private_key(priv_key_path)
        pub_key = priv_key.public_key()
        message = b"test message"
        signature = sign_bytes(priv_key, message)
        self.assertTrue(verify_signature(pub_key, message, signature))
        self.assertFalse(verify_signature(pub_key, b"wrong message", signature))

    def test_init_keys(self):
        init_keys(self.keys_dir)
        priv_key_path = os.path.join(self.keys_dir, "signer_private_key.pem")
        pub_key_path = os.path.join(self.keys_dir, "signer_public_key.pem")
        self.assertTrue(os.path.exists(priv_key_path))
        self.assertTrue(os.path.exists(pub_key_path))

        # Test that it doesn't overwrite
        with self.assertRaises(SystemExit):
            init_keys(self.keys_dir)

        # Test permissions (non-windows)
        if os.name != "nt":
            priv_mode = stat.S_IMODE(os.stat(priv_key_path).st_mode)
            self.assertEqual(priv_mode, stat.S_IRUSR | stat.S_IWUSR)
            pub_mode = stat.S_IMODE(os.stat(pub_key_path).st_mode)
            self.assertEqual(pub_mode, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)


if __name__ == "__main__":
    unittest.main()
