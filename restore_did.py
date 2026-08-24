#!/usr/bin/env python3
"""Restore the Technocore DID private key from the encrypted backup.

Usage:
    python3 restore_did.py technocore-did-ENCRYPTED-BACKUP.json

Prompts for the passphrase, then writes .keys/technocore_did.json (mode 0600).
Needs: python3 -m pip install cryptography
"""
import base64
import getpass
import json
import os
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

if len(sys.argv) < 2:
    print(__doc__)
    sys.exit(1)

blob = json.load(open(sys.argv[1]))
passphrase = getpass.getpass("Passphrase: ")

kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=base64.b64decode(blob["salt"]),
    iterations=600_000,
)
key = kdf.derive(passphrase.encode())

try:
    plain = AESGCM(key).decrypt(
        base64.b64decode(blob["nonce"]),
        base64.b64decode(blob["ciphertext"]),
        None,
    )
except Exception:
    print("WRONG PASSPHRASE (or the file was modified) — nothing written.")
    sys.exit(2)

os.makedirs(".keys", mode=0o700, exist_ok=True)
path = os.path.join(".keys", "technocore_did.json")
with open(path, "wb") as f:
    f.write(plain)
os.chmod(path, 0o600)

data = json.loads(plain)
print(f"restored: {path} (0600)")
print(f"did     : {data['did']}")
