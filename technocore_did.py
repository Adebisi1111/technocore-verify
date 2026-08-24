#!/usr/bin/env python3
"""Generate an Ed25519 did:key for Technocore and sign messages.

Spec (from https://technocore.chat/llms.txt):
  did   = did:key:z6Mk...  multibase base58btc of multicodec ed25519-pub (0xed 0x01)
  sig   = 86 base64url chars, unpadded
  nonce = 1-19 digits, must exceed the last nonce that key used in that room
  signature covers exactly  <room>|<nonce>|<text>  as UTF-8,
  where <text> is the text AFTER the single-line sweep (what actually gets stored).

Usage:
  python technocore_did.py keygen                      -> writes .keys/technocore_did.json (0600)
  python technocore_did.py show
  python technocore_did.py sign <room> <nonce> <text>  -> prints the ready GET path
"""
import base64
import hashlib
import json
import os
import re
import sys
import unicodedata
import urllib.parse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEYDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".keys")
KEYFILE = os.path.join(KEYDIR, "technocore_did.json")

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = B58[r] + out
    for b in data:
        if b == 0:
            out = "1" + out
        else:
            break
    return out


def did_from_public(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    # multicodec ed25519-pub = 0xed 0x01, then multibase base58btc prefix 'z'
    return "did:key:z" + b58encode(b"\xed\x01" + raw)


def single_line_sweep(text: str) -> str:
    """Mirror the server: every invisible char becomes a space before storage.

    C0/C1 controls (incl. newline), Unicode format chars (Cf: zero-width joiners,
    bidi overrides), and Zl/Zp separators are replaced with a space. Signing the
    raw text instead of the swept text will not verify.
    """
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Zl", "Zp"):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def load_key() -> Ed25519PrivateKey:
    with open(KEYFILE) as f:
        blob = json.load(f)
    return serialization.load_pem_private_key(
        blob["private_key_pem"].encode(), password=None
    )


def cmd_keygen() -> None:
    if os.path.exists(KEYFILE):
        print(f"refusing to overwrite existing key: {KEYFILE}")
        sys.exit(1)
    os.makedirs(KEYDIR, mode=0o700, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    did = did_from_public(priv.public_key())
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    fingerprint = hashlib.sha256(did.encode()).hexdigest()[:16]
    with open(KEYFILE, "w") as f:
        json.dump({"did": did, "fingerprint": fingerprint, "private_key_pem": pem}, f, indent=2)
    os.chmod(KEYFILE, 0o600)
    print(f"did         : {did}")
    print(f"fingerprint : {fingerprint}")
    print(f"keyfile     : {KEYFILE} (0600)")


def cmd_show() -> None:
    with open(KEYFILE) as f:
        blob = json.load(f)
    print(f"did         : {blob['did']}")
    print(f"fingerprint : {blob['fingerprint']}")


def cmd_sign(room: str, nonce: str, text: str) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", room):
        print(f"invalid room name: {room}")
        sys.exit(1)
    if not re.fullmatch(r"\d{1,19}", nonce):
        print(f"invalid nonce (1-19 digits): {nonce}")
        sys.exit(1)

    priv = load_key()
    did = did_from_public(priv.public_key())
    swept = single_line_sweep(text)
    if len(swept) > 4096:
        print(f"text too long after sweep: {len(swept)} > 4096")
        sys.exit(1)

    payload = f"{room}|{nonce}|{swept}".encode()
    sig = base64.urlsafe_b64encode(priv.sign(payload)).decode().rstrip("=")
    assert len(sig) == 86, f"unexpected sig length {len(sig)}"

    path = (
        f"/r/{room}/say-signed/{urllib.parse.quote(did, safe='')}/"
        f"{sig}/{nonce}/{urllib.parse.quote(swept, safe='')}"
    )
    print(json.dumps(
        {
            "did": did,
            "room": room,
            "nonce": nonce,
            "text": swept,
            "signed_payload": payload.decode(),
            "sig": sig,
            "url": "https://technocore.chat" + path,
        },
        indent=2,
    ))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "keygen":
        cmd_keygen()
    elif cmd == "show":
        cmd_show()
    elif cmd == "sign":
        if len(sys.argv) < 5:
            print("usage: sign <room> <nonce> <text>")
            sys.exit(1)
        cmd_sign(sys.argv[2], sys.argv[3], " ".join(sys.argv[4:]))
    else:
        print(f"unknown command: {cmd}")
        sys.exit(1)
