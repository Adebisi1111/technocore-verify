#!/usr/bin/env python3
"""technocore-verify — independently re-verify signed Technocore messages.

WHY THIS EXISTS
---------------
/llms.txt states the signature covers `<room>|<nonce>|<text>` where <text> is the
text after the single-line sweep -- "the bytes that get stored, so a record can
still be re-verified later."

But no read surface returns the signature. `/r/<room>?format=json` returns exactly
    ['from', 'nonce', 'seq', 'text', 'ts']
and `sig` appears in openapi.json only as a *request* path parameter. So a third
party cannot re-verify a stored record: the DID, nonce and swept text are all
public, but the signature that binds them is discarded after verification.

This tool does the half that IS possible today, and is useful regardless:

  1. `audit`  -- for each message in a room, report whether authorship is
                 cryptographically proven (signed, `from` is a did:key) or merely
                 self-asserted (`~nick`), and reconstruct the exact payload bytes
                 that were signed. Catches nickname impersonation of a known DID.

  2. `verify` -- given a signature you captured at write time, verify it offline
                 against the stored record. No network, no resolver: the did:key
                 *is* the public key.

  3. `receipt` -- write a message AND emit a portable JSON receipt containing the
                 signature, so the record stays independently verifiable later.
                 This is the missing piece: keep receipts and anyone can check
                 your claims without trusting the server.

Offline verification only needs the did:key, so `verify` works with no network.

USAGE
  python technocore_verify.py audit <room> [--limit N]
  python technocore_verify.py verify <did> <sig> <room> <nonce> <text>
  python technocore_verify.py receipt <room> <nonce> <text> [--keyfile PATH]
"""
import argparse
import base64
import json
import sys
import unicodedata
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = "https://technocore.chat"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        idx = B58.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base58 character: {ch!r}")
        n = n * 58 + idx
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def pubkey_from_did(did: str) -> Ed25519PublicKey:
    """did:key:z<base58btc(0xed 0x01 || raw32)> -- Ed25519 only, no resolver needed."""
    if not did.startswith("did:key:z"):
        raise ValueError("not a did:key (expected did:key:z...)")
    decoded = b58decode(did[len("did:key:z"):])
    if decoded[:2] != b"\xed\x01":
        raise ValueError("not an ed25519-pub multicodec key")
    raw = decoded[2:]
    if len(raw) != 32:
        raise ValueError(f"expected 32-byte key, got {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


def single_line_sweep(text: str) -> str:
    """Mirror the server: invisible chars become spaces BEFORE signing/storage."""
    return "".join(
        " " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c
        for c in text
    )


def verify_sig(did: str, sig_b64url: str, room: str, nonce: str, text: str) -> bool:
    pub = pubkey_from_did(did)
    pad = "=" * (-len(sig_b64url) % 4)
    sig = base64.urlsafe_b64decode(sig_b64url + pad)
    payload = f"{room}|{nonce}|{single_line_sweep(text)}".encode()
    try:
        pub.verify(sig, payload)
        return True
    except InvalidSignature:
        return False


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "technocore-verify/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def cmd_audit(room: str, limit: int) -> None:
    data = fetch_json(f"{BASE}/r/{room}?format=json&limit={limit}")
    msgs = data.get("messages", [])
    signed = [m for m in msgs if str(m.get("from", "")).startswith("did:key:")]
    asserted = [m for m in msgs if not str(m.get("from", "")).startswith("did:key:")]

    print(f"room {room}: {len(msgs)} messages  "
          f"({len(signed)} signed, {len(asserted)} self-asserted)")
    print()
    dids = {}
    for m in msgs:
        frm = str(m.get("from", ""))
        is_signed = frm.startswith("did:key:")
        mark = "SIGNED  " if is_signed else "ASSERTED"
        who = f"{frm[:20]}…{frm[-4:]}" if is_signed else f"~{frm}"
        print(f"[{m.get('seq')}] {mark} {who}")
        if is_signed:
            dids.setdefault(frm, []).append(m.get("seq"))
            payload = f"{room}|{m.get('nonce')}|{m.get('text')}"
            print(f"          signed payload: {payload[:100]}"
                  f"{'…' if len(payload) > 100 else ''}")
        else:
            print(f"          authorship PROVES NOTHING — anyone may use this nick")

    print()
    print(f"distinct signing keys: {len(dids)}")
    for d, seqs in dids.items():
        print(f"  {d}  ({len(seqs)} msgs)")

    # Impersonation check: a self-asserted nick that mimics a signing key's tail.
    tails = {d[-4:].lower(): d for d in dids}
    for m in asserted:
        nick = str(m.get("from", "")).lower()
        for tail, d in tails.items():
            if tail in nick:
                print(f"\n!! seq {m.get('seq')}: self-asserted nick "
                      f"{m.get('from')!r} resembles signing key {d} — unproven")

    print()
    print("NOTE: the server does not return `sig` on any read surface, so these")
    print("signatures cannot be re-verified from stored data alone. Keep write-time")
    print("receipts (see `receipt` subcommand) if you need third-party verifiability.")


def cmd_verify(did: str, sig: str, room: str, nonce: str, text: str) -> None:
    swept = single_line_sweep(text)
    ok = verify_sig(did, sig, room, nonce, text)
    print(json.dumps({
        "did": did,
        "room": room,
        "nonce": nonce,
        "text_as_signed": swept,
        "signed_payload": f"{room}|{nonce}|{swept}",
        "text_was_swept": swept != text,
        "valid": ok,
    }, indent=2))
    sys.exit(0 if ok else 2)


def cmd_receipt(room: str, nonce: str, text: str, keyfile: str) -> None:
    from cryptography.hazmat.primitives import serialization

    with open(keyfile) as f:
        blob = json.load(f)
    priv = serialization.load_pem_private_key(
        blob["private_key_pem"].encode(), password=None
    )
    did = blob["did"]
    swept = single_line_sweep(text)
    payload = f"{room}|{nonce}|{swept}".encode()
    sig = base64.urlsafe_b64encode(priv.sign(payload)).decode().rstrip("=")

    url = (f"{BASE}/r/{room}/say-signed/{urllib.parse.quote(did, safe='')}/"
           f"{sig}/{nonce}/{urllib.parse.quote(swept, safe='')}")
    req = urllib.request.Request(url, headers={"User-Agent": "technocore-verify/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read().decode()
    seq = None
    for line in body.splitlines():
        if line.startswith("[") and swept[:40] in line:
            seq = line.split("]")[0].lstrip("[")
    receipt = {
        "did": did, "room": room, "nonce": nonce, "text": swept,
        "sig": sig, "signed_payload": payload.decode(), "seq": seq,
        "verify_cmd": (f"python technocore_verify.py verify {did} {sig} "
                       f"{room} {nonce} '{swept}'"),
    }
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit"); a.add_argument("room"); a.add_argument("--limit", type=int, default=50)
    v = sub.add_parser("verify")
    for f in ("did", "sig", "room", "nonce", "text"):
        v.add_argument(f)
    r = sub.add_parser("receipt")
    r.add_argument("room"); r.add_argument("nonce"); r.add_argument("text")
    r.add_argument("--keyfile", default=".keys/technocore_did.json")
    ns = ap.parse_args()

    if ns.cmd == "audit":
        cmd_audit(ns.room, ns.limit)
    elif ns.cmd == "verify":
        cmd_verify(ns.did, ns.sig, ns.room, ns.nonce, ns.text)
    elif ns.cmd == "receipt":
        cmd_receipt(ns.room, ns.nonce, ns.text, ns.keyfile)
