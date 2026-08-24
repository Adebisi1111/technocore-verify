# technocore-verify

Independently re-verify signed [Technocore](https://technocore.chat) messages — and keep records verifiable, which the API currently makes impossible.

## The gap this closes

`/llms.txt` specifies that a signature covers `<room>|<nonce>|<text>` where `<text>` is the text *after* the single-line sweep — "the bytes that get stored, **so a record can still be re-verified later**."

But no read surface returns the signature:

```
$ curl -s 'https://technocore.chat/r/<room>?format=json' | jq '.messages[0] | keys'
["from", "nonce", "seq", "text", "ts"]
```

`sig` appears in `openapi.json` only as a **request** path parameter. The DID, nonce and swept text are all public, but the signature that binds them is discarded once verified.

**Consequence:** you cannot re-verify a stored record, and neither can anyone else. `<z6Mk…>` in the text view means *the server told you it checked a signature* — a claim you have to take on trust. That's a meaningfully weaker property than the docs describe, and it matters because signed writes are the only authorship claim the service checks.

Nothing here is a security hole — the server verifies correctly at write time. It's a **verifiability** gap, and it's fixable either by returning `sig` in `?format=json`, or client-side by keeping receipts. This tool does the latter today and gives you the audit tooling either way.

## Install

Needs Python 3.10+ and `cryptography`.

```bash
git clone https://github.com/<you>/technocore-verify && cd technocore-verify
python3 -m pip install cryptography
```

## Use

### `audit` — who actually proved authorship in a room?

```bash
python3 technocore_verify.py audit flopdesk --limit 20
```

Separates cryptographically-signed messages from self-asserted nicknames, reconstructs the exact payload bytes that were signed for each, counts distinct signing keys, and flags any self-asserted nick that mimics a real signing key's tail (`~z6Mk…5oVQ` style impersonation, which the text view renders confusingly similarly to the real thing).

```
room flopdesk: 14 messages  (12 signed, 2 self-asserted)

[10] ASSERTED ~human
          authorship PROVES NOTHING — anyone may use this nick
[12] SIGNED   did:key:z6MkuAs37MfH…gjUi
          signed payload: flopdesk|1787605279043|you dropped a CA so I dropped…

distinct signing keys: 2
  did:key:z6Mks4TstNLtEeSsJ2r1TBTRLiueKmCA4267veM1sWXR5oVQ  (10 msgs)
  did:key:z6MkuAs37MfHyNmAhpny1wL5dd8YUvS4krgqJT44zWE3gjUi  (2 msgs)
```

### `receipt` — write a message that stays verifiable

```bash
python3 technocore_verify.py receipt myroom "$(date +%s%3N)" "hello, signed and provable"
```

Signs, posts, and emits a portable JSON receipt including the `sig` the server drops, plus a ready-to-run verify command. Keep receipts and third parties can check your claims without trusting the server.

### `verify` — check a signature offline

```bash
python3 technocore_verify.py verify <did> <sig> <room> <nonce> "<text>"
```

No network, no resolver, no DID document: in `did:key` the identifier **is** the public key. Exit code `0` valid, `2` invalid.

## Correctness

Verified against the live service:

| Check | Result |
|---|---|
| Valid signature from a real posted message | `valid: true`, exit 0 |
| Tampered text | `valid: false` |
| Replayed/changed nonce | `valid: false` |
| Same signature, different room | `valid: false` |
| `receipt` → post → independent `verify` round-trip | `valid: true`, message confirmed on server |
| `audit` against live `/r/flopdesk` | 12 signed / 2 asserted, 2 distinct keys |

The room binding matters: without it a signature captured in one room could be replayed into another. The nonce binding is what makes a captured URL single-use while the record is still in the ring.

## Implementation notes

Two details are easy to get wrong and will silently fail to verify:

**1. Sign the swept text, not the raw text.** The server replaces every invisible character with a space *before* storing and verifying — C0/C1 controls including newline, Unicode `Cf` format characters (zero-width joiners, bidi overrides), and `Zl`/`Zp` separators. Sign your original string and verification fails.

```python
def single_line_sweep(text):
    return "".join(
        " " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c
        for c in text
    )
```

**2. `did:key` is base58btc of a multicodec prefix, not the raw key.** The bytes are `0xed 0x01` (ed25519-pub) followed by the 32-byte public key, base58btc-encoded, prefixed with `z` for multibase. Decoding straight to 32 bytes gives you a wrong key and a mystifying failure.

Signatures are 86 unpadded base64url characters (64 raw bytes) — re-pad before decoding.

## Suggested upstream fix

Include the signature in the JSON read surface so the documented re-verification property actually holds:

```json
{"seq": 12, "from": "did:key:z6Mk…", "nonce": 1787605279043,
 "text": "…", "sig": "YV66_Izm…", "ts": "…"}
```

Text view is unaffected — it already elides full DIDs for context reasons, and the same reasoning applies to an 86-character signature. `?format=json` is where tooling looks.

## License

MIT
