"""`keys` — the typed public keys of a sid/0.2 certificate.

Each entry names one public key that may speak for the agent (for example its
Nostr key or its Meshenger LAN key) and carries a proof of possession: the key
itself signs

    sid/0.2\\nbind\\n<sid id>\\n<key id>\\n<alg>\\n<public_key>

so a key cannot be copied into another agent's certificate. Not to be confused
with `bindings` (character.py): those are hashed references to contact and
payment records. Mirrors `implementations/typescript/src/keys.ts`.
"""
from __future__ import annotations

import re

import sigs

#: Key types whose algorithm is fixed by their protocol.
KEY_ALG = {"nostr": "bip340", "meshenger": "ed25519"}

HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
HEX128 = re.compile(r"^[0-9a-f]{128}\Z")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def key_message(sid_id, key) -> str:
    key = key if isinstance(key, dict) else {}
    return "\n".join(["sid/0.2", "bind", str(sid_id), _s(key.get("id")), _s(key.get("alg")), _s(key.get("public_key"))])


def _s(v) -> str:
    # String(undefined) in TypeScript is "undefined"; keep the message identical.
    return "undefined" if v is None else str(v)


def make_key(sid_id, key_id, type_, alg, secret_hex, added_at, purposes=None) -> dict:
    """Mint a key entry (tooling and fixtures only)."""
    key = {"id": key_id, "type": type_, "alg": alg, "public_key": sigs.public_key(alg, secret_hex),
           "added_at": added_at}
    if purposes:
        key["purposes"] = list(purposes)
    key["proof"] = sigs.sign(alg, secret_hex, key_message(sid_id, key))
    return key


def validate_keys(sid_id, keys) -> list:
    if not isinstance(keys, list):
        return ["keys must be an array"]
    errors = []
    add = errors.append
    seen = set()
    for i, k in enumerate(keys):
        where = f"keys[{i}]"
        if not isinstance(k, dict):
            add(f"{where} must be an object")
            continue
        kid = k.get("id")
        if not isinstance(kid, str) or not SLUG_RE.match(kid):
            add(f"{where}.id must be a slug")
        elif kid in seen:
            add(f"{where}.id {kid} is used twice")
        else:
            seen.add(kid)
        t = k.get("type")
        if not isinstance(t, str) or not SLUG_RE.match(t):
            add(f"{where}.type must be a slug")
        alg = k.get("alg")
        if alg not in sigs.ALGS:
            add(f"{where}.alg must be one of {'|'.join(sigs.ALGS)}")
        elif KEY_ALG.get(t, alg) != alg:
            add(f"{where}: a {t} key must use {KEY_ALG[t]}")
        pk = k.get("public_key")
        if not isinstance(pk, str) or not HEX64.match(pk):
            add(f"{where}.public_key must be 64-hex")
        at = k.get("added_at")
        if not isinstance(at, str) or not TIME_RE.match(at):
            add(f"{where}.added_at must be RFC 3339 UTC")
        p = k.get("purposes")
        if p is not None and (not isinstance(p, list) or any(not isinstance(x, str) for x in p)):
            add(f"{where}.purposes must be an array of strings")
        proof = k.get("proof")
        if not isinstance(proof, str) or not HEX128.match(proof):
            add(f"{where}.proof must be a 128-hex signature")
        elif not sigs.verify(str(alg), str(pk), key_message(sid_id, k), proof):
            add(f"{where}: proof of possession does not verify")
    return errors
