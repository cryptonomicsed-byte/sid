"""character.py — the `character` and `bindings` sections of `sid/0.2`.

Mirrors `implementations/typescript/src/character.ts` rule for rule:
    - `character`: genome version + hashes only; geometry/textures/assets stay
      external (handoff §7/§33).
    - `bindings`: hashed contact/payment references; never a credential (§40).

No network, no clock, no key material.
"""
import re

HEX64 = re.compile(r"^[0-9a-f]{64}$")

CHARACTER_HASH_FIELDS = ("genome_hash", "manifest_hash", "voice_profile_hash")
CHARACTER_HASH_LIST_FIELDS = ("reference_sheet_hashes",)
BINDING_KINDS = ("contact", "payment")


def _is_hex64(v):
    return isinstance(v, str) and bool(HEX64.match(v))


def _is_object(v):
    return isinstance(v, dict)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def validate_character(c):
    errors = []
    if not _is_object(c):
        return ["character must be an object"]

    if not _is_int(c.get("genome_version")) or c["genome_version"] < 1:
        errors.append("character.genome_version must be a positive integer")
    if not _is_hex64(c.get("genome_hash")):
        errors.append("character.genome_hash must be 64-hex")

    for k in CHARACTER_HASH_FIELDS:
        if k == "genome_hash":
            continue
        if c.get(k) is not None and not _is_hex64(c.get(k)):
            errors.append(f"character.{k} must be 64-hex")

    rb = c.get("renderer_bindings")
    if rb is not None:
        if not _is_object(rb):
            errors.append("character.renderer_bindings must be an object")
        else:
            for name, h in rb.items():
                if not _is_hex64(h):
                    errors.append(f"character.renderer_bindings.{name} must be 64-hex")

    for k in CHARACTER_HASH_LIST_FIELDS:
        if k not in c:
            continue
        v = c[k]
        if not isinstance(v, list):
            errors.append(f"character.{k} must be an array of 64-hex hashes")
        else:
            for i, h in enumerate(v):
                if not _is_hex64(h):
                    errors.append(f"character.{k}[{i}] must be 64-hex")

    return errors


def validate_bindings(b):
    errors = []
    if not _is_object(b):
        return ["bindings must be an object"]

    for kind in BINDING_KINDS:
        if kind not in b:
            continue
        refs = b[kind]
        if not isinstance(refs, list):
            errors.append(f"bindings.{kind} must be an array of binding references")
            continue
        for i, ref in enumerate(refs):
            if not _is_object(ref):
                errors.append(f"bindings.{kind}[{i}] must be an object")
                continue
            if not isinstance(ref.get("kind"), str) or not ref["kind"]:
                errors.append(f"bindings.{kind}[{i}].kind must be a non-empty string")
            if not _is_hex64(ref.get("hash")):
                errors.append(f"bindings.{kind}[{i}].hash must be 64-hex")
            if ref.get("provider") is not None and not isinstance(ref["provider"], str):
                errors.append(f"bindings.{kind}[{i}].provider must be a string")

    return errors


# ── genome hash ──────────────────────────────────────────────────────────────
def genome_canonical_json(genome) -> str:
    """SID canonical JSON of a genome document. Unlike `canonical_json` it keeps
    every key (a genome has no `hash` field to leave out)."""
    import json
    from canonical import _canon_numbers, _prune
    return json.dumps(_prune(_canon_numbers(genome)), sort_keys=True, separators=(",", ":"))


def genome_hash(genome) -> str:
    """The hash `character.genome_hash` commits to: sha256 of the genome's SID
    canonical JSON (sorted keys, compact, ensure_ascii escaping including DEL,
    empty arrays/objects pruned, integral floats as integers), bare lowercase hex."""
    import hashlib
    return hashlib.sha256(genome_canonical_json(genome).encode()).hexdigest()
