#!/usr/bin/env python3
"""Generate the genome conformance vectors (genome hash + schema validity).

Hash vectors: `genome` -> `canonical` (the exact string) and `hash` (SHA-256 hex).
Validity vectors: `genome` -> `valid` per schema/genome.schema.json.

    python3 conformance/genome/generate.py

Written by the Python reference; the TypeScript implementation and the
sid-render-adapters repository run the same file.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "implementations", "python"))

import character  # noqa: E402

M = "ab" * 32

BASE = {
    "schema_version": "sid-character-genome/0.1-draft",
    "age": 34,
    "manifest_hash": M,
    "face": {"eyes": {"color": "green", "spacing": "wide"}, "jaw": "square"},
    "hair": {"color": "auburn", "style": "shoulder-length"},
}

HASH_CASES = [
    ("minimal", {"schema_version": "v"}),
    ("base", BASE),
    ("key-order-does-not-matter", dict(reversed(list(BASE.items())))),
    ("unicode-escaped", {"schema_version": "v", "face": {"note": "café ☕ 😀"}}),
    ("del-escaped", {"schema_version": "v", "face": {"note": "a\u007fb"}}),
    ("control-chars", {"schema_version": "v", "face": {"note": "tab\there\nnewline\u0001"}}),
    ("integral-float-is-integer", {"schema_version": "v", "body": {"height_cm": 178.0, "ratio": 0.5}}),
    ("empty-containers-pruned", {"schema_version": "v", "face": {}, "tags": [], "hair": {"color": "x", "extra": []}}),
    ("unknown-section-kept", {"schema_version": "v", "future_section": {"b": 1, "a": [2, {"d": 4, "c": 3}]}}),
    ("null-kept", {"schema_version": "v", "face": {"scar": None}}),
]

VALID_CASES = [
    ("valid-base", BASE, True),
    ("valid-minimal", {"schema_version": "v"}, True),
    ("valid-age-floor", {"schema_version": "v", "age": 20}, True),
    ("valid-unknown-sections-pass-through", {"schema_version": "v", "anything": {"goes": [1, 2]}, "x": 1}, True),
    ("invalid-missing-schema-version", {"age": 30}, False),
    ("invalid-empty-schema-version", {"schema_version": ""}, False),
    ("invalid-age-below-floor", {"schema_version": "v", "age": 19}, False),
    ("invalid-age-string", {"schema_version": "v", "age": "34"}, False),
    ("invalid-age-float", {"schema_version": "v", "age": 34.5}, False),
    ("invalid-manifest-hash-not-hex", {"schema_version": "v", "manifest_hash": "m" * 64}, False),
    ("invalid-manifest-hash-prefixed", {"schema_version": "v", "manifest_hash": "sha256:" + M}, False),
    ("invalid-manifest-hash-uppercase", {"schema_version": "v", "manifest_hash": M.upper()}, False),
    ("invalid-section-not-object", {"schema_version": "v", "hair": "auburn"}, False),
]

vectors = []
for name, g in HASH_CASES:
    vectors.append({"name": name, "kind": "hash", "genome": g,
                    "canonical": character.genome_canonical_json(g),
                    "hash": character.genome_hash(g)})
for name, g, ok in VALID_CASES:
    vectors.append({"name": name, "kind": "valid", "genome": g, "valid": ok})

out = {"suite": "sid-genome", "version": 1,
       "note": "Genome hash = sha256(SID canonical JSON of the genome), bare lowercase hex. Schema: schema/genome.schema.json.",
       "vectors": vectors}
with open(os.path.join(HERE, "vectors.json"), "w") as f:
    json.dump(out, f, indent=2, ensure_ascii=True)
    f.write("\n")
print(f"wrote {len(vectors)} vectors")
