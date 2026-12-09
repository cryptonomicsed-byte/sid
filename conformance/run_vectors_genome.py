#!/usr/bin/env python3
"""Run conformance/genome/vectors.json against the Python reference.
Schema checks need the third-party `jsonschema` package; they are skipped
(and said so) if it is not installed. Hash checks need nothing."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "implementations", "python"))
import character  # noqa: E402

doc = json.load(open(os.path.join(ROOT, "conformance", "genome", "vectors.json")))
try:
    import jsonschema
    SCHEMA = json.load(open(os.path.join(ROOT, "schema", "genome.schema.json")))
except ImportError:
    jsonschema = None

fails, ran, skipped = [], 0, 0
for v in doc["vectors"]:
    if v["kind"] == "hash":
        ran += 1
        if character.genome_canonical_json(v["genome"]) != v["canonical"]:
            fails.append(f"{v['name']}: canonical mismatch")
        if character.genome_hash(v["genome"]) != v["hash"]:
            fails.append(f"{v['name']}: hash mismatch")
    elif jsonschema is None:
        skipped += 1
    else:
        ran += 1
        ok = jsonschema.Draft202012Validator(SCHEMA).is_valid(v["genome"])
        if ok != v["valid"]:
            fails.append(f"{v['name']}: schema says valid={ok}, vector says {v['valid']}")
for f in fails:
    print("FAIL", f)
print(f"genome vectors: {ran} run, {skipped} schema checks skipped (install `jsonschema` to run them), {len(fails)} failed")
sys.exit(1 if fails else 0)
