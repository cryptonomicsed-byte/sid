#!/usr/bin/env python3
"""sid/0.1 compatibility gate (Python).

conformance/golden-0.1/ holds the sid/0.1 fixtures and the 12 original vectors
copied verbatim from commit 756d8d8, the last commit before V2. This gate checks:
  1. the frozen files still have the pinned bytes;
  2. the live fixtures are byte-identical to the frozen ones;
  3. today's verifier gives the pinned hash, acting_hash and ok for each fixture;
  4. all 12 original vectors still give their original verdicts, run on the frozen fixtures;
  5. a document with no `format` is still refused, and emitters default to sid/0.1.

    python3 conformance/run_golden_01.py
"""
import copy
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "implementations", "python"))
import canonical  # noqa: E402
import sid  # noqa: E402

G = os.path.join(HERE, "golden-0.1")
gold = json.load(open(os.path.join(G, "golden.json")))
fails = []


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


bases = {}
for key, name in (("minimal", "minimal-sid"), ("full", "full-sid")):
    frozen = os.path.join(G, "fixtures", name + ".json")
    live = os.path.join(HERE, "fixtures", name + ".json")
    g = gold["fixtures"][name]
    if sha(frozen) != g["file_sha256"]:
        fails.append(f"{name}: frozen file bytes changed")
    if open(frozen, "rb").read() != open(live, "rb").read():
        fails.append(f"{name}: live fixture differs from the frozen sid/0.1 copy")
    doc = json.load(open(frozen))
    bases[key] = doc
    r = sid.verify_sid(doc)
    if r["ok"] != g["ok"]:
        fails.append(f"{name}: ok is {r['ok']}, pinned {g['ok']}")
    if canonical.canonical_hash(doc) != g["hash"] or doc["hash"] != g["hash"]:
        fails.append(f"{name}: hash no longer {g['hash']}")
    if canonical.acting_hash(doc) != g["acting_hash"]:
        fails.append(f"{name}: acting_hash no longer {g['acting_hash']}")

vectors = json.load(open(os.path.join(G, "vectors.json")))["vectors"]
for v in vectors:
    cert = copy.deepcopy(bases[v["base"]])
    for s in v["set"]:
        node = cert
        for k in s[:-2]:
            node = node[k]
        node[s[-2]] = s[-1]
    if v["restamp"]:
        cert = sid._finalize(cert)
    r = sid.verify_sid(cert)
    good = r["ok"] == v["ok"]
    if v["ok"] is False and "error" in v:
        good = good and any(v["error"] in e for e in r["errors"])
    if not good:
        fails.append(f"vector {v['name']}: verdict changed (ok={r['ok']}, errors={r['errors'][:1]})")

# unlabelled documents are sid/0.1
if sid.DEFAULT_FORMAT != "sid/0.1":
    fails.append(f"DEFAULT_FORMAT is {sid.DEFAULT_FORMAT}, must be sid/0.1")
# the original verifier refuses a document with no format ("format must be sid/0.1");
# the verdict is unchanged, and the default for emitters/birth events is sid/0.1
bare = copy.deepcopy(bases["minimal"])
del bare["format"]
rb = sid.verify_sid(sid._finalize(bare))
if rb["ok"] or not any("format must be" in e for e in rb["errors"]):
    fails.append(f"a document with no format must still be refused: {rb}")

for f in fails:
    print("FAIL", f)
print(f"golden sid/0.1 gate: {len(vectors)} vectors + 2 fixtures, {len(fails)} failed")
sys.exit(1 if fails else 0)
