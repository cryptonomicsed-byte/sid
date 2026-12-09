# Conformance — `sid/0.1` and `sid/0.2`

A certificate is conformant when **all** of these hold. Schema validity alone proves
nothing about the hash or the chain.

| # | Check | Enforced by |
|---|---|---|
| 1 | `schema/sid.schema.json` validates | Ajv2020 (`npm test`) |
| 2 | `hash` recomputes from the canonical body | `verifySid()` / `verify_sid()` |
| 3 | `acting_hash` recomputes from the acting keys | `verifySid()` / `verify_sid()` |
| 4 | `identity.odu_link == (odu_primary << 8) \| odu_secondary` | both |
| 5 | `identity.calabash` agrees with the Odu fields, `vessel` non-empty | both |
| 6 | `previous_version`/`previous_hash` follow §6 chain rules | both, and `verifySid(cert, previous)` for the link |
| 7 | `lifecycle.state == status` | both |
| 8 | `time.anchored` requires `ots_proof` **and** `ots_status: "complete"` **and** `clock_source: "okf"` | both |
| 9 | `time.calendar.{epoch,cycle,phase}` are non-negative integers | both |
| 10 | no `seed`/`mnemonic`/`private_key`/`nsec`/`secret` in `genesis` or `identity` | both |
| 11 | `character.genome_version` positive integer; `genome_hash` 64-hex | both |
| 12 | every character hash field / renderer binding / reference sheet hash is 64-hex | both |
| 13 | each binding reference has non-empty `kind` and 64-hex `hash`; no secrets at any depth in `character`/`bindings` | both |
| 14 | `profiles` known and versioned; profile-specific fields need their declared profile; core-only passes | both |
| 15 | TypeScript and Python give the same verdict for every vector | both |
| 16 | 0.2 required fields (`updated`, `identity.name`, `lifecycle`), strict UTC timestamps; Odù fields all-or-nothing | both |
| 17 | every `keys` entry's proof of possession verifies; nostr→bip340, meshenger→ed25519 | both |
| 18 | `issuer` and `proof` come as a pair; issuer signature checked against reader-supplied anchors | `trust.verify()` (TS and Python) |
| 19 | 0.2 chain rules with the previous version (same id/born_at/issuer, history extends, nothing after retired, no 0.2→0.1) | both |
| 20 | `sid-runtime/0.2` statements: issuer, typed endpoints → `keys`, capabilities ⊆ permissions, expiry, `tenant` type | `trust.verifyRuntime()` / `trust.verify_runtime()` |
| 21 | `helix-qr/1` references and resolutions (card link `{dna_ id, hash, business-card format}`) | `qr.ts` / `qr.py` |

Every rule is **data-only** — no Odù corpus, no network, no clock — so any
implementation can enforce all of them against a certificate it received from
someone else.

`sid/0.1` documents are checked by rules 1–10 only — exactly as before 0.2, even if a
0.1 document happens to carry a field with a 0.2 name. Rules 11–21 apply to `sid/0.2`.
Rules 2 and 3 for 0.2 leave `proof` out of `hash`, and add `character`, `bindings` and
`keys` to the acting keys.

## Verification parity — `conformance/vectors.json`

One vector file, two implementations, one expected verdict each. The TypeScript
suite runs it (`npm test`); the Python runner is:

```sh
python3 conformance/run_vectors.py
```

Both must produce the same `ok` and the same error for every vector. A
disagreement means one implementation is wrong, which is exactly what a
standard is supposed to make impossible to miss.

Vectors cover: valid minimal/full, a tampered acting field, a bad `odu_link`, a
Calabash reading that contradicts its address, an anchored certificate on a
pending proof, one with the wrong clock, a correctly anchored one, a v1 carrying
a chain, a secret in `genesis`, a non-integer calendar coordinate, a zero
version, a core-only 0.2 certificate, a declared-eco 0.2 certificate, an
undeclared profile field, and a tampered character genome.

## Trust layer — `conformance/v0.2/`

```sh
python3 conformance/run_vectors_02.py     # Python
cd implementations/typescript && npm test # TypeScript (trust.test.ts)
```

`vectors.json` holds self-contained cases (document, options, expected verdict):
issuer anchors, forgery, key rotation / revocation / compromise, key proofs, status,
chain, upgrade from 0.1, `requireAnchor`, unsigned main-0.2 documents, and runtime
statements. Expected values: `ok`, `trusted`, and when present an `error` /
`untrusted` substring, `chain` and `anchored`.

`trust.json` are the trust anchors the vectors use. `test-keys.json` are **PUBLIC TEST
KEYS**, derived from public labels — anyone can sign with them; never trust them.
`fixtures/` are the signed documents. Everything is produced by `generate.py`; signatures
are deterministic, so regenerating writes the same bytes (CI checks this).

## QR — `conformance/qr/`

```sh
python3 conformance/run_vectors_qr.py
```

`helix-qr/1` reference, resolution-envelope and resolution vectors, made by
`generate.py` with the same public test keys. See `qr/README.md`.

## Genome — `conformance/genome/`

```sh
python3 conformance/run_vectors_genome.py
```

23 vectors: the genome hash (`canonical` string and SHA-256 for ten genomes, including
non-ASCII, DEL, control characters, floats and pruned empties) and whether
`schema/genome.schema.json` accepts a genome. Made by `generate.py`. `sid-render-adapters`
runs the same file, so both repositories hash a genome the same way.

## sid/0.1 compatibility gate — `conformance/golden-0.1/`

```sh
python3 conformance/run_golden_01.py
```

Frozen copies of the two 0.1 fixtures and the 12 original vectors from commit `756d8d8`
(the last commit before V2). The gate fails if the frozen bytes change, if a live fixture
drifts from its frozen copy, if a fixture's `hash`, `acting_hash` or verdict changes, or
if any original vector changes verdict. The TypeScript twin is `golden01.test.ts`.

## Continuous integration

`ci/github-actions-ci.yml` runs `npm test`, all the Python runners, and then
regenerates every vector file and fails if `git diff` shows any change. It is
inactive until moved to `.github/workflows/ci.yml` (see the comment at its top).

## Schema nullability

A field that is legitimately absent must be nullable in the schema. `time.birth_block`
is `null` on a Gregorian-fallback birth, and `identity.npub`/`principal` are null
for an unbound agent — a schema that demands an integer there rejects a real
certificate while the verifier accepts it. Both must agree, or the standard is
wrong in a way that only shows up on live data.

## Fixtures

- `fixtures/minimal-sid.json` — v0.1, v1, unanchored (`status: cast`), minimum required fields.
- `fixtures/full-sid.json` — v0.1, v1, anchored (`status: live`), every section populated.
- `fixtures/core-only-0.2.json` — v0.2, no profile, with character and bindings.
- `fixtures/eco-profile-0.2.json` — v0.2, declared `eco` profile with an `eco` field.

Fixtures are authored as **bodies** (no hashes) and stamped by the implementation:

```sh
cd implementations/typescript && npm install && npm run fixtures
```

A handwritten hash in a fixture is a landmine — it will look conformant while proving nothing.

## Cross-language rule

The hash must be byte-identical between implementations:

```sh
python3 - <<'PY'
import json, sys; sys.path.insert(0, "implementations/python")
import canonical
for n in ("minimal-sid", "full-sid", "core-only-0.2", "eco-profile-0.2"):
    c = json.load(open(f"conformance/fixtures/{n}.json"))
    assert canonical.canonical_hash(c) == c["hash"], n
    assert canonical.acting_hash(c) == c["acting_hash"], n
print("python == typescript")
PY
```

All four fixtures currently agree byte-for-byte. If a change to either canonicalizer breaks that,
the change is wrong — not the fixture.

## Birth event

`conformance/birth-event-check.py` proves the kind-30401 announcement is cryptographically
valid: it takes the event the TypeScript emitter produces, computes the NIP-01 id
(`sha256` of the compact `[0, pubkey, created_at, kind, tags, content]` serialization), signs
it with BIP-340, and verifies the signature with the ecosystem's pure-Python implementation
(`minipae`). It uses a throwaway key derived from a fixed string — a **test vector**, never a
real agent key — and publishes nothing.

```sh
node -e "process.stdout.write(JSON.stringify(require('./implementations/typescript/dist/sid.js').birthEvent(require('./conformance/fixtures/full-sid.json'))))" > /tmp/ev.json
python3 conformance/birth-event-check.py /tmp/ev.json
```

## What is deliberately not covered

- **Signing.** `sid/0.2` defines the issuer signature and how to verify it, but this repository
  only signs test fixtures (with public test keys). Real issuers — the gatekeeper (Èṣù / GIX,
  Rust) — sign in their own keystore. A `sid/0.1` certificate's authenticity is still its
  anchor + its chain.
- **Where trust anchors come from.** The verifier is handed them; how a reader obtains and
  updates its anchors (and the current head of a chain) is outside the format.
- **Anchor verification.** `time.ots_proof` names a proof; validating it is the anchor
  tool's job (OpenTimestamps → Bitcoin), not the format's.
- **Relay behaviour.** That kind 30401 replaces per `d` tag is NIP-01 semantics, not
  something a fixture can prove offline.
