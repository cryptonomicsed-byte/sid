# Changelog

All notable changes to the SID standard and its reference implementations.
Dates are author dates (America/New_York).

## Unreleased — unified `sid/0.2` (branch `feat/sid-v2-unified`)

One `sid/0.2`: main's profiles / character / bindings design plus PR #1's issuer
signatures, trust anchors and runtime statements, and `helix-qr/1`.
Design note: `docs/v2-design.md`.

### Added
- `keys`: typed public keys with proof of possession (PR #1 called them `bindings`;
  renamed because `bindings` already means hashed contact/payment references).
- `issuer` + `proof`: optional issuer signature over `"sid/0.2\nissue\n<hash>"`;
  for 0.2 the `hash` leaves out `proof`.
- Trust layer (`trust.ts` / `trust.py`): `verify()` returns `ok`, `trusted`,
  `errors`, `untrusted`, `anchored`, `chain`. Trust anchors come from the reader,
  with key rotation (`not_before`), expiry (`not_after`), revocation (`revoked_at`)
  and compromise. Optional `head` and `requireAnchor`.
- `sid-runtime/0.2` statements (`verifyRuntime`), with a documented optional `tenant` label.
- `upgradeFrom01`: a 0.1 chain continues as 0.2 in the same chain.
- `helix-qr/1` (`qr.ts` / `qr.py`, `spec/helix-qr-1.md`); the card link is
  `{id, hash, format}` with a `dna_` id and a `business-card/0.1|0.2` format.
- Schemas: `schema/sid-runtime-0.2.schema.json`, `schema/helix-qr-1.schema.json`.
- Signature suites `ed25519` and `bip340` (TS via `node:crypto` + `@noble/curves`;
  Python dependency-free).
- Conformance: `conformance/v0.2/` (71 vectors), `conformance/qr/` (116 vectors),
  runners `run_vectors_02.py` and `run_vectors_qr.py`; PUBLIC TEST KEYS only.
- SID.md sections Issuer, Keys, Proof; birth event carries `issuer`/`proof` and an
  `issuer` tag for 0.2.
- Package `exports` for `canonical`, `sid`, `character`, `profiles`, `keys`, `sigs`,
  `trust`, `qr` (root entry unchanged; `./dist/*` kept for deep imports).
- CI workflow (`ci/github-actions-ci.yml`, to be moved to `.github/workflows/`):
  `npm test`, all Python runners, regenerate-and-diff.
- `docs/v2-design.md`, this changelog.
- Genome (stacked branch `feat/sid-genome-schema`): `schema/genome.schema.json`, `spec/genome.md`, `genomeHash` / `genome_hash` (SHA-256 of SID canonical JSON), 23 shared vectors in `conformance/genome/`.
- sid/0.1 compatibility gate: `conformance/golden-0.1/` (frozen from `756d8d8`) with `run_golden_01.py` and `golden01.test.ts`.
- README states plainly that anchoring is required-by-design in 0.1 and optional in 0.2.

### Changed
- `sid/0.1` documents are checked by exactly the 0.1 rules again: 0.2 sections and
  acting keys apply only when `format` is `sid/0.2` (the 2026-12-07 commit had
  applied them to 0.1 documents too).
- A document without `format` is emitted and announced as `sid/0.1`
  (`DEFAULT_FORMAT`); the 2026-12-07 commit had defaulted it to `sid/0.2`.
- `sid/0.2` now requires `updated`, `identity.name`, `lifecycle` and strict UTC
  timestamps; forbids secret-named keys anywhere; Odù fields become optional
  (all-or-nothing); `identity.issuer` must equal `issuer.id` when both are present.
- The JSON Schema describes the 0.2-only sections inside a `format = sid/0.2` branch.

### Fixed
- TypeScript canonical JSON now escapes DEL (U+007F) like Python's `ensure_ascii`.
  No existing fixture or vector contains DEL, so no existing hash changes.

## `sid/0.2` (first draft) — 2026-12-07, commit `2719bbc`
- `profiles` (+ `eco`, `studio`, `npc`), `character`, hashed contact/payment
  `bindings`; `character` and `bindings` join the acting keys; schema accepts both
  formats; 4 new structural vectors.

## `sid/0.1` — 2026-11-12 to 2026-11-13
- `73ca3b1` (2026-11-12): the agent birth certificate standard: spec, schema,
  TypeScript implementation, fixtures.
- `0de8de7` (2026-11-12): conformance checks, fixture provenance, birth-event prover.
- `f4d16af` (2026-11-13): calabash, odu, clock/calendar synced with the implementation.
- `756d8d8` (2026-11-13): Python verifier and the 12 shared vectors.
