# SID V2 design note (sid/0.2, unified)

Status: draft for review. Branch `feat/sid-v2-unified`, Dec 8, 2026.
Plain-words summary of what sid/0.2 is, why it is shaped this way, and what
is still a choice for the maintainer.

## 1. What we started from

There were two different drafts both called `sid/0.2`:

| | main (`2719bbc`, "V2") | PR #1 (`claude/new-session-h812mc`) |
|---|---|---|
| Idea | add optional **profiles**, a **character** section and hashed **contact/payment bindings** to the 0.1 document | make the document **signed by an issuer**, checked against **trust anchors** the reader supplies |
| `bindings` means | references to a contact or payment record, stored as hashes | public keys (Nostr, Meshenger) with a proof that the agent holds the key |
| Shipped? | yes, on `main` (fixtures, vectors, renderer adapters follow it) | no, still a draft PR |

The two ideas do not fight. They answer different questions:
main's V2 says **what the agent is** (look, voice, profiles, payment and contact
references); PR #1 says **who vouches for it and which keys speak for it**.
Content creators' influencer avatars need both: a stable character
(genome, voice, reference sheets) *and* a way for a platform to check that the
avatar really comes from the creator's studio.

## 2. Version decision: one `sid/0.2`, no new number

We keep **one** format string, `sid/0.2`, and make it the union of both drafts.

Why not bump to `sid/0.3`:

- `sid/0.2` already means main's design, and other repos
  (sid-render-adapters, sid-saas, sid-memory-adapters, sid-asset-gateway)
  already read main's character section. Changing what 0.2 means would break
  them; adding to it does not.
- Everything PR #1 brings is **optional and additive**: an unsigned 0.2
  document from main still verifies exactly as before (same `hash`, same
  `acting_hash`), it just can never be called *trusted*.
- PR #1's shape never shipped, so nobody depends on its exact field names.

Cost: helixmain PR #1 vendored PR #1's v0.2 and QR vectors pinned by SHA; those
must be regenerated from this branch before that PR lands.

## 3. The naming collision: `bindings` vs `keys`

- **`bindings` keeps main's meaning**: hashed references to contact and payment
  records (`{contact: [{kind, hash}], payment: [{kind, provider?, hash}]}`).
  Main's fixtures and the sister repos already use it.
- **PR #1's typed public keys become `keys`**: an array of
  `{id, type, alg, public_key, added_at, purposes?, proof}`. Each entry proves
  possession: the key signs `sid/0.2\nbind\n<sid id>\n<key id>\n<alg>\n<public_key>`.
- In `sid-runtime/0.2` statements, an endpoint names its key with
  **`key`** (was `binding` in PR #1).

Rule of thumb: *bindings point at records; keys speak for the agent.*

## 4. What sid/0.2 adds over sid/0.1

All optional unless stated:

1. `profiles` (+ `eco`, `studio`, `npc`), `character`, `bindings` — from main.
2. `issuer` `{id, kid}` and `proof` `{alg, signature}` — from PR #1. The issuer
   signs `sid/0.2\nissue\n<hash>`. For 0.2 the `hash` leaves out `proof` (so
   the signature can be added after hashing). Both or neither.
3. `keys` — typed public keys with proof of possession (section 3).
4. Trust is **decided by the reader**: a verifier is given trust anchors
   (issuer ids, their keys, `not_before`, `not_after`, `revoked_at`,
   `compromised`). Nothing inside the certificate can make itself trusted.
5. A separate signed **runtime statement** (`sid-runtime/0.2`): which
   installation may act as the agent, at which endpoints, with at most which
   capabilities, until when.
6. **helix-qr/1**: a QR code is a signed pointer to a resolver, never a key.

Required in 0.2 (on top of the 0.1 core): `updated`, `identity.name`, a
`lifecycle` with a well-formed `history`, and strict UTC timestamps
(`YYYY-MM-DDTHH:MM:SSZ`). Main's 0.2 fixtures already meet all of these.

## 5. Two verdicts: `ok` and `trusted`

- `ok`: the document is well formed and consistent (hashes recompute, chain
  rules hold, key proofs verify, the issuer signature verifies if the key is known).
- `trusted`: `ok`, **and** the issuer signature verified against a supplied
  trust anchor that was valid when it signed, **and** status is `live`, **and**
  (if the caller knows the newest version) this is that version.

A `sid/0.1` document can be `ok` but is **never** `trusted`: it has no issuer
signature. An unsigned 0.2 document is the same.

## 6. Status and anchoring in 0.2

- `cast`: minted, not yet in service. Never trusted.
- `live`: in service. Trusted only with a valid issuer signature.
- `suspended`, `retired`: never trusted. Nothing may follow a `retired` version.
- Anchoring (`time.anchored: true`) keeps the 0.1 rules unchanged
  (`ots_proof`, `ots_status: "complete"`, `clock_source: "okf"`). In 0.2,
  `live` does **not** require anchoring; the verdict reports `anchored`, and a
  reader that needs proof of time passes `requireAnchor` / `require_anchor`.
  *Choice for the maintainer:* whether `requireAnchor` should default to on.

## 7. Backward compatibility (the hard rules)

- `spec/sid-0.1.md`, the 0.1 fixtures and the 12 original vectors are untouched
  and give the same verdicts.
- A `sid/0.1` document is checked by **exactly** the pre-V2 rules: the 0.2
  sections (`character`, `bindings`, `profiles`, `keys`, `issuer`, `proof`) are
  only validated, and only join `acting_hash`, when `format` is `sid/0.2`.
  (Main's V2 had applied them to 0.1 documents too; that changed 0.1 behaviour.)
- A document **without** `format` is treated as 0.1 by the SID.md emitter and
  the birth event (main's V2 had switched that default to 0.2, which would
  relabel old documents). The verifier still rejects a missing `format`.
- Odù fields: required in 0.1 as before. In 0.2 they are optional but
  all-or-nothing (main's own spec says the core must work without any
  ecosystem; an influencer avatar has no Odù). *Choice for the maintainer.*

## 8. Moving a chain from 0.1 to 0.2

Upgrade = the next version in the **same chain**: same `id`, same `born_at`,
`version + 1`, `previous_hash` = hash of the 0.1 version, `format: sid/0.2`.
A chain never goes back from 0.2 to 0.1. PR #1's separate
`provenance.migrated_from` is not needed and is dropped.

If the reader does not supply the previous version, the chain link is
**unchecked** and the verdict says so (`chain: "unchecked"`); the document can
still be trusted on its issuer signature alone. *Choice for the maintainer:*
whether an unchecked chain should block `trusted`.

## 9. Smaller fixes folded in

- Canonical JSON: TypeScript now escapes U+007F (DEL) like Python always did.
  This is a 3-line change in `canonical.ts`, in its own commit, flagged
  because the brief also asked to keep that file byte-identical. No fixture or
  vector contains DEL, so no existing hash changes.
- QR card link: `card = {id, hash, format}`, `id` must start with `dna_`,
  `format` is `business-card/0.1` or `business-card/0.2`.
- Runtime `tenant`: an optional label for the operator/tenant the installation
  serves; informational, covered by the hash, never a credential.
- sid-render-adapters: its genome hash should be computed with SID canonical
  JSON (this repo's `canonicalJson`) so every implementation gets the same
  hash. Noted only; that repo is not changed here.
- PR #1's `extensions` namespace is dropped: profiles already do that job.
