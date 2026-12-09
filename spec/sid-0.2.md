# SID — `sid/0.2` specification

**Status:** draft. Supersedes `sid/0.1` for new certificates. `sid/0.1` documents
remain valid and keep their exact verdict; nothing in this version reinterprets
them. Design notes and the reasons behind each choice: `docs/v2-design.md`.

A SID is an agent birth certificate. Issuing v1 is the birth; every later version
is a mutation chained by hash. `sid/0.1` defined the certificate, the canonical
JSON hash, the acting hash and the kind-30401 birth event. `sid/0.2` adds:

- the universal core/profile separation (`profiles`);
- the character identity of an embodied agent (`character`) — for example a
  game NPC, a studio mascot or a content creator's digital-influencer avatar;
- hashed contact/payment references (`bindings`);
- typed public keys with proof of possession (`keys`);
- an issuer signature (`issuer` + `proof`) checked against trust anchors the
  **reader** supplies, and a second verdict, `trusted`;
- signed runtime statements (`sid-runtime/0.2`);
- signed QR pointers (`helix-qr/1`, separate spec: `helix-qr-1.md`).

Everything new is optional except where §2 says otherwise. An unsigned `sid/0.2`
document is still valid (`ok`); it can just never be `trusted`.

Normative keywords: **MUST**, **MUST NOT**, **SHOULD**.

## 1. What changed from 0.1

| Area | 0.1 | 0.2 |
|---|---|---|
| Format string | `sid/0.1` | `sid/0.2` (0.1 still accepted) |
| Odù fields | required | optional, all-or-nothing (§2) |
| Profiles | none | `profiles` declaration + declared-profile gate (§3) |
| Character | none | `character` section, hashes only (§4) |
| Bindings | none | `bindings`: hashed contact/payment references (§5) |
| Keys | none | `keys`: typed public keys with proof of possession (§6) |
| Issuer signature | none | optional `issuer` + `proof` (§7) |
| Verdicts | `ok` | `ok` and `trusted` (§8) |
| Acting keys | identity, capabilities, memory, lifecycle, status | those five **plus** `character`, `bindings`, `keys` (§9) |
| Hash | everything minus `hash`, `_` keys | also minus `proof` (§9) |
| Runtime | none | `sid-runtime/0.2` statements (§12) |
| SID.md | identity … lifecycle | adds Issuer, Keys and Proof sections (§14) |
| Birth event | 0.1 content | adds `issuer`, `proof` and an `issuer` tag (§15) |

Canonical JSON, `acting_hash` mechanics, the chain link and the secrets boundary
of 0.1 are unchanged.

## 2. Required fields in 0.2

On top of the 0.1 core (`format`, `id`, `version`, `hash`, `acting_hash`,
`status`, `born_at`, `identity` with `type: "agent"`), a `sid/0.2` document MUST have:

- `updated`;
- `identity.name` (non-empty);
- `lifecycle` with a `state`, and a `history` (if present) of `{state, at}`;
- timestamps (`born_at`, `updated`, `lifecycle.history[].at`, `keys[].added_at`) in
  RFC 3339 UTC with whole seconds: `YYYY-MM-DDTHH:MM:SSZ`. String order is then
  time order, which the trust rules rely on;
- `updated` not earlier than `born_at`;
- `identity.parent`, if present and not null, a SID id.

**Odù fields.** In `sid/0.1`, `identity.odu_primary`, `odu_secondary` and
`odu_link` are required. In `sid/0.2` they are optional, because the core MUST be
usable without any part of a larger ecosystem (§3): a creator's avatar has no Odù
reading. They are all-or-nothing: if any of the three is present, all three MUST
be present and consistent exactly as in 0.1 (`odu_link = odu_primary << 8 |
odu_secondary`), and `identity.calabash`, if present, MUST agree with them.

## 3. Universal core and optional profiles

The core MUST be usable without any part of a larger ecosystem.

Core sections: identity, genesis, time, capabilities, memory, provenance,
lifecycle, changelog, appendix, and (0.2) character, bindings, keys, issuer and proof.

Optional profiles, declared in `profiles`:

```json
"profiles": {
  "eco": { "version": "0.1" }
}
```

Rules:

1. `profiles`, when present, MUST be an object with at least one entry.
2. Every name MUST be one of `eco`, `studio/agency`, `game/npc`. An unknown name
   is an error, never silently ignored — a typo must not disable the gate.
3. Every value MUST be an object with a non-empty `version` string.
4. A profile-specific top-level field requires its declared profile:

   | Profile | Field |
   |---|---|
   | `eco` | `eco` |
   | `studio/agency` | `studio` |
   | `game/npc` | `npc` |

   A field present without the matching declaration MUST be rejected.
5. A core-only certificate MUST verify with no `profiles` and no
   profile-specific fields.

## 4. Character section

`character` is the canonical, renderer-independent identity of an embodied agent
(handoff §7/§11/§33). Geometry, textures, rigs, reference sheets and renderer
assets stay **external**; only their hashes enter the certificate.

```json
"character": {
  "genome_version": 1,
  "genome_hash": "<64-hex>",
  "manifest_hash": "<64-hex>",
  "renderer_bindings": { "vrm": "<64-hex>", "flux": "<64-hex>" },
  "voice_profile_hash": "<64-hex>",
  "reference_sheet_hashes": ["<64-hex>"]
}
```

Required: `genome_version` (integer ≥ 1), `genome_hash` (64 lowercase hex).

Optional: `manifest_hash`, `voice_profile_hash` (64-hex or null);
`renderer_bindings` (object, renderer name → 64-hex); `reference_sheet_hashes`
(array of 64-hex). Unknown keys are allowed for forward compatibility.

A model-specific LoRA or adapter is a rendering aid, not the authoritative
identity: it is referenced by hash under `renderer_bindings`, never inlined.

**Computing `genome_hash`.** Producers SHOULD compute `genome_hash` (and every other
hash of a JSON document in this section) as `sha256` of the document's SID
canonical JSON (§9), so that every implementation gets the same hash for the
same genome. (Note: `sid-render-adapters` currently hashes the genome its own
way; it should move to SID canonical JSON. That repo is not changed by this spec.)

Digital-influencer avatars and other creator characters use exactly this section:
the genome, voice profile and reference sheets stay with the creator, their hashes
go into the certificate, and the issuer signature (§7) tells a platform the avatar
really comes from that creator's studio.

The genome document `genome_hash` commits to, and the exact hashing rule, are in `spec/genome.md` (schema: `schema/genome.schema.json`).

## 5. Bindings section

`bindings` carries **hashed** contact and payment references (handoff §19, §40).
A binding is a hash, not a credential: emails, phone numbers, account numbers and
card data MUST NOT appear.

```json
"bindings": {
  "contact": [ { "kind": "email", "hash": "<64-hex>" } ],
  "payment": [ { "kind": "account", "provider": "stripe", "hash": "<64-hex>" } ]
}
```

Required per reference: `kind` (non-empty string), `hash` (64 lowercase hex).
Optional: `provider` (string). Both lists are optional.

`seed`, `mnemonic`, `private_key`, `nsec` and `secret` are forbidden anywhere
inside `character` or `bindings`, at any depth (and §11 forbids secret-named keys
anywhere in a 0.2 document).

`bindings` are **not** keys. Public keys that speak for the agent live in `keys` (§6).

## 6. Keys

`keys` lists the public keys that may speak for the agent — for example its Nostr
key and its Meshenger LAN key. (Called `bindings` in an earlier draft, PR #1; renamed
because `bindings` already means hashed contact/payment references in §5.)

```json
"keys": [
  { "id": "nostr-main", "type": "nostr", "alg": "bip340",
    "public_key": "<64-hex>", "added_at": "2026-11-12T09:00:00Z",
    "purposes": ["messaging", "call-signaling"], "proof": "<128-hex>" }
]
```

Rules:

1. `id` is a slug (`^[a-z0-9][a-z0-9-]*$`), unique within the document.
2. `type` is a slug. A `nostr` key MUST use `bip340`; a `meshenger` key MUST use
   `ed25519`. Other types may use either suite.
3. `alg` is `ed25519` or `bip340` (§7); `public_key` is 32 bytes, 64 lowercase hex.
4. `purposes`, if present, is an array of strings (informational).
5. `proof` is the key's own signature over the **key message**

   ```
   sid/0.2\nbind\n<sid id>\n<key id>\n<alg>\n<public_key>
   ```

   so a key cannot be copied into another agent's certificate, and nobody can
   list a key they do not hold. A proof that does not verify is an **error**.

An upgraded 0.1 document keeps its `identity.npub` as a plain claim; it does not
become a key, because an upgrade cannot supply the key holder's proof.

## 7. Issuer and signature

```json
"issuer": { "id": "issuer:helix-root", "kid": "root-1" },
"proof":  { "alg": "ed25519", "signature": "<128-hex>" }
```

- `issuer` and `proof` are optional, but come **as a pair**: one without the
  other is an error.
- `issuer.id` names who vouches for the agent; `issuer.kid` which of its keys signed.
- `proof.signature` is the issuer's signature over the **issue message**
  `"<format>\nissue\n<hash>"` (format = `sid/0.2`, or `sid-runtime/0.2` for a
  runtime statement).
- `identity.issuer` (a free-text label from 0.1) is never proof. When both are
  present it MUST equal `issuer.id`.

Two signature suites. Public keys are 32 bytes and signatures 64 bytes, lowercase hex.

| `alg` | scheme | signed bytes |
|---|---|---|
| `ed25519` | RFC 8032 Ed25519 | the UTF-8 message |
| `bip340` | BIP-340 Schnorr over secp256k1, x-only key | SHA-256 of the UTF-8 message |

Messages start with the format and a purpose line, so a signature made for one
purpose cannot be replayed for another. A verifier that does not implement a suite
reports the signature as failing; it never skips the check.

## 8. Two verdicts: `ok` and `trusted`

- **`ok`** — the document is well formed and internally consistent: the 0.1 rules
  and §2–§7, §9–§11 hold, every key proof verifies, and the issuer signature
  verifies if its key is known.
- **`trusted`** — `ok`, **and** the issuer signature verified against a trust
  anchor the reader supplied, with a key that was valid when it signed, **and**
  `status` is `live`, **and** (if the reader knows the newest version) this is
  that version. Software MUST act only on `trusted`.

A `sid/0.1` document, or an unsigned `sid/0.2` document, can be `ok` but is never
`trusted`. The verdict also reports `untrusted` (the reasons it is not trusted),
`anchored` (§10) and `chain` (§11).

### Trust anchors

Supplied by the reader, out of band. Never read from the certificate.

```json
{ "issuers": { "<issuer id>": { "keys": [
  { "kid": "root-1", "alg": "ed25519", "public_key": "<64-hex>",
    "not_before": "2026-01-01T00:00:00Z", "not_after": null,
    "revoked_at": null, "compromised": false } ] } } }
```

The issuer check, in order:

1. `issuer` and `proof` are well formed, else **error**.
2. No anchors, unknown issuer, or unknown `kid` → **not trusted** (not an error:
   the document may be genuine; the reader just cannot tell).
3. `proof.alg` differs from the key's `alg`, or the signature does not verify →
   **error**. A signature that fails under a known key is a forgery.
4. The key is `compromised` → **not trusted**, whatever the date.
5. The signing time (`updated` for a certificate, `issued_at` for a runtime
   statement) is before `not_before`, at or after `not_after`, or at or after
   `revoked_at` → **not trusted**.

**Rotation** is adding a key with a later `not_before`; old signatures stay valid.
**Revocation** sets `revoked_at`; signatures dated before it stay valid.
**Compromise** sets `compromised`, because a stolen key can sign any date:
everything it signed stops being trusted and must be re-issued under another key.

**Knowing the head.** A suspended or retired agent still has older `live` versions
in circulation. A reader that knows the newest version (from a registry, a relay or
the issuer) passes it as `head: {version, hash}`; any other version is then not
trusted. A reader with no source for the head is trusting that its copy is current.

## 9. Hashes and acting keys

- `hash = sha256(canonicalJson(document minus "hash", "proof" and "_"-prefixed keys))`.
  Leaving out `proof` is new in 0.2 (the proof signs the hash, so it cannot be
  inside it). For `sid/0.1`, `hash` is computed exactly as before.
- Canonical JSON: sorted keys, compact separators, Python `ensure_ascii` escaping
  (every character outside space..`~` is `\uXXXX`-escaped, DEL U+007F included),
  empty arrays/objects pruned bottom-up, integral floats written as integers.
- `acting_hash` covers, when present: `identity`, `capabilities`, `memory`,
  `lifecycle`, `status`, `character`, `bindings`, `keys`. A genome swap, a payment
  binding change or a new key is an acting change (DECISIONS-2026-12-07 §1).
- The 0.2 acting keys are used **only** when `format` is `sid/0.2`. A `sid/0.1`
  document's `acting_hash` covers the original five keys, exactly as before.

Genesis, time, provenance, changelog and appendix remain attestation/history: a
re-anchor moves `hash` but not `acting_hash`.

## 10. Status and anchoring

| `status` | meaning in 0.2 | can be trusted? |
|---|---|---|
| `cast` | minted, not yet in service | no |
| `live` | in service | yes, with a valid issuer signature |
| `suspended` | temporarily out of service | no |
| `retired` | permanently out of service; nothing may follow it | no |

`lifecycle.state` MUST equal `status`.

**Anchoring** keeps the 0.1 rules unchanged: `time.anchored: true` requires
`time.ots_proof`, `time.ots_status: "complete"` and `time.clock_source: "okf"`.
In 0.2, `live` does **not** require anchoring: an issuer signature already says
who vouches for the agent, and many uses (for example a creator's avatar) have no
Bitcoin time proof. The verdict reports `anchored`; a reader that needs proof of
time passes `requireAnchor` (`require_anchor`), and an unanchored document is then
not trusted. Whether that option should default to on is an open question for the
maintainer (`docs/v2-design.md` §6).

## 11. Chain, upgrade and migration

Chain rules are those of 0.1: v1 has `previous_version: null` and
`previous_hash: "none"`; later versions name the previous version number and hash.

When the previous version is supplied, a 0.2 verifier also requires:

- the previous version matches its own `hash` (otherwise the link proves nothing);
- the same `id` and `born_at`;
- if the previous version was signed: this one is signed too, by the same
  `issuer.id` (the issuer's key may rotate, the issuer may not change — handing an
  agent to another issuer is a retirement plus a new SID naming it as `parent`);
- `updated` not earlier than the previous version's;
- `lifecycle.history` extends the previous history without rewriting it;
- the previous version is not `retired`.

**Upgrading from 0.1.** A 0.1 chain moves to 0.2 by issuing the **next version in
the same chain** with `format: "sid/0.2"`: same `id` and `born_at`, `version + 1`,
`previous_hash` = the 0.1 hash. All 0.1 fields may be kept. A chain never steps back:
a `sid/0.1` version MUST NOT follow a `sid/0.2` version. (An earlier draft used a
separate `provenance.migrated_from` link and a new chain; that is not part of 0.2.)

**Unchecked links.** If the reader does not supply the previous version, the link —
including an upgrade from 0.1 — is **unchecked**: the verdict says
`chain: "unchecked"`, and the document can still be `trusted` on its issuer
signature alone. A reader that must know the whole history SHOULD fetch and supply
each previous version. Whether an unchecked chain should block `trusted` is an
open question for the maintainer.

## 12. Runtime statements — `sid-runtime/0.2`

```json
{
  "format": "sid-runtime/0.2",
  "sid": "sid_santinos-agent",
  "runtime_id": "agent-voice-santinos",
  "adapter": { "kind": "agent-voice", "version": "0.1.0" },
  "tenant": "tenant:santinos",
  "endpoints": [
    { "type": "nostr", "address": "wss://relay.example", "key": "nostr-main" },
    { "type": "meshenger-lan", "address": "192.0.2.10:10001", "key": "lan-main" },
    { "type": "sip", "address": "sip:95001@pbx.example" }
  ],
  "capabilities": ["kb.search", "call.transfer"],
  "issued_at": "2026-11-13T00:00:00Z",
  "expires_at": "2026-12-13T00:00:00Z",
  "issuer": { "id": "<issuer id>", "kid": "<key id>" },
  "hash": "<64-hex>",
  "proof": { "alg": "ed25519", "signature": "<128-hex>" }
}
```

A runtime statement says: this installation may act as this agent, at these
endpoints, with at most these capabilities, until it expires. It is kept separate
from the certificate so a runtime can move without a new identity version. Rules:

- The certificate it names MUST itself be `ok`; its untrusted reasons carry over.
- It is signed by the **certificate's issuer** (same `issuer.id`). A runtime
  statement for an unsigned certificate (or a `sid/0.1` one) is therefore an error.
- `endpoints[].type` is one of `nostr`, `meshenger-lan`, `sip`, `a2a`, `mcp`,
  `https`. A `nostr` endpoint MUST name a `nostr` key and a `meshenger-lan`
  endpoint a `meshenger` key, by `key` = an id in the certificate's `keys`. An
  endpoint never uses a key of another protocol's type.
- `capabilities` is a subset of the certificate's `capabilities.permissions`.
- `tenant` (optional, string or null): a label for the operator or tenant this
  installation serves, for example `tenant:santinos`. It is informational only:
  covered by the hash and the signature, never checked against anything, and never
  a credential.
- `hash` covers everything except `hash`, `proof` and `_`-prefixed keys.
- It is trusted only between `issued_at` (inclusive) and `expires_at` (exclusive).
  A reader with no clock cannot trust it.

Keep lifetimes short. A runtime is revoked early by suspending the agent or by not
renewing; there is no separate revocation list.

Schema: `schema/sid-runtime-0.2.schema.json`.

## 13. QR codes

`helix-qr/1` (spec: `helix-qr-1.md`, schema: `schema/helix-qr-1.schema.json`) is a
signed pointer to a resolver that serves this certificate and a runtime statement.
It never carries a key, an address or a secret. A business QR code links a
card-protocol business card as `{id: "dna_…", hash, format: "business-card/0.1" |
"business-card/0.2"}`.

## 14. SID.md layout

SID.md is the human-readable form; every section rides losslessly in a
`<!-- sid:<key>@1 {json} -->` comment. Frontmatter is unchanged (`format`, `id`,
`version`, `previous_version`, `previous_hash`, `hash`, `acting_hash`, `status`,
`born_at`, `updated`). Sections, in order, each only when present:

Identity · **Issuer** · Character · Genesis · Time · Capabilities · **Keys** ·
Bindings · Memory · Provenance · Profiles · Eco · Studio · NPC · Lifecycle ·
Changelog · Appendix · **Proof**

`Proof` comes last because it signs everything above it. A document without
`format` is emitted as `sid/0.1` (the pre-0.2 shape); the verifier still rejects a
missing `format`.

## 15. Birth event

Kind `30401`, unchanged shape. For a 0.2 certificate the `format` tag and content
carry `sid/0.2`; a non-empty `profiles` list is announced by name only; `issuer`
and `proof` are copied into the content (so a reader with trust anchors can check
the announcement on its own) and an `["issuer", <issuer id>]` tag is added.
`odu_link` is `null` when the document has no Odù fields. The genome, bindings,
keys and memory locator are never in the announcement by default. A document
without `format` is announced as `sid/0.1`.

## 16. Backward compatibility

1. Every `sid/0.1` fixture and conformance vector MUST keep its exact verdict
   (ok and error). The 12 original vectors are the regression gate.
2. `format` selects the rules. A `sid/0.1` document is checked by exactly the 0.1
   rules: the 0.2 sections and rules (§2–§7, §9 acting keys, §11 extra chain
   checks) apply only when `format` is `sid/0.2`.
3. A verifier MUST accept both `sid/0.1` and `sid/0.2`. Only `sid/0.1` may be
   emitted for a 0.1 document; new documents SHOULD use `sid/0.2`.
4. Unsigned `sid/0.2` documents from before the issuer signature existed keep
   their `hash` and `acting_hash` (absent keys are skipped) and stay `ok`.

## 17. JSON Schema

`schema/sid.schema.json` is draft 2020-12 and accepts both formats. The 0.2-only
sections (`character`, `bindings`, `profiles`, profile fields, `issuer`, `proof`,
`keys`) and the 0.2 required fields are described inside an `if format = sid/0.2`
branch, so a 0.1 document is held to the 0.1 shape only. Odù fields are required
for 0.1 and all-or-nothing otherwise.

**Implementation note:** use `require("ajv/dist/2020")` (`Ajv2020`). Schema
validity is necessary but not sufficient — run `verifySid()` and `trust.verify()`.

## 18. Conformance

All `sid/0.1` checks apply, plus:

| # | Check |
|---|---|
| 11 | `character.genome_version` is a positive integer and `genome_hash` is 64-hex |
| 12 | every character hash field, renderer binding and reference sheet hash is 64-hex |
| 13 | each binding reference has a non-empty `kind` and a 64-hex `hash`; no secrets at any depth |
| 14 | `profiles` entries are known, versioned; profile-specific fields have their declared profile; core-only passes |
| 15 | TypeScript and Python return the same verdict for every vector in `conformance/vectors.json` |
| 16 | §2 required fields and timestamps; Odù all-or-nothing |
| 17 | every key's proof of possession verifies; nostr→bip340, meshenger→ed25519 |
| 18 | issuer/proof pair; issuer check order of §8; `trusted` only when live and current |
| 19 | chain rules of §11; no 0.2 → 0.1 step |
| 20 | runtime statements per §12 |
| 21 | TypeScript and Python agree on every vector in `conformance/v0.2/vectors.json` and `conformance/qr/vectors.json` |

Vector files: `conformance/vectors.json` (structural, both formats),
`conformance/v0.2/vectors.json` (trust layer), `conformance/qr/vectors.json`
(helix-qr/1). All keys in the vector files are PUBLIC TEST KEYS.

## 19. Security boundaries

- No private keys, mnemonics, API keys, passwords or payment credentials anywhere
  in a 0.2 document: a key named `seed`, `mnemonic`, `private_key`, `nsec`,
  `secret` or `secret_key` at any depth is an error.
- Trust comes from the reader's anchors, never from the document. A document
  cannot make itself trusted.
- Hashes are commitments, not proofs of asset possession; the gatekeeper and the
  asset manifest remain authoritative for the bytes behind a hash.
- Profile declarations grant no permissions. Permission ceilings are enforced by
  the runtime, not by this format.
- `not_before`/`revoked_at` protect against a retired key, not a stolen one; mark
  stolen keys `compromised`.
- The signing functions in this repository exist for tooling and fixtures; the
  Python suites are not constant-time. Issuers sign in their own keystore.
