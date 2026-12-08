# SID — `sid/0.2` specification

**Status:** draft. Supersedes `sid/0.1` for new certificates. `sid/0.1` documents
remain valid and must keep their exact verdict; nothing in this version
reinterprets them.

A SID is an agent birth certificate. Issuing v1 is the birth; every later version
is a mutation chained by hash. `sid/0.1` defined the certificate, the canonical
JSON hash, the acting hash and the kind-30401 birth event. `sid/0.2` adds the
universal core/profile separation, the character identity of an embodied agent,
and hashed contact/payment bindings.

Normative keywords: **MUST**, **MUST NOT**, **SHOULD**.

## 1. What changed from 0.1

| Area | 0.1 | 0.2 |
|---|---|---|
| Format string | `sid/0.1` | `sid/0.2` (0.1 still accepted) |
| Profiles | none | `profiles` declaration + declared-profile gate |
| Character | none | `character` section (hashes only) |
| Bindings | none | `bindings` section (hashes only) |
| Acting keys | identity, capabilities, memory, lifecycle, status | those five **plus** `character`, `bindings` |
| Schema | draft 2020-12, `sid/0.1` only | draft 2020-12, accepts both formats, conditional profile requirements |

Everything else — canonical JSON, `hash`, `acting_hash` mechanics, chain rules,
the secrets boundary, the birth event — is unchanged.

## 2. Universal core and optional profiles

The core MUST be usable without any part of a larger ecosystem.

Core sections: identity, genesis, time, capabilities, memory, provenance,
lifecycle, changelog, appendix, and (0.2) character and bindings.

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

## 3. Character section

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

## 4. Bindings section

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
inside `character` or `bindings`, at any depth.

## 5. Acting keys

`acting_hash` covers the authoritative acting fields:

- `identity`
- `capabilities`
- `memory`
- `lifecycle`
- `status`
- `character`
- `bindings`

Rationale (DECISIONS-2026-12-07 §1): a genome swap or a payment-binding change is
an acting change. Absent keys are skipped, so adding these two keys leaves every
`sid/0.1` `acting_hash` byte-identical.

Genesis, time, provenance, changelog and appendix remain attestation/history: a
re-anchor moves `hash` but not `acting_hash`.

## 6. Certificate hash and chain

Unchanged from `sid/0.1`:

- `hash = sha256(canonicalJson(certificate minus "hash" and "_"-prefixed keys))`
- canonical JSON: sorted keys, compact separators, Python `ensure_ascii`
  escaping, empty arrays/objects pruned bottom-up.
- v1: `previous_version: null`, `previous_hash: "none"`.
- v>1: `previous_version = version - 1`, `previous_hash` = previous `hash`.
- `verifySid(cert, previous)` MUST be given the previous version to check the link.

Character and binding tampering is therefore detected twice for a non-restamped
document: `hash` no longer matches, and `acting_hash` no longer matches. A
restamped change is a legitimately issued new acting state and MUST be carried by
a new certificate version, not silently accepted in place.

## 7. Backward compatibility

1. Every `sid/0.1` fixture and conformance vector MUST keep its exact verdict
   (ok and error) before and after 0.2. The 12 original vectors are the
   regression gate.
2. Do not silently reinterpret an old certificate: `format` selects the accepted
   shape, and 0.1 documents carry none of the 0.2 sections.
3. A verifier MUST accept both `sid/0.1` and `sid/0.2`. Only `sid/0.1` may be
   emitted for a 0.1 document; new documents SHOULD use `sid/0.2`.

## 8. JSON Schema

`schema/sid.schema.json` is draft 2020-12. It accepts both formats, declares
`character`, `bindings`, `profiles` and the three profile-specific fields, and
uses `if/then` to require a declared profile when a profile-specific field is
present.

**Implementation note:** the schema is draft 2020-12. Plain `new Ajv()` throws
`no schema with key or ref`; use `require("ajv/dist/2020")` (`Ajv2020`). Schema
validity is necessary but not sufficient — run `verifySid()` too.

## 9. Conformance

All `sid/0.1` checks apply, plus:

| # | Check |
|---|---|
| 11 | `character.genome_version` is a positive integer and `genome_hash` is 64-hex |
| 12 | every character hash field, renderer binding and reference sheet hash is 64-hex |
| 13 | each binding reference has a non-empty `kind` and a 64-hex `hash`; no secrets at any depth |
| 14 | `profiles` entries are known, versioned; profile-specific fields have their declared profile; core-only passes |
| 15 | TypeScript and Python return the same verdict for every vector in `conformance/vectors.json` |

New vectors: `core-only-valid`, `eco-profile-valid`, `undeclared-profile-field`,
`character-tamper`.

## 10. Birth event

Kind `30401`, unchanged shape. For a 0.2 certificate the `format` tag and
content carry `sid/0.2`; a non-empty `profiles` list is announced by name only.
The genome, bindings and memory locator are never in the announcement by default
— the announcement carries public identity material only.

## 11. Security boundaries

- No private keys, mnemonics, API keys, passwords or payment credentials in the
  certificate, the character section or the bindings.
- Hashes are commitments, not proofs of asset possession; the gatekeeper and the
  asset manifest remain authoritative for the bytes behind a hash.
- Profile declarations grant no permissions. Permission ceilings are enforced by
  the runtime, not by this format.
