# SID — Sovereign ID / Super Intelligence Document

**The agent birth certificate.** A versioned, hash-chained, agent-readable document whose
issuance *constitutes* an agent — identity, genesis, time, capabilities, memory, provenance,
lifecycle. In `sid/0.1` every version is meant to be anchored to a Bitcoin-based clock;
in `sid/0.2` anchoring is optional (the issuer signature says who vouches, an anchor adds
proof of when) — see `spec/sid-0.2.md` §10.

- **Format:** `sid/0.2` (draft); `sid/0.1` documents remain valid and verify unchanged
- **Companion formats:** `sid-runtime/0.2` (signed runtime statements), `helix-qr/1` (signed QR pointers)
- **File:** `SID.md` at the agent root
- **Status:** draft standard

Derived from [`card-protocol`](https://github.com/cryptonomicsed-byte/card-protocol) — the
`business-card` format stays there, for HelixMain's Business DNA cards. SID keeps the
machinery that made that protocol trustworthy (canonical JSON, the hash contract, the
version chain, the conformance suite) and changes the *object*: a card **describes** a
business to whoever reads it; a SID **constitutes** an agent.

> Before the certificate exists, there is no agent. Minting v1 is the birth.

## The one idea

A birth certificate is not a description. It is the genesis record of an identity: it says
*who*, *from what entropy*, *when — verifiably*, *with what capabilities*, *remembering what*,
*descended from whom*. Every later version is the agent's biography: the card-protocol's
`previous_hash` chain becomes a life.

## Read rules (agents)

1. Read the frontmatter first. `status: cast` means minted but not yet in service:
   untrusted for irreversible acts. Only a `live` certificate can be *trusted*.
2. Act only on a **trusted** verdict: a `sid/0.2` certificate whose issuer signature
   checks out against trust anchors *you* were given (never ones the certificate names).
   A `sid/0.1` or unsigned certificate can be well formed (`ok`) but never trusted.
3. Quote only what the certificate says. An absent or `null` field is a refusal to act, not
   an invitation to invent. A `null` parent stays `null`.
4. Cite `provenance` when asked why you are who you are.
5. You do not edit your own certificate. Growth is a new version, minted by the gatekeeper.
6. A `birth_block` with no verifiable proof is a *claim*, not a proof.

## File shape

```yaml
---
format: sid/0.2
id: sid_<slug>
version: 2
previous_version: 1            # explicit null on v1
previous_hash: <64-hex>        # "none" on v1
hash: <64-hex>                 # over the full canonical JSON; never "pending"
acting_hash: <64-hex>          # over the acting keys only
status: live                   # cast | live | suspended | retired
born_at: 2026-11-11T01:30:00Z
updated: 2026-11-11T01:30:00Z
---
```

Sections, in order (each only when present): **Identity · Issuer · Character · Genesis ·
Time · Capabilities · Keys · Bindings · Memory · Provenance · Profiles · Eco · Studio ·
NPC · Lifecycle · Changelog · Appendix · Proof**. Issuer, Character, Keys, Bindings,
Profiles (+ Eco/Studio/NPC) and Proof are optional 0.2 sections; a 0.1 document has
none of them. Proof comes last because it signs everything above it. A document
without `format` is written out as `sid/0.1`.

## What `sid/0.2` adds

- **`character`** — the canonical, renderer-independent identity of an embodied agent
  (an NPC, a studio mascot, a content creator's digital-influencer avatar):
  `genome_version`, `genome_hash`, optional manifest/voice hashes, renderer binding
  hashes and reference-sheet hashes. Geometry, textures and assets stay external.
- **`bindings`** — hashed contact and payment references (`kind` + 64-hex `hash`).
  Never a credential, never a key.
- **`keys`** — the agent's typed public keys (for example Nostr `bip340`, Meshenger
  `ed25519`), each with a proof that the agent holds it.
- **`issuer` + `proof`** — an optional issuer signature over the hash. Readers check it
  against trust anchors they supply (with key rotation, revocation and compromise), and
  get a second verdict, **`trusted`**.
- **Runtime statements** (`sid-runtime/0.2`) — signed, expiring "this installation may
  act as this agent, here, with at most these capabilities".
- **QR codes** (`helix-qr/1`) — a signed pointer to a resolver; never a key or address.
  Business codes link a card as `{id: "dna_…", hash, format: "business-card/0.x"}`.
- **Odù fields** become optional (all-or-nothing) in 0.2, so the core works with no
  ecosystem attached.
- **`profiles`** — declared optional profiles (`eco`, `studio/agency`, `game/npc`),
  each versioned. A profile-specific field (`eco`/`studio`/`npc`) without its declared
  profile is rejected; a core-only SID passes without any profile.
- **Acting keys** — `character`, `bindings` and `keys` join the acting layer for 0.2
  documents, so a genome swap, a binding change or a new key is an acting change.
  0.1 documents keep the original five acting keys.
- **Upgrade** — a 0.1 chain moves to 0.2 by issuing its next version as `sid/0.2`.

See `spec/sid-0.2.md`, and `docs/v2-design.md` for why it is shaped this way.

## The hashing contract (inherited)

- `canonicalJson(v)` — sorted keys, compact separators, Python `ensure_ascii` string escaping,
  empty arrays/objects pruned bottom-up. Byte-identical with
  `json.dumps(obj, sort_keys=True, separators=(",", ":"))`.
- `hash = sha256(canonicalJson(cert minus "hash" and any "_"-prefixed key))`; for
  `sid/0.2` also minus `proof` (the issuer's signature over that hash).
- `acting_hash = sha256(canonicalJson(cert restricted to the acting keys))`
- Acting keys: `identity`, `capabilities`, `memory`, `lifecycle`, `status`, and for
  `sid/0.2` also `character`, `bindings`, `keys`. Genesis, time, provenance, changelog
  and appendix are attestation and history — never acting state.

## Secrets never enter the certificate

`genesis.seed_hash` and `genesis.entropy_commitment` are hashes. The mnemonic, the seed and
every private key stay out. The certificate proves the seed existed; it does not carry it.
`identity.npub` is a public claim (in 0.2, proven keys live in `keys`); `identity.principal` is the gatekeeper's identity — and
per the ecosystem doctrine a Nostr key is never the whole agent identity, so the two are
recorded separately and are not interchangeable.

## The birth event (Nostr)

No birth event existed in the ecosystem (kinds in use: `30174` NIP-AE memory, `47001`–`47010`
Crucible, `24134`; `31020` is contested). SID registers **kind `30401`** — a parameterized
replaceable event keyed by `d = <sid id>` — so relays always hold the current certificate
version while history stays provable through the version chain and its anchors.

```json
{
  "kind": 30401,
  "tags": [["d", "sid_oracle-7"], ["format", "sid/0.1"], ["v", "1"], ["hash", "<64-hex>"]],
  "content": "{\"format\":\"sid/0.1\",\"id\":\"sid_oracle-7\",\"version\":1,\"hash\":\"…\",\"odu_link\":4711,\"npub\":\"npub1…\",\"status\":\"cast\",\"born_at\":\"…\"}"
}
```

The announcement carries only public identity material — never a seed, a mnemonic, a private
key, or (by default) the memory locator. See `spec/sid-0.1.md` §9. A `sid/0.2` announcement
also carries `issuer` and `proof` and an `issuer` tag (`spec/sid-0.2.md` §15).

## Contents

| Path | What |
|---|---|
| `spec/sid-0.2.md` | The current standard: core/profiles, character, bindings, keys, issuer signature, trust, runtime statements, upgrade, conformance |
| `spec/sid-0.1.md` | The original standard (still valid; kept verbatim) |
| `spec/helix-qr-1.md` | `helix-qr/1`: signed QR contact references and their resolutions |
| `docs/v2-design.md` | Plain-words design note: why sid/0.2 is shaped this way, open choices |
| `CHANGELOG.md` | What changed, per version |
| `schema/sid.schema.json` | JSON Schema 2020-12 for the certificate JSON (both formats) |
| `schema/sid-runtime-0.2.schema.json` | JSON Schema for `sid-runtime/0.2` statements |
| `schema/helix-qr-1.schema.json` | JSON Schema for `helix-qr/1` references and resolutions |
| `implementations/typescript/` | `@sid-protocol/core`: canonical JSON, SID.md emitter/parser, structural verifier (`sid`), keys, signatures (`sigs`), trust layer (`trust`), QR (`qr`), birth event, tests |
| `implementations/python/` | The Python reference: `canonical`, `sid`, `character`, `profiles`, `keys`, `sigs` (dependency-free), `trust`, `qr` |
| `conformance/fixtures/` | v0.1 minimal/full and v0.2 core-only/eco-profile certificates |
| `conformance/vectors.json` + `run_vectors.py` | Structural vectors, both formats (the 12 original 0.1 vectors are the regression gate) |
| `conformance/v0.2/` + `run_vectors_02.py` | Trust-layer vectors, signed fixtures, `trust.json`, `test-keys.json` (PUBLIC TEST KEYS), `generate.py` |
| `conformance/qr/` + `run_vectors_qr.py` | `helix-qr/1` vectors and `generate.py` |
| `schema/genome.schema.json` + `spec/genome.md` | The renderer-independent character genome that `character.genome_hash` commits to |
| `conformance/genome/` + `run_vectors_genome.py` | Genome hash and schema vectors (also used by `sid-render-adapters`) |
| `conformance/golden-0.1/` + `run_golden_01.py` | The sid/0.1 compatibility gate: fixtures and the 12 original vectors frozen from commit `756d8d8` |
| `ci/github-actions-ci.yml` | CI workflow, ready to install (move to `.github/workflows/ci.yml`): `npm test`, every Python runner, and a check that regenerated vectors do not differ |

## Code

```sh
cd implementations/typescript
npm install && npm test
```

```js
const { emitSidMd, parseSidMd, verifySid, birthEvent } = require("@sid-protocol/core/sid");
const { verify, verifyRuntime } = require("@sid-protocol/core/trust");
const { verifyReference, verifyResolution } = require("@sid-protocol/core/qr");
// verify(cert, { trust, previous, head, requireAnchor })
//   -> { ok, trusted, errors, untrusted, anchored, chain }
```

Package entry points: `.` (canonical JSON, unchanged), `./canonical`, `./sid`,
`./character`, `./profiles`, `./keys`, `./sigs`, `./trust`, `./qr`; `./dist/*` keeps
deep imports working.

```sh
python3 conformance/run_vectors.py      # structural, both formats
python3 conformance/run_vectors_02.py   # sid/0.2 trust layer
python3 conformance/run_vectors_qr.py   # helix-qr/1
python3 conformance/run_vectors_genome.py   # genome hash + schema (schema checks need `pip install jsonschema`)
python3 conformance/run_golden_01.py    # sid/0.1 compatibility gate
```

## Conformance

A SID is conformant when the schema validates **and** `verifySid()` returns `ok: true`.
Schema validity alone proves nothing about the hash or the chain. Whether to *act* on a
`sid/0.2` certificate is a separate question answered by `trust.verify()` (`trusted`).

The schema is JSON Schema **draft 2020-12**. Plain `new Ajv()` throws
`no schema with key or ref`; use `Ajv2020`:

```js
const Ajv2020 = require("ajv/dist/2020");
const validate = new Ajv2020({ strict: false }).compile(schema);
```

## License

MIT — see `LICENSE`. SID derives from `card-protocol` (MIT); the `business-card` format
remains authoritative there.
