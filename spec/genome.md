# Character genome — `sid-character-genome/0.1-draft`

**Status:** draft. The genome lives in `sid` for now; the separate `sid-character-engine`
repository the ecosystem registry lists does not exist. If it is ever created, it owns the
genome and this file becomes a pointer.

The `character` section of a `sid/0.2` certificate (spec/sid-0.2.md §4) carries *hashes*
only. `character.genome_hash` is the hash of a **genome document**: a JSON object that
describes one character in a way that does not depend on any renderer. The genome itself
is not stored in the certificate.

## Fields

Schema: `schema/genome.schema.json`. Only what every renderer needs is constrained.

| field | rule |
|---|---|
| `schema_version` | required, non-empty string |
| `age` | optional integer, **at least 20**. A genome that states a lower age is refused |
| `manifest_hash` | optional, bare lowercase SHA-256 hex; same value as `character.manifest_hash`. A Tier B LoRA must match it |
| `face`, `hair`, `skin`, `body`, `canonical_parameters`, `geometry`, `textures`, `rig`, `expressions`, `voice`, `rendering_adapters`, `verification_thresholds` | optional objects, contents not constrained |
| anything else | passes through untouched; a reader must neither reject nor interpret it |

## The genome hash

```
genome_hash = sha256( SID canonical JSON of the genome ), bare lowercase hex
```

SID canonical JSON is the same rule set as the certificate hash (spec/sid-0.2.md §9):
keys sorted, compact separators, every non-ASCII character and DEL (U+007F) written as a
`\uXXXX` escape, empty arrays and objects removed, integral floats written as integers.
Unlike the certificate hash, **no key is left out**: a genome has no `hash` field.

`character.genome_hash` MUST equal this value for the genome the character was cast from.
Reference code: `genomeHash` (`implementations/typescript/src/character.ts`) and
`genome_hash` (`implementations/python/character.py`). Shared vectors:
`conformance/genome/vectors.json`. Any renderer-side library that hashes a genome
(for example `sid-render-adapters`) must reproduce those vectors.

## What is not decided here

- Section contents (what exactly goes in `face`, `rig`, …) belong to whoever owns the genome
  engine. This draft fixes only the age floor, the version field, the manifest hash and the
  hashing rule.
- Which renderer or model reads which section is outside the standard.
