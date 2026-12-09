/**
 * character.ts — the `character` and `bindings` sections of `sid/0.2`.
 *
 * Data-only rules, mirroring `implementations/python/character.py`:
 *   - `character` carries the canonical genome identity: a genome version and
 *     hashes. Geometry, textures and renderer assets stay external (handoff
 *     §7/§33), so this module never accepts a blob, only a hash.
 *   - `bindings` carries hashed contact and payment references. Secrets never
 *     enter the certificate (handoff §40); a binding is a hash, not a credential.
 *
 * No network, no clock, no key material — a verifier must be able to check a
 * certificate it received from someone else.
 */

import { createHash } from "crypto";
import { canonicalJson } from "./canonical";

const HEX64 = /^[0-9a-f]{64}$/;
const isHex64 = (v: any): boolean => typeof v === "string" && HEX64.test(v);
const isObject = (v: any): boolean => v !== null && typeof v === "object" && !Array.isArray(v);

/** Single-hash fields of the character section (all optional except genome_hash). */
export const CHARACTER_HASH_FIELDS = ["genome_hash", "manifest_hash", "voice_profile_hash"] as const;
export const CHARACTER_HASH_LIST_FIELDS = ["reference_sheet_hashes"] as const;
export const BINDING_KINDS = ["contact", "payment"] as const;

/** Validate a character section. Returns every problem found, not the first. */
export function validateCharacter(c: any): string[] {
  const errors: string[] = [];
  if (!isObject(c)) return ["character must be an object"];

  if (!Number.isInteger(c.genome_version) || c.genome_version < 1)
    errors.push("character.genome_version must be a positive integer");
  if (!isHex64(c.genome_hash)) errors.push("character.genome_hash must be 64-hex");

  for (const k of CHARACTER_HASH_FIELDS) {
    if (k === "genome_hash") continue;
    if (c[k] !== undefined && c[k] !== null && !isHex64(c[k]))
      errors.push(`character.${k} must be 64-hex`);
  }

  if (c.renderer_bindings !== undefined) {
    if (!isObject(c.renderer_bindings)) {
      errors.push("character.renderer_bindings must be an object");
    } else {
      for (const name of Object.keys(c.renderer_bindings)) {
        if (!isHex64(c.renderer_bindings[name]))
          errors.push(`character.renderer_bindings.${name} must be 64-hex`);
      }
    }
  }

  for (const k of CHARACTER_HASH_LIST_FIELDS) {
    if (c[k] === undefined) continue;
    if (!Array.isArray(c[k])) {
      errors.push(`character.${k} must be an array of 64-hex hashes`);
    } else {
      c[k].forEach((h: any, i: number) => {
        if (!isHex64(h)) errors.push(`character.${k}[${i}] must be 64-hex`);
      });
    }
  }

  return errors;
}

/** Validate a bindings section: hashed references only, never a credential. */
export function validateBindings(b: any): string[] {
  const errors: string[] = [];
  if (!isObject(b)) return ["bindings must be an object"];

  for (const kind of BINDING_KINDS) {
    if (b[kind] === undefined) continue;
    if (!Array.isArray(b[kind])) {
      errors.push(`bindings.${kind} must be an array of binding references`);
      continue;
    }
    b[kind].forEach((ref: any, i: number) => {
      if (!isObject(ref)) {
        errors.push(`bindings.${kind}[${i}] must be an object`);
        return;
      }
      if (typeof ref.kind !== "string" || !ref.kind)
        errors.push(`bindings.${kind}[${i}].kind must be a non-empty string`);
      if (!isHex64(ref.hash)) errors.push(`bindings.${kind}[${i}].hash must be 64-hex`);
      if (ref.provider !== undefined && typeof ref.provider !== "string")
        errors.push(`bindings.${kind}[${i}].provider must be a string`);
    });
  }

  return errors;
}

// ── genome hash ──────────────────────────────────────────────────────────────
/** SID canonical JSON of a genome document. Unlike `canonicalHash` it keeps
 *  every key (a genome has no `hash` field to leave out). */
export function genomeCanonicalJson(genome: any): string {
  return canonicalJson(genome);
}

/** The hash `character.genome_hash` commits to: sha256 of the genome's SID
 *  canonical JSON, bare lowercase hex. */
export function genomeHash(genome: any): string {
  return createHash("sha256").update(canonicalJson(genome), "utf8").digest("hex");
}
