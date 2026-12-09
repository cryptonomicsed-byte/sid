/**
 * keys.ts — `keys`, the typed public keys of a `sid/0.2` certificate.
 *
 * Each entry names one public key that may speak for the agent (for example
 * its Nostr key or its Meshenger LAN key) and carries a proof of possession:
 * the key itself signs
 *
 *     sid/0.2\nbind\n<sid id>\n<key id>\n<alg>\n<public_key>
 *
 * so a key cannot be copied into another agent's certificate, and a key the
 * agent does not hold cannot be listed. Not to be confused with `bindings`
 * (character.ts): those are hashed references to contact and payment records.
 * Mirrors `implementations/python/keys.py`.
 */
import * as sigs from "./sigs";

/** Key types whose algorithm is fixed by their protocol. */
export const KEY_ALG: Record<string, string> = { nostr: "bip340", meshenger: "ed25519" };

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;
const TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const isObj = (v: any): boolean => v !== null && typeof v === "object" && !Array.isArray(v);

/** The message a key signs to prove the agent holds it. */
export function keyMessage(sidId: string, key: any): string {
  return ["sid/0.2", "bind", sidId, String(key?.id), String(key?.alg), String(key?.public_key)].join("\n");
}

/** Mint a key entry (tooling and fixtures only; real agents sign in their own keystore). */
export function makeKey(
  sidId: string, keyId: string, type: string, alg: string, secretHex: string,
  addedAt: string, purposes?: string[],
): any {
  const key: any = { id: keyId, type, alg, public_key: sigs.publicKey(alg, secretHex), added_at: addedAt };
  if (purposes && purposes.length) key.purposes = [...purposes];
  key.proof = sigs.sign(alg, secretHex, keyMessage(sidId, key));
  return key;
}

/** Validate `keys`. Returns every error. */
export function validateKeys(sidId: any, keys: any): string[] {
  const errors: string[] = [];
  const add = (e: string) => errors.push(e);
  if (!Array.isArray(keys)) return ["keys must be an array"];
  const seen = new Set<string>();
  keys.forEach((k: any, i: number) => {
    const where = `keys[${i}]`;
    if (!isObj(k)) {
      add(`${where} must be an object`);
      return;
    }
    if (typeof k.id !== "string" || !SLUG_RE.test(k.id)) add(`${where}.id must be a slug`);
    else if (seen.has(k.id)) add(`${where}.id ${k.id} is used twice`);
    else seen.add(k.id);
    if (typeof k.type !== "string" || !SLUG_RE.test(k.type)) add(`${where}.type must be a slug`);
    if (!(sigs.ALGS as readonly string[]).includes(k.alg)) add(`${where}.alg must be one of ${sigs.ALGS.join("|")}`);
    else if ((KEY_ALG[k.type] ?? k.alg) !== k.alg) add(`${where}: a ${k.type} key must use ${KEY_ALG[k.type]}`);
    if (typeof k.public_key !== "string" || !HEX64.test(k.public_key)) add(`${where}.public_key must be 64-hex`);
    if (typeof k.added_at !== "string" || !TIME_RE.test(k.added_at)) add(`${where}.added_at must be RFC 3339 UTC`);
    if (k.purposes !== undefined && (!Array.isArray(k.purposes) || k.purposes.some((p: any) => typeof p !== "string"))) {
      add(`${where}.purposes must be an array of strings`);
    }
    if (typeof k.proof !== "string" || !HEX128.test(k.proof)) add(`${where}.proof must be a 128-hex signature`);
    else if (!sigs.verify(String(k.alg), String(k.public_key), keyMessage(String(sidId), k), k.proof)) {
      add(`${where}: proof of possession does not verify`);
    }
  });
  return errors;
}
