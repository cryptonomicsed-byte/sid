/**
 * trust.ts — the sid/0.2 trust layer: issuer signatures, trust anchors,
 * the newest-version check, and signed runtime statements.
 *
 * sid.ts decides whether a document is `ok` (well formed and consistent).
 * This module decides whether it is `trusted`:
 *
 *   ok       sid.ts found no error, every key proof verified, and the issuer
 *            signature verified if its key is known.
 *   trusted  ok, AND the issuer signature verified against a trust anchor the
 *            READER supplied, with a key that was valid when it signed, AND
 *            status is live, AND (if the reader knows the newest version)
 *            this is that version. Act only on `trusted`.
 *
 * A sid/0.1 document, or an unsigned sid/0.2 document, can be ok but never
 * trusted. Mirrors implementations/python/trust.py rule for rule;
 * conformance/v0.2/vectors.json is the shared proof.
 */
import { createHash } from "crypto";
import { canonicalJson } from "./canonical";
import * as sid from "./sid";
import * as sigs from "./sigs";

export const RUNTIME_FORMAT = "sid-runtime/0.2";
/** Endpoint types that must be reached through a key of a matching type. */
export const ENDPOINT_KEY: Record<string, string> = { nostr: "nostr", "meshenger-lan": "meshenger" };
export const ENDPOINT_TYPES = ["nostr", "meshenger-lan", "sip", "a2a", "mcp", "https"];

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;
const isObj = (v: any): boolean => v !== null && typeof v === "object" && !Array.isArray(v);
const isTime = (v: any): boolean => typeof v === "string" && sid.TIME_RE.test(v);

export interface Verdict {
  ok: boolean;
  trusted: boolean;
  errors: string[];
  untrusted: string[];
  /** time.anchored === true (the 0.1 anchoring rules then hold, or ok is false). */
  anchored?: boolean;
  /** null for v1; "verified" when the previous version was supplied and links;
   *  "unchecked" when it was not supplied. */
  chain?: "verified" | "unchecked" | null;
}

export interface VerifyOptions {
  trust?: any;
  previous?: any;
  head?: { version: number; hash: string } | null;
  /** Treat an unanchored document as untrusted. Default false. */
  requireAnchor?: boolean;
}

/** Canonical JSON of any object (no key excluded). */
export const canon = (obj: any): string => canonicalJson(obj);

/** Hash of a signed document (certificate, runtime statement, QR document):
 *  everything except `hash`, `proof` and "_" keys. Equal to sid.sidHash for
 *  sid/0.2 certificates. */
export function docHash(doc: any): string {
  const body: any = {};
  for (const k of Object.keys(doc)) if (k !== "hash" && k !== "proof" && k.charAt(0) !== "_") body[k] = doc[k];
  return createHash("sha256").update(canonicalJson(body), "utf8").digest("hex");
}

export const issueMessage = sid.issueMessage;

/** Stamp hashes and the issuer proof (tooling and fixtures; production issuers
 *  sign in their own keystore). A sid/0.2 certificate gets v1 defaults and
 *  acting_hash first. sid/0.1 cannot be signed: upgrade it first. */
export function signDocument(doc: any, alg: string, secretHex: string): any {
  if (doc && doc.format === sid.FORMAT_0_1) throw new Error("sid/0.1 has no issuer signature; upgrade to sid/0.2 first");
  let out = JSON.parse(JSON.stringify(doc));
  delete out.proof;
  if (out.format === sid.FORMAT_0_2) out = sid.finalizeSid(out);
  else out.hash = docHash(out);
  out.proof = { alg, signature: sigs.sign(alg, secretHex, issueMessage(out.format, out.hash)) };
  return out;
}

/** Check the issuer signature of a document against reader-supplied anchors. */
export function issuerCheck(doc: any, trust: any, signedAt: any): { errors: string[]; untrusted: string[]; verified: boolean } {
  const errors: string[] = [];
  const untrusted: string[] = [];
  const done = (verified: boolean) => ({ errors, untrusted, verified });
  const issuer = doc.issuer;
  const proof = doc.proof;
  if (!isObj(issuer) || typeof issuer.id !== "string" || !issuer.id || typeof issuer.kid !== "string" || !issuer.kid) {
    errors.push("issuer must be {id, kid}");
    return done(false);
  }
  if (!isObj(proof) || !(sigs.ALGS as readonly string[]).includes(proof.alg)
      || typeof proof.signature !== "string" || !HEX128.test(proof.signature)) {
    errors.push("proof must be {alg, signature} with a supported alg and a 128-hex signature");
    return done(false);
  }
  if (!isObj(trust) || !isObj(trust.issuers)) {
    untrusted.push("no trust anchors supplied");
    return done(false);
  }
  const anchor = trust.issuers[issuer.id];
  if (!isObj(anchor)) {
    untrusted.push(`issuer ${issuer.id} is not a trust anchor`);
    return done(false);
  }
  const key = (Array.isArray(anchor.keys) ? anchor.keys : []).find((k: any) => isObj(k) && k.kid === issuer.kid);
  if (!key) {
    untrusted.push(`issuer ${issuer.id} has no key ${issuer.kid}`);
    return done(false);
  }
  if (key.alg !== proof.alg) {
    errors.push("proof.alg does not match the issuer key");
    return done(false);
  }
  if (!sigs.verify(proof.alg, key.public_key, issueMessage(String(doc.format), String(doc.hash)), proof.signature)) {
    errors.push("issuer signature does not verify");
    return done(false);
  }
  // The signature is genuine; was the key allowed to make it?
  if (key.compromised === true) {
    untrusted.push(`issuer key ${issuer.kid} is marked compromised`);
    return done(false);
  }
  if (isTime(signedAt)) {
    if (isTime(key.not_before) && signedAt < key.not_before) {
      untrusted.push(`signed before issuer key ${issuer.kid} was valid`);
      return done(false);
    }
    if (isTime(key.not_after) && signedAt >= key.not_after) {
      untrusted.push(`signed after issuer key ${issuer.kid} expired`);
      return done(false);
    }
    if (isTime(key.revoked_at) && signedAt >= key.revoked_at) {
      untrusted.push(`signed after issuer key ${issuer.kid} was revoked`);
      return done(false);
    }
  }
  return done(true);
}

/** Verify a sid/0.1 or sid/0.2 certificate and decide whether it is trusted. */
export function verify(cert: any, options: VerifyOptions = {}): Verdict {
  const errors: string[] = [];
  const untrusted: string[] = [];
  const result: Verdict = { ok: false, trusted: false, errors, untrusted, anchored: false, chain: null };
  if (!isObj(cert)) {
    errors.push("not an object");
    return result;
  }
  const { trust, previous, head, requireAnchor } = options;
  const hasPrevious = isObj(previous);
  errors.push(...sid.verifySid(cert, hasPrevious ? previous : undefined).errors);
  // A supplied previous version must itself be intact, or the link proves nothing.
  if (hasPrevious && sid.sidHash(previous) !== previous.hash) {
    errors.push("the supplied previous version does not match its own hash");
  }

  let verified = false;
  if (cert.format === sid.FORMAT_0_1) {
    untrusted.push("sid/0.1 has no issuer signature");
  } else if (cert.format === sid.FORMAT_0_2) {
    if (cert.issuer === undefined && cert.proof === undefined) {
      untrusted.push("not signed by an issuer");
    } else {
      const ic = issuerCheck(cert, trust, cert.updated);
      for (const e of ic.errors) if (!errors.includes(e)) errors.push(e);
      untrusted.push(...ic.untrusted);
      verified = ic.verified;
    }
  }
  if (cert.status !== "live") untrusted.push(`status is ${cert.status}, not live`);
  if (isObj(head) && (head!.version !== cert.version || head!.hash !== cert.hash)) {
    untrusted.push("a newer version of this certificate is known");
  }
  result.anchored = isObj(cert.time) && cert.time.anchored === true;
  if (requireAnchor && !result.anchored) untrusted.push("not anchored (time.anchored is not true)");
  result.chain = cert.version === 1 ? null : hasPrevious ? "verified" : "unchecked";

  result.ok = errors.length === 0;
  if (!result.ok && result.chain === "verified") result.chain = null;
  result.trusted = result.ok && verified && untrusted.length === 0;
  return result;
}

/**
 * Verify a sid-runtime/0.2 statement against its certificate. The statement
 * says: this installation may act as this agent, at these endpoints, with at
 * most these capabilities, until it expires. It is signed by the
 * certificate's issuer and kept separate so a runtime can change without a
 * new certificate version.
 */
export function verifyRuntime(
  stmt: any, cert: any, options: { trust?: any; now?: string | null; head?: any } = {},
): Verdict {
  const errors: string[] = [];
  const untrusted: string[] = [];
  const result: Verdict = { ok: false, trusted: false, errors, untrusted };
  const add = (e: string) => errors.push(e);
  if (!isObj(stmt)) {
    add("not an object");
    return result;
  }
  const { trust, now, head } = options;
  const certResult = verify(cert, { trust, head });
  if (!certResult.ok) {
    add("the certificate does not verify: " + certResult.errors.slice(0, 2).join("; "));
    return result;
  }
  untrusted.push(...certResult.untrusted);

  if (stmt.format !== RUNTIME_FORMAT) add(`format must be ${RUNTIME_FORMAT}`);
  if (stmt.sid !== cert.id) add("sid does not name this certificate");
  if (typeof stmt.runtime_id !== "string" || !SLUG_RE.test(stmt.runtime_id)) add("runtime_id must be a slug");
  if (!isObj(stmt.adapter) || typeof stmt.adapter.kind !== "string" || !stmt.adapter.kind) {
    add("adapter must be {kind, version?}");
  }
  if (stmt.tenant !== undefined && stmt.tenant !== null && (typeof stmt.tenant !== "string" || !stmt.tenant)) {
    add("tenant must be a non-empty string or null");
  }
  if (!isTime(stmt.issued_at) || !isTime(stmt.expires_at)) add("issued_at and expires_at must be RFC 3339 UTC");
  else if (stmt.expires_at <= stmt.issued_at) add("expires_at must be after issued_at");
  if (!isObj(cert.issuer) || !isObj(stmt.issuer) || stmt.issuer.id !== cert.issuer.id) {
    add("a runtime statement must be signed by the certificate's issuer");
  }

  const byId = new Map<string, any>();
  for (const k of Array.isArray(cert.keys) ? cert.keys : []) if (isObj(k)) byId.set(k.id, k);
  let endpoints: any[] = stmt.endpoints;
  if (!Array.isArray(endpoints) || endpoints.length === 0) {
    add("endpoints must be a non-empty array");
    endpoints = [];
  }
  endpoints.forEach((ep, i) => {
    const where = `endpoints[${i}]`;
    if (!isObj(ep) || !ENDPOINT_TYPES.includes(ep.type) || typeof ep.address !== "string" || !ep.address) {
      add(`${where} must be {type, address} with a known type`);
      return;
    }
    const ref = ep.key;
    const needs = ENDPOINT_KEY[ep.type];
    if (needs && (ref === undefined || ref === null)) add(`${where}: a ${ep.type} endpoint must name a ${needs} key`);
    if (ref !== undefined && ref !== null) {
      const bound = byId.get(ref);
      if (!bound) add(`${where}: key ${ref} is not in the certificate`);
      // A key of one protocol never stands in for another's.
      else if (needs && bound.type !== needs) add(`${where}: a ${ep.type} endpoint cannot use a ${bound.type} key`);
    }
  });

  const declared = new Set<string>(isObj(cert.capabilities) && Array.isArray(cert.capabilities.permissions) ? cert.capabilities.permissions : []);
  const caps = stmt.capabilities === undefined ? [] : stmt.capabilities;
  if (!Array.isArray(caps) || caps.some((c: any) => typeof c !== "string")) {
    add("capabilities must be an array of strings");
  } else {
    const extra = [...new Set<string>(caps)].filter((c) => !declared.has(c)).sort();
    if (extra.length) add("capabilities exceed the certificate's permissions: " + extra.join(", "));
  }

  if (typeof stmt.hash !== "string" || !HEX64.test(stmt.hash)) add("hash must be 64-hex");
  else if (docHash(stmt) !== stmt.hash) add("hash does not match the canonical body");
  const body: any = {};
  for (const k of Object.keys(stmt)) if (k !== "hash" && k !== "proof" && k.charAt(0) !== "_") body[k] = stmt[k];
  for (const path of sid.findSecrets(body)) add(`${path} must not be present: statements carry no secrets`);

  const issuer = issuerCheck(stmt, trust, stmt.issued_at);
  errors.push(...issuer.errors);
  untrusted.push(...issuer.untrusted);

  if (now === undefined || now === null) {
    untrusted.push("no current time supplied; expiry not checked");
  } else if (!isTime(now)) {
    add("now must be RFC 3339 UTC");
  } else if (isTime(stmt.issued_at) && isTime(stmt.expires_at)) {
    if (now < stmt.issued_at) untrusted.push("the statement is not valid yet");
    else if (now >= stmt.expires_at) untrusted.push("the statement has expired");
  }

  result.ok = errors.length === 0;
  result.trusted = result.ok && issuer.verified && untrusted.length === 0;
  return result;
}

/**
 * Start the next version of a sid/0.1 chain as sid/0.2 (UNSIGNED: sign it
 * with signDocument). Same id and born_at, version + 1, previous_hash = the
 * 0.1 hash. Every 0.1 field is kept as it was; the 0.1 `npub` is NOT turned
 * into a key, because a key needs its holder's proof of possession, which an
 * upgrade cannot supply.
 */
export function upgradeFrom01(legacy: any, updated: string, issuer?: { id: string; kid: string }): any {
  if (!isObj(legacy) || legacy.format !== sid.FORMAT_0_1) throw new Error("upgradeFrom01 needs a sid/0.1 certificate");
  const out = JSON.parse(JSON.stringify(legacy));
  delete out.hash;
  delete out.acting_hash;
  out.format = sid.FORMAT_0_2;
  out.version = legacy.version + 1;
  out.previous_version = legacy.version;
  out.previous_hash = legacy.hash;
  out.updated = updated;
  if (issuer) out.issuer = { id: issuer.id, kid: issuer.kid };
  out.changelog = [...(Array.isArray(legacy.changelog) ? legacy.changelog : []), `v${out.version}: upgraded to sid/0.2`];
  return out;
}
