/**
 * sid/0.2 trust-layer tests. Run: npm test
 *
 * The shared vectors (conformance/v0.2/vectors.json) are produced by the Python
 * reference; passing them here is the proof the two implementations agree.
 * The signing tests show the reverse direction: the same PUBLIC TEST key and
 * document give byte-identical hashes and signatures in TypeScript.
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const t = require("../trust");
const sid = require("../sid");
const keysMod = require("../keys");
const sigs = require("../sigs");
const Ajv = require("ajv/dist/2020");
const addFormats = require("ajv-formats");

const V = "../../../../conformance/v0.2/";
const trust = require(V + "trust.json");
const { keys } = require(V + "test-keys.json");
const { vectors } = require(V + "vectors.json");
const minimal = require(V + "fixtures/minimal-sid.json");
const full = require(V + "fixtures/full-sid.json");
const fullV2 = require(V + "fixtures/full-sid-v2.json");
const runtime = require(V + "fixtures/runtime.json");
const upgraded = require(V + "fixtures/upgraded-sid.json");
const ecoSigned = require(V + "fixtures/eco-signed.json");
const legacy = require("../../../../conformance/fixtures/full-sid.json");
const certSchema = require("../../../../schema/sid.schema.json");
const runtimeSchema = require("../../../../schema/sid-runtime-0.2.schema.json");

const ajv = new Ajv({ strict: false });
addFormats(ajv);
const validateCert = ajv.compile(certSchema);
const validateRuntime = ajv.compile(runtimeSchema);
const clone = (x: any): any => JSON.parse(JSON.stringify(x));
const strip = (doc: any): any => {
  const c = clone(doc);
  delete c.hash; delete c.acting_hash; delete c.proof;
  return c;
};

test("contract constants are what the spec says", () => {
  assert.equal(t.RUNTIME_FORMAT, "sid-runtime/0.2");
  assert.deepEqual([...sigs.ALGS], ["ed25519", "bip340"]);
});

test("test keys are labelled as public test keys", () => {
  const note = require(V + "test-keys.json").note;
  assert.match(note, /PUBLIC TEST KEYS/);
});

for (const v of vectors) {
  test(`vector: ${v.name}`, () => {
    const anchors = v.trust === true ? trust : v.trust === false ? undefined : v.trust;
    const r = v.kind === "sid"
      ? t.verify(v.cert, { trust: anchors, previous: v.previous, head: v.head, requireAnchor: v.require_anchor })
      : t.verifyRuntime(v.stmt, v.cert, { trust: anchors, now: v.now, head: v.head });
    const detail = JSON.stringify({ errors: r.errors, untrusted: r.untrusted });
    assert.equal(r.ok, v.expect.ok, detail);
    assert.equal(r.trusted, v.expect.trusted, detail);
    if (v.expect.error) assert.ok(r.errors.some((e: string) => e.includes(v.expect.error)), detail);
    if (v.expect.untrusted) assert.ok(r.untrusted.some((e: string) => e.includes(v.expect.untrusted)), detail);
    if ("chain" in v.expect) assert.equal(r.chain, v.expect.chain);
    if ("anchored" in v.expect) assert.equal(r.anchored, v.expect.anchored);
  });
}

test("fixtures are schema-valid", () => {
  for (const cert of [minimal, full, fullV2, upgraded, ecoSigned]) {
    assert.equal(validateCert(cert), true, JSON.stringify(validateCert.errors));
  }
  assert.equal(validateRuntime(runtime), true, JSON.stringify(validateRuntime.errors));
});

test("schema sees what it can: issuer without proof, bad key, offset timestamp", () => {
  const noProof = clone(minimal); delete noProof.proof;
  assert.equal(validateCert(noProof), false);
  const badKey = clone(full); badKey.keys[0].alg = "rsa";
  assert.equal(validateCert(badKey), false);
  assert.equal(validateCert({ ...clone(minimal), updated: "2026-11-12T09:00:00+00:00" }), false);
  // ...but a sid/0.1 document is held to the 0.1 shape only
  assert.equal(validateCert({ ...clone(legacy), keys: "ignored in 0.1" }), true);
});

test("public keys derive identically in both suites", () => {
  for (const name of Object.keys(keys)) {
    assert.equal(sigs.publicKey(keys[name].alg, keys[name].secret), keys[name].public_key, name);
  }
});

test("signing parity: TypeScript reproduces the Python-signed fixtures byte for byte", () => {
  const root = keys["issuer-root"];
  for (const doc of [minimal, full, fullV2, runtime]) {
    assert.deepEqual(t.signDocument(strip(doc), root.alg, root.secret), doc);
  }
  const gix = keys["issuer-gix-test"];
  assert.deepEqual(t.signDocument(strip(ecoSigned), gix.alg, gix.secret), ecoSigned);
});

test("signing parity holds for the BIP-340 suite", () => {
  const schnorrVector = vectors.find((v: any) => v.name === "schnorr-issuer-valid").cert;
  const key = keys["issuer-schnorr"];
  assert.deepEqual(t.signDocument(strip(schnorrVector), key.alg, key.secret), schnorrVector);
});

test("key proofs of possession are reproduced exactly", () => {
  const [nostr, lan] = full.keys;
  assert.deepEqual(
    keysMod.makeKey(full.id, "nostr-main", "nostr", "bip340", keys["agent-nostr"].secret, nostr.added_at, nostr.purposes),
    nostr);
  assert.deepEqual(
    keysMod.makeKey(full.id, "lan-main", "meshenger", "ed25519", keys["agent-mesh"].secret, lan.added_at, lan.purposes),
    lan);
});

test("upgrade from 0.1 continues the same chain and matches the Python result", () => {
  const gix = keys["issuer-gix-test"];
  const body = t.upgradeFrom01(legacy, upgraded.updated, upgraded.issuer);
  assert.deepEqual(t.signDocument(body, gix.alg, gix.secret), upgraded);
  assert.equal(upgraded.id, legacy.id);
  assert.equal(upgraded.version, legacy.version + 1);
  assert.equal(upgraded.previous_hash, legacy.hash);
  // the 0.1 document still verifies under its own rules, hash untouched
  assert.equal(sid.verifySid(legacy).ok, true);
  assert.throws(() => t.signDocument(legacy, gix.alg, gix.secret), /sid\/0\.1/);
});

test("the issuer proof is not part of the hash; acting_hash ignores changelog and appendix", () => {
  assert.equal(sid.sidHash(full), full.hash);
  const root = keys["issuer-root"];
  const edited = strip(full);
  edited.changelog.push("v1: note");
  edited.appendix.notes = "changed";
  const resigned = t.signDocument(edited, root.alg, root.secret);
  assert.equal(resigned.acting_hash, full.acting_hash);
  assert.notEqual(resigned.hash, full.hash);
});

test("signature verification never throws on garbage", () => {
  for (const alg of ["ed25519", "bip340", "rsa", undefined]) {
    assert.equal(sigs.verify(alg, "zz", "m", "zz"), false);
    assert.equal(sigs.verify(alg, "00".repeat(32), "m", "00".repeat(64)), false);
  }
});
