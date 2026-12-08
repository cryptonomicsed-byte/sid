/**
 * sid/0.1 tests. Run: npm test  (tsc, then node --test dist/tests/*.test.js)
 *
 * Covers: schema conformance, the hash contract, the odu_link invariant, chain
 * rules, the secrets guard, acting_hash stability under re-anchoring, Markdown
 * round-trip, and the kind-30401 birth event shape.
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const s = require("../sid");
const Ajv = require("ajv/dist/2020");
const addFormats = require("ajv-formats");

const schema = require("../../../../schema/sid.schema.json");
const minimal = require("../../../../conformance/fixtures/minimal-sid.json");
const full = require("../../../../conformance/fixtures/full-sid.json");
const core02 = require("../../../../conformance/fixtures/core-only-0.2.json");
const eco02 = require("../../../../conformance/fixtures/eco-profile-0.2.json");

const ajv = new Ajv({ strict: false });
addFormats(ajv);
const validate = ajv.compile(schema);
const clone = (x: any): any => JSON.parse(JSON.stringify(x));
const fmt = (errors: string[]): string => errors.join("; ");

test("format and acting-key contract are what the spec says", () => {
  assert.equal(s.FORMAT, "sid/0.1");
  assert.equal(s.LATEST_FORMAT, "sid/0.2");
  assert.deepEqual([...s.FORMATS], ["sid/0.1", "sid/0.2"]);
  assert.equal(s.BIRTH_EVENT_KIND, 30401);
  assert.deepEqual(
    [...s.ACTING_KEYS],
    ["identity", "capabilities", "memory", "lifecycle", "status", "character", "bindings"],
  );
});

test("minimal fixture: schema-valid and verifySid ok", () => {
  assert.equal(validate(minimal), true, JSON.stringify(validate.errors));
  const r = s.verifySid(minimal);
  assert.equal(r.ok, true, fmt(r.errors));
});

test("full fixture: schema-valid and verifySid ok", () => {
  assert.equal(validate(full), true, JSON.stringify(validate.errors));
  const r = s.verifySid(full);
  assert.equal(r.ok, true, fmt(r.errors));
});

test("v1 defaults: previous_version null, previous_hash none", () => {
  assert.equal(minimal.version, 1);
  assert.equal(minimal.previous_version, null);
  assert.equal(minimal.previous_hash, "none");
});

test("Markdown round-trip is lossless", () => {
  for (const cert of [minimal, full]) {
    const md = s.emitSidMd(cert);
    const back = s.parseSidMd(md);
    assert.deepEqual(back, cert);
  }
});

test("tampering with an acting field breaks the hash", () => {
  const bad = clone(full);
  bad.identity.name = "someone-else";
  const r = s.verifySid(bad);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("hash does not match")), fmt(r.errors));
  assert.ok(r.errors.some((e: string) => e.includes("acting_hash")), fmt(r.errors));
});

test("tampering with a NON-acting field breaks hash but not acting_hash", () => {
  const bad = clone(full);
  bad.time.birth_block = 1;
  const r = s.verifySid(bad);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("hash does not match")), fmt(r.errors));
  assert.ok(!r.errors.some((e: string) => e.includes("acting_hash")), "acting_hash must survive a re-anchor");
});

test("odu_link must equal (odu_primary << 8) | odu_secondary", () => {
  const bad = clone(minimal);
  bad.identity.odu_link = 1;
  const finalized = s.finalizeSid(bad); // stamp the wrong body so only the invariant fires
  const r = s.verifySid(finalized);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("odu_link")), fmt(r.errors));
});

test("chain: v2 links to v1 by hash", () => {
  const v2 = clone(minimal);
  v2.version = 2;
  v2.previous_version = 1;
  v2.previous_hash = minimal.hash;
  v2.identity = { ...v2.identity, description: "second version" };
  const fin = s.finalizeSid(v2);
  const r = s.verifySid(fin, minimal);
  assert.equal(r.ok, true, fmt(r.errors));
  const broken = { ...fin, previous_hash: "0".repeat(64) };
  const r2 = s.verifySid(broken, minimal);
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e: string) => e.includes("previous_hash does not match")), fmt(r2.errors));
});

test("v1 cannot carry a previous_hash chain", () => {
  const bad = clone(minimal);
  bad.previous_hash = "a".repeat(64);
  const fin = s.finalizeSid(bad);
  const r = s.verifySid(fin);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("v1 must have")), fmt(r.errors));
});

test("secrets are refused in genesis and identity", () => {
  for (const field of ["seed", "mnemonic", "private_key", "nsec", "secret"]) {
    const bad = clone(minimal);
    bad.genesis = { ...bad.genesis, [field]: "x" };
    const fin = s.finalizeSid(bad);
    const r = s.verifySid(fin);
    assert.equal(r.ok, false, `genesis.${field} must be refused`);
    assert.ok(r.errors.some((e: string) => e.includes(`must not carry ${field}`)), fmt(r.errors));
  }
});

test("time.anchored requires an ots_proof", () => {
  const bad = clone(minimal);
  bad.time = { ...bad.time, anchored: true, ots_proof: null };
  const fin = s.finalizeSid(bad);
  const r = s.verifySid(fin);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("ots_proof")), fmt(r.errors));
});

test("lifecycle.state must equal status", () => {
  const bad = clone(full);
  bad.status = "suspended";
  const fin = s.finalizeSid(bad);
  const r = s.verifySid(fin);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("lifecycle.state must equal status")), fmt(r.errors));
});

test("calabash reading must match the address", () => {
  const bad = clone(minimal);
  bad.identity.calabash = {
    id: bad.identity.odu_link,
    top: bad.identity.odu_primary,
    bottom: 1, // not odu_secondary
    vessel: "Seal",
  };
  const r = s.verifySid(s.finalizeSid(bad));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("calabash")), fmt(r.errors));
});

test("anchored requires an attested proof and the OKF clock", () => {
  const base = clone(minimal);
  base.status = "live";
  base.lifecycle = { state: "live", history: [{ state: "live", at: base.born_at }] };
  const pending = clone(base);
  pending.time = {
    ...base.time,
    anchored: true,
    ots_proof: "x.ots",
    ots_status: "pending",
    clock_source: "okf",
    calendar: { epoch: 1, cycle: 2, phase: 3 },
  };
  const r = s.verifySid(s.finalizeSid(pending));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes('ots_status = "complete"')), fmt(r.errors));

  const wrongClock = clone(pending);
  wrongClock.time = { ...pending.time, ots_status: "complete", clock_source: "unattested" };
  const r2 = s.verifySid(s.finalizeSid(wrongClock));
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e: string) => e.includes('clock_source = "okf"')), fmt(r2.errors));

  // complete + okf + integer calendar passes
  const good = clone(pending);
  good.time = { ...pending.time, ots_status: "complete" };
  const ok = s.verifySid(s.finalizeSid(good));
  assert.equal(ok.ok, true, fmt(ok.errors));
});

test("conformance vectors: the same verdicts the Python implementation must give", () => {
  const vectors = require("../../../../conformance/vectors.json").vectors;
  const bases: Record<string, any> = { minimal, full, core02, eco02 };
  for (const v of vectors) {
    const cert = clone(bases[v.base]);
    for (const op of v.set) {
      const path = op.slice(0, -1);
      const value = op[op.length - 1];
      let node = cert;
      for (const k of path.slice(0, -1)) node = node[k];
      node[path[path.length - 1]] = value;
    }
    const fin = v.restamp ? s.finalizeSid(cert) : cert;
    const r = s.verifySid(fin);
    assert.equal(r.ok, v.ok, `${v.name}: expected ok=${v.ok}, got ${fmt(r.errors)}`);
    if (v.ok === false && v.error) {
      assert.ok(
        r.errors.some((e: string) => e.includes(v.error)),
        `${v.name}: expected "${v.error}" in ${fmt(r.errors)}`,
      );
    }
  }
});

test("birth event: kind 30401, d tag, no secrets, no memory locator by default", () => {
  const ev = s.birthEvent(full);
  assert.equal(ev.kind, 30401);
  const tags: Record<string, string> = Object.fromEntries(ev.tags.map(([k, v]: string[]) => [k, v]));
  assert.equal(tags.d, full.id);
  assert.equal(tags.format, "sid/0.1");
  assert.equal(tags.v, String(full.version));
  assert.equal(tags.hash, full.hash);
  const content = JSON.parse(ev.content);
  assert.equal(content.id, full.id);
  assert.equal(content.hash, full.hash);
  assert.equal(content.seed_hash, undefined);
  assert.equal(content.private_key, undefined);
  assert.equal(content.memory_locator, undefined, "memory locator is opt-in only");
  const ev2 = s.birthEvent(full, { includeMemoryLocator: true });
  assert.equal(JSON.parse(ev2.content).memory_locator, full.memory.locator);
});

test("re-anchoring changes hash but never acting_hash", () => {
  const a = clone(full);
  const b = clone(full);
  b.time = { ...b.time, birth_block: 975999, anchored: true, ots_proof: "proofs/x.ots" };
  const fa = s.finalizeSid(a);
  const fb = s.finalizeSid(b);
  assert.equal(s.actingHash(fa), s.actingHash(fb), "acting_hash must not move on a re-anchor");
  assert.notEqual(fa.hash, fb.hash, "hash must move when the record changes");
});

test("v0.1 acting_hash is unchanged by the v0.2 acting keys", () => {
  for (const cert of [minimal, full]) {
    assert.equal(s.actingHash(cert), cert.acting_hash, "absent v0.2 keys must be skipped");
  }
});

test("0.2 fixtures: schema-valid, verifySid ok, Markdown round-trip", () => {
  for (const cert of [core02, eco02]) {
    assert.equal(validate(cert), true, JSON.stringify(validate.errors));
    const r = s.verifySid(cert);
    assert.equal(r.ok, true, fmt(r.errors));
    assert.deepEqual(s.parseSidMd(s.emitSidMd(cert)), cert);
  }
});

test("character and bindings are acting: tampering breaks hash and acting_hash", () => {
  const badChar = clone(core02);
  badChar.character.genome_hash = "f".repeat(64);
  const r = s.verifySid(badChar);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("hash does not match")), fmt(r.errors));
  assert.ok(r.errors.some((e: string) => e.includes("acting_hash")), fmt(r.errors));

  const badBind = clone(core02);
  badBind.bindings.payment[0].hash = "e".repeat(64);
  const r2 = s.verifySid(badBind);
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e: string) => e.includes("acting_hash")), fmt(r2.errors));

  // A restamped genome swap is a new acting state, not a hidden edit.
  const swapped = clone(core02);
  swapped.character.genome_hash = "f".repeat(64);
  const fin = s.finalizeSid(swapped);
  assert.notEqual(fin.acting_hash, core02.acting_hash);
  assert.equal(s.verifySid(fin).ok, true, fmt(s.verifySid(fin).errors));
});

test("profile gate: core-only passes, declared eco passes, undeclared field is rejected", () => {
  assert.equal(s.verifySid(core02).ok, true, "core-only must pass without any profile");
  assert.equal(s.verifySid(eco02).ok, true, "declared eco profile must pass");

  const undeclared = clone(eco02);
  delete undeclared.profiles;
  const fin = s.finalizeSid(undeclared);
  const r = s.verifySid(fin);
  assert.equal(r.ok, false);
  assert.ok(
    r.errors.some((e: string) => e.includes('requires declared profile "eco"')),
    fmt(r.errors),
  );

  const unknown = clone(core02);
  unknown.profiles = { "not-a-profile": { version: "1" } };
  assert.equal(s.verifySid(s.finalizeSid(unknown)).ok, false);
});

test("secrets are refused inside character and bindings", () => {
  const c = clone(core02);
  c.character.renderer_bindings = { vrm: "a".repeat(64), private_key: "x" };
  const r = s.verifySid(s.finalizeSid(c));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("must not carry private_key")), fmt(r.errors));

  const b = clone(core02);
  b.bindings.contact[0].secret = "x";
  const r2 = s.verifySid(s.finalizeSid(b));
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e: string) => e.includes("bindings must not carry secret")), fmt(r2.errors));
});

test("0.2 birth event carries the new format and the declared profiles", () => {
  const ev = s.birthEvent(eco02);
  const tags: Record<string, string> = Object.fromEntries(ev.tags.map(([k, v]: string[]) => [k, v]));
  assert.equal(tags.format, "sid/0.2");
  const content = JSON.parse(ev.content);
  assert.deepEqual(content.profiles, ["eco"]);
  assert.equal(content.character, undefined, "the announcement does not carry the genome");
});
