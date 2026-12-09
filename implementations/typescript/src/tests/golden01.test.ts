/**
 * sid/0.1 compatibility gate (TypeScript). Run: npm test
 * Same checks as conformance/run_golden_01.py, against the frozen copies in
 * conformance/golden-0.1/ taken verbatim from commit 756d8d8 (last pre-V2 commit).
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const canon = require("../canonical");
const sidlib = require("../sid");

const ROOT = path.resolve(__dirname, "../../../..");
const G = path.join(ROOT, "conformance", "golden-0.1");
const gold = JSON.parse(fs.readFileSync(path.join(G, "golden.json"), "utf8"));
const sha = (b: Buffer) => crypto.createHash("sha256").update(b).digest("hex");

const bases: Record<string, any> = {};
for (const [key, name] of [["minimal", "minimal-sid"], ["full", "full-sid"]]) {
  const frozen = fs.readFileSync(path.join(G, "fixtures", name + ".json"));
  const live = fs.readFileSync(path.join(ROOT, "conformance", "fixtures", name + ".json"));
  const g = gold.fixtures[name];
  bases[key] = JSON.parse(frozen.toString("utf8"));

  test(`golden 0.1: ${name} bytes are frozen and the live fixture is identical`, () => {
    assert.equal(sha(frozen), g.file_sha256);
    assert.ok(frozen.equals(live));
  });
  test(`golden 0.1: ${name} keeps its hash, acting_hash and verdict`, () => {
    const doc = bases[key];
    assert.equal(sidlib.verifySid(doc).ok, g.ok);
    assert.equal(canon.canonicalHash(doc), g.hash);
    assert.equal(doc.hash, g.hash);
    assert.equal(sidlib.actingHash(doc), g.acting_hash);
  });
}

for (const v of JSON.parse(fs.readFileSync(path.join(G, "vectors.json"), "utf8")).vectors) {
  test(`golden 0.1 vector: ${v.name}`, () => {
    let cert = JSON.parse(JSON.stringify(bases[v.base]));
    for (const s of v.set) {
      let node = cert;
      for (const k of s.slice(0, -2)) node = node[k];
      node[s[s.length - 2]] = s[s.length - 1];
    }
    if (v.restamp) cert = sidlib.finalizeSid(cert);
    const r = sidlib.verifySid(cert);
    assert.equal(r.ok, v.ok);
    if (v.ok === false && v.error) assert.ok(r.errors.some((e: string) => e.includes(v.error)), JSON.stringify(r.errors));
  });
}

test("golden 0.1: a document with no format is still refused; emitters default to sid/0.1", () => {
  assert.equal(sidlib.DEFAULT_FORMAT, "sid/0.1");
  const bare = JSON.parse(JSON.stringify(bases.minimal));
  delete bare.format;
  const r = sidlib.verifySid(sidlib.finalizeSid(bare));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("format must be")), JSON.stringify(r.errors));
});
