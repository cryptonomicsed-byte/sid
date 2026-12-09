/**
 * exports.test.ts — every documented package entry point resolves (package
 * self-reference by name), and the root entry is unchanged (canonical JSON).
 */
export {};
const { test } = require("node:test");
const assert = require("node:assert/strict");

test("package exports: root, every module, and deep dist paths", () => {
  assert.equal(typeof require("@sid-protocol/core").canonicalJson, "function");
  const expected: Record<string, string> = {
    canonical: "canonicalHash", sid: "verifySid", character: "validateCharacter", profiles: "validateProfiles",
    keys: "validateKeys", sigs: "verify", trust: "verifyRuntime", qr: "verifyReference",
  };
  for (const [m, fn] of Object.entries(expected)) {
    assert.equal(typeof require(`@sid-protocol/core/${m}`)[fn], "function", m);
  }
  assert.equal(typeof require("@sid-protocol/core/dist/sid.js").birthEvent, "function");
});
