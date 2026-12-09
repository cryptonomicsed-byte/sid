/**
 * canonical.test.ts — canonical JSON must match the Python reference
 * (json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)).
 */
const { test } = require("node:test");
const assert = require("node:assert/strict");
const c = require("../canonical");

test("DEL (U+007F) is escaped exactly like Python's ensure_ascii", () => {
  assert.equal(c.canonicalJson({ a: "x\u007fy" }), '{"a":"x\\u007fy"}');
});

test("printable ASCII stays raw, non-ASCII is escaped", () => {
  assert.equal(c.canonicalJson({ a: "~ é" }), '{"a":"~ \\u00e9"}');
});
