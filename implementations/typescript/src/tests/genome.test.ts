/**
 * Genome hash + schema tests. Run: npm test
 * Shared vectors (conformance/genome/vectors.json) come from the Python reference.
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const Ajv2020 = require("ajv/dist/2020");
const character = require("../character");

const { vectors } = require("../../../../conformance/genome/vectors.json");
const schema = require("../../../../schema/genome.schema.json");
const validate = new Ajv2020({ strict: false }).compile(schema);

for (const v of vectors) {
  if (v.kind === "hash") {
    test(`genome hash: ${v.name}`, () => {
      assert.equal(character.genomeCanonicalJson(v.genome), v.canonical);
      assert.equal(character.genomeHash(v.genome), v.hash);
    });
  } else {
    test(`genome schema: ${v.name}`, () => {
      assert.equal(validate(v.genome), v.valid, JSON.stringify(validate.errors));
    });
  }
}
