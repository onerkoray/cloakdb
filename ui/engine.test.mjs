// node --test ui/engine.test.mjs   (after `cargo studio`)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { loadEngine, copyBlocks, entropy } from "./engine.js";

globalThis.crypto ??= webcrypto;
const here = new URL(".", import.meta.url);
const path = ["pkg/cloak_wasm.wasm", "../target/wasm32-unknown-unknown/wasm/cloak_wasm.wasm"]
  .map(p => new URL(p, here)).find(u => existsSync(u));

test("engine loads with no imports and previews the sample", { skip: !path && "wasm not built" }, async () => {
  const bytes = readFileSync(path);
  assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(bytes)), []);
  const engine = await loadEngine(new Uint8Array(bytes));
  const sample = engine.call({ op: "samples" });
  const preview = engine.call({ op: "preview", policy: sample.policy, input: sample.input, pg_dump: true, entropy: entropy() });
  assert.equal(preview.committed, true);
  const before = copyBlocks(sample.input);
  const after = copyBlocks(preview.output);
  assert.deepEqual(after.map(b => b.table), before.map(b => b.table));
  assert.equal(before[0].rows[0][0], "SUP-001");
  assert.match(after[0].rows[0][0], /^SUP-\d{3}$/);
  assert.notEqual(after[0].rows[0][1], before[0].rows[0][1]);
  assert.throws(() => engine.call({ op: "validate", policy: "version: 3\ntables: {}" }), /version 1/);
});

test("copyBlocks unescapes and limits rows", () => {
  const blocks = copyBlocks('SET x;\nCOPY "public"."t" ("a", "b") FROM stdin;\n1\ta\\tb\n2\t\\N\n\\.\n', 1);
  assert.equal(blocks[0].table, "public.t");
  assert.deepEqual(blocks[0].columns, ["a", "b"]);
  assert.deepEqual(blocks[0].rows, [["1", "a\tb"]]);
  assert.equal(blocks[0].total, 2);
});
