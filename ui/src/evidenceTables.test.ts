import assert from "node:assert/strict";
import test from "node:test";
import {evidenceTables} from "./evidenceTables.ts";

const data = (text: string) => new TextEncoder().encode(text);

test("keeps large integers, exponents, string null and original row / column order", () => {
  const file = data('{"observations":[{"index":9307833399161000121,"pick":"null","p":9e-1},{"pick":null,"p":-0,"index":2}]}');
  assert.deepEqual(evidenceTables(file), [{name:"observations", fields:["index","pick","p"],
    rows:[["9307833399161000121",'"null"',"9e-1"],["2","null","-0"]]}]);
});

test("declines incomplete tables and nested records without dropping individual rows", () => {
  const source = data('{"bad":[{"a":true},{"a":false,"b":1}],"nested":[{"a":[1]}],"rows":[{"a":false},{"a":null}]}');
  assert.deepEqual(evidenceTables(source), [{name:"rows", fields:["a"], rows:[["false"],["null"]]}]);
  assert.deepEqual(evidenceTables(data('[{"a":1},{"b":2}]')), []);
  assert.deepEqual(evidenceTables(new Uint8Array([255])), []);
});

test("reads complete arrays beyond the ordinary 8192-byte preview within display bounds", () => {
  const source = data(JSON.stringify(Array.from({length:406}, (_,i) => ({query:i, note:"fixture row"}))));
  assert.ok(source.length > 8192);
  assert.equal(evidenceTables(source)[0].rows[405][0], "405");
  assert.deepEqual(evidenceTables(data(JSON.stringify(Array(513).fill({q:1})))), []);
});
