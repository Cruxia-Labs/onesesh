import assert from "node:assert/strict";
import test from "node:test";
import { parseOwnerContinuity } from "./ownerContinuity.ts";
import { continuityFixture, continuityIdentity } from "../tests/continuity147.fixture.ts";

function v2(): any {
  const raw: any = structuredClone(continuityFixture());
  raw.schema = "onesesh-continuity/2";
  for (const input of raw.inputs) if (input.destination)
    input.destination.assembly_membership = "current";
  const outside = raw.inputs[0].destination.session_id;
  for (const input of raw.inputs) if (input.destination?.session_id === outside) {
    input.destination.purpose = null;
    input.destination.assembly_membership = "outside_current_assembly";
  }
  return raw;
}

test("v2 retains proved delivery outside current roster without inventing a role", () => {
  const raw=v2(), before=JSON.stringify(raw);
  const result=parseOwnerContinuity(raw,continuityIdentity);
  assert.equal(result.schema,"onesesh-continuity/2");
  assert.equal(result.inputs.length,raw.inputs.length);
  assert.equal(result.inputs[0].destination?.purpose,null);
  assert.equal(result.inputs[0].destination?.assembly_membership,"outside_current_assembly");
  assert.equal(result.inputs[0].delivery_validity,raw.inputs[0].delivery_validity);
  assert.deepEqual(result.inputs[0].binding,raw.inputs[0].binding);
  assert.deepEqual(result.inputs[0].acknowledgement,raw.inputs[0].acknowledgement);
  assert.equal(JSON.stringify(raw),before);
});

test("one-head destination membership, role, route and current version cannot contradict themselves", () => {
  for (const mutate of [
    (d:any)=>{d.purpose="worker";d.assembly_membership="current";},
    (d:any)=>{d.route_name="another-route";},
    (d:any)=>{d.version+=1;},
  ]) {
    const raw=v2(), first=raw.inputs[0].destination;
    const repeated=raw.inputs.slice(1).find((i:any)=>i.destination?.session_id===first.session_id);
    assert.ok(repeated);mutate(repeated.destination);
    assert.throws(()=>parseOwnerContinuity(raw,continuityIdentity));
  }
  for (const schema of ["onesesh-continuity/1","onesesh-continuity/2"]) {
    const raw:any=structuredClone(continuityFixture());raw.schema=schema;
    if(schema.endsWith("/2")) for(const i of raw.inputs) if(i.destination) i.destination.assembly_membership="current";
    const repeated=raw.inputs.slice(1).find((i:any)=>i.destination?.session_id===raw.inputs[0].destination.session_id);
    repeated.destination.purpose="discussion";
    assert.throws(()=>parseOwnerContinuity(raw,continuityIdentity));
  }
});

test("roster distinction cannot fabricate a purpose, hide membership or waive delivery proof", () => {
  for (const mutate of [
    (r:any)=>{r.inputs[0].destination.purpose="worker";},
    (r:any)=>{r.inputs[0].destination.assembly_membership="current";},
    (r:any)=>{delete r.inputs[0].destination.assembly_membership;},
    (r:any)=>{r.inputs[0].destination.assembly_membership=["outside_current_assembly"];},
    (r:any)=>{r.inputs[0].acknowledgement.attempt_id="foreign";},
    (r:any)=>{r.inputs[0].binding=null;},
    (r:any)=>{r.schema=["onesesh-continuity/2"];},
    (r:any)=>{r.schema="onesesh-continuity/1";},
  ]) {const raw=v2();mutate(raw);assert.throws(()=>parseOwnerContinuity(raw,continuityIdentity));}
});
