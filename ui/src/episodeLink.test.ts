import assert from "node:assert/strict";
import test from "node:test";
import {parseEpisodeLink} from "./episodeLink.ts";

const session = "cx-session-" + "a".repeat(64), investigation = "cx-investigation-" + "b".repeat(64);
const fragment = `#episode=1&generation=lab-003&session=${session}&investigation=${investigation}`;

test("recognizes the exact Codex selection and leaves a normal workbench navigation alone", () => {
  assert.deepEqual(parseEpisodeLink(fragment), {generation: "lab-003", session, investigation});
  assert.deepEqual(parseEpisodeLink(fragment + "&execution=run-2_A"), {generation: "lab-003", session, investigation, execution: "run-2_A"});
  assert.deepEqual(parseEpisodeLink(fragment + "&view=checkpoints"), {generation: "lab-003", session, investigation, view: "checkpoints"});
  assert.equal(parseEpisodeLink(""), null);
});

test("rejects ambiguous, incomplete, or externally targeted episode links", () => {
  for (const invalid of [fragment + "&generation=other", fragment + "&token=secret", fragment + "&target=https://example.test",
    fragment.replace("episode=1", "episode=2"), fragment.replace("generation=lab-003&", ""),
    fragment.replace("lab-003", "lab%2f003"), fragment.replace(session, investigation),
    fragment.slice(0, -1), fragment + "\n", fragment + "&execution=", fragment + "&execution=a%2fb", fragment + "&execution=r&execution=s",
    fragment + "&execution=" + "a".repeat(121), fragment + "&view=all", fragment + "&view=checkpoints&execution=r", "#unknown", "#"]) {
    assert.throws(() => parseEpisodeLink(invalid), /Invalid episode link/);
  }
  assert.throws(() => parseEpisodeLink(fragment, "?session=another"), /Invalid episode link/);
});
