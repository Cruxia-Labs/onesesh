import assert from "node:assert/strict";
import test from "node:test";
import { createElement, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { InvestigationFocusRail, type InvestigationFocusRailProps } from "./InvestigationFocusRail.ts";
import { CommandLedger, draftAfterCommand, type CommandEnvelope } from "./commands.ts";
import { DurableCommands, type Exclusive } from "./durableCommands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";

const investigations = Object.freeze([
  Object.freeze({branch_id: "research-a", label: "Memory study", mode: "execution" as const,
    mode_version: 4, plan_digest: "a".repeat(64), work_status: "Queued operation"}),
  Object.freeze({branch_id: "research-b", label: "A second question", mode: "planning" as const,
    mode_version: 2, plan_digest: null}),
]);
const freshInvestigations = () => [...investigations];

type ElementProps = {children?: ReactNode; onClick?: () => void; disabled?: boolean;
  "aria-current"?: string; type?: string};
function elements(node: ReactNode): ReactElement<ElementProps>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<ElementProps>(node)) return [];
  return [node, ...elements(node.props.children)];
}
function buttons(props: InvestigationFocusRailProps) {
  return elements(InvestigationFocusRail(props)).filter((item) => item.type === "button");
}
function button(props: InvestigationFocusRailProps, label: string) {
  const matches = buttons(props).filter((item) => item.props.children === label);
  assert.equal(matches.length, 1, `one actual ${label} button`);
  return matches[0];
}
const props = (extra: Partial<InvestigationFocusRailProps> = {}): InvestigationFocusRailProps => ({
  focusBranchId: "research-a", investigations: freshInvestigations(), pending: false,
  onSelectInvestigation: () => { throw new Error("render must not select"); }, ...extra,
});

test("1656 actual rail renders explicit general conversation and preserves investigation mode/work content", () => {
  const input = props();
  const before = JSON.stringify(input.investigations);
  const html = renderToStaticMarkup(createElement(InvestigationFocusRail, input));
  assert.match(html, /aria-label="Investigations"/);
  assert.match(html, /General conversation/);
  assert.match(html, /New messages have no investigation association/);
  assert.match(html, /Memory study/);
  assert.match(html, /Execution/);
  assert.match(html, /Work: Queued operation/);
  assert.match(html, /Focus does not cancel work or change its mode/);
  assert.equal(button(input, "General conversation").props.disabled, false);
  assert.equal(button(input, "Memory study").props.disabled, true);
  assert.equal(button(input, "Memory study").props["aria-current"], "true");
  assert.equal(JSON.stringify(input.investigations), before);
});

test("1656 explicit null and branch clicks invoke only their selected target; current focus is inert", () => {
  const selected: (string | null)[] = [];
  const input = props({onSelectInvestigation: (id) => {selected.push(id);}});
  button(input, "General conversation").props.onClick!();
  button(input, "A second question").props.onClick!();
  button(input, "Memory study").props.onClick!();
  assert.deepEqual(selected, [null, "research-b"]);
  const general = props({focusBranchId: null, onSelectInvestigation: (id) => {selected.push(id);}});
  assert.equal(button(general, "General conversation").props["aria-current"], "true");
  assert.equal(button(general, "General conversation").props.disabled, true);
  button(general, "General conversation").props.onClick!();
  button(general, "Memory study").props.onClick!();
  assert.deepEqual(selected, [null, "research-b", "research-a"]);
});

test("1656 pending, uncertain-parent gate and missing callback disable every target, including direct handler invocation", () => {
  let selections = 0;
  for (const input of [props({pending: true, onSelectInvestigation: () => {selections++;}}),
    props({onSelectInvestigation: undefined})]) {
    for (const item of buttons(input)) {
      assert.equal(item.props.disabled, true);
      item.props.onClick!();
    }
  }
  assert.equal(selections, 0);
});

test("1656 empty investigation inventory keeps general focus explicit without creating work or a synthetic branch", () => {
  const input = props({investigations: [], focusBranchId: null});
  assert.equal(buttons(input).length, 1);
  assert.equal(button(input, "General conversation").props.disabled, true);
  assert.match(renderToStaticMarkup(createElement(InvestigationFocusRail, input)), /No investigations supplied/);
});

test("1656 general-control key cannot collide with a legitimately named branch", () => {
  const input = props({investigations: [{branch_id: "general-conversation", label: "Named branch"}]});
  const entries = elements(InvestigationFocusRail(input)).filter((item) => item.type === "li");
  assert.equal(new Set(entries.map((item) => item.key)).size, entries.length);
  assert.equal(buttons(input).length, 2);
});

function commandHarness() {
  const values = new Map<string, string>();
  const storage = {getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => {values.set(key, value);},
    removeItem: (key: string) => {values.delete(key);}};
  const ledger = new CommandLedger();
  const store = new PendingCommandStore(storage, "c".repeat(64));
  const exclusive: Exclusive = async (_key, action) => action();
  const durable = new DurableCommands(ledger, store, exclusive);
  durable.humanSessionId = "owner-1656";
  return {ledger, store, durable};
}

test("1656 actual rail callbacks bind branch-null-branch to current versions through original durable commands and preserve drafts", async () => {
  // Synthetic local transport only: original command validation/persistence/ACK/
  // receipt machinery runs, but no HTTP service, database or provider is opened.
  const {ledger, store, durable} = commandHarness();
  const originalFetch = globalThis.fetch;
  const wires: {path: string; command: CommandEnvelope}[] = [];
  let version = 7, focus: string | null = "research-a", head = "1".repeat(64);
  const draft = "Keep this draft exactly.\n";
  const originalInvestigations = JSON.stringify(investigations);
  globalThis.fetch = async (path, init) => {
    const command = JSON.parse(String(init?.body)) as CommandEnvelope;
    assert.deepEqual(store.read()?.command, command);
    assert.equal(store.read()?.human_session_id, "owner-1656");
    wires.push({path: String(path), command});
    assert.equal(command.type, "human_focus");
    assert.deepEqual(Object.keys(command.payload).sort(), ["branch_id", "expected_version"]);
    assert.equal(command.payload.expected_version, version);
    assert.equal(command.expected_head, head);
    return Response.json(path === "/api/commands" ? {head: "2".repeat(64), session_id: "owner-1656",
      version: version + 1, focus_branch_id: command.payload.branch_id, unchanged: false} : {
      coordinator_id: "c".repeat(64), command_id: command.command_id, status: "committed",
      read_only: true, resend_authorized: false, committed_head: "2".repeat(64), request_hash: "d".repeat(64)});
  };
  try {
    for (const [label, target] of [["General conversation", null], ["Memory study", "research-a"]] as const) {
      const input = props({focusBranchId: focus, onSelectInvestigation: (branchId) => {
        ledger.prepare("human_focus", {branch_id: branchId, expected_version: version}, head);
      }});
      button(input, label).props.onClick!();
      assert.equal(ledger.state.phase, "review");
      if (ledger.state.phase !== "review") throw new Error("Expected original command review");
      assert.equal(ledger.state.command.payload.branch_id, target);
      assert.equal(ledger.state.command.payload.expected_version, version);
      assert.equal(draftAfterCommand(draft, ledger.state), draft);
      const result = await durable.send("synthetic-local-token", head);
      assert.equal(result.phase, "committed");
      assert.equal(draftAfterCommand(draft, result), draft);
      assert.equal(store.read(), null);
      version++; focus = target; head = "2".repeat(64);
      ledger.discardReview();
    }
    assert.deepEqual(wires.map((wire) => wire.path), ["/api/commands", "/api/command-receipts",
      "/api/commands", "/api/command-receipts"]);
    assert.deepEqual(wires.filter((wire) => wire.path === "/api/commands").map((wire) =>
      [wire.command.payload.branch_id, wire.command.payload.expected_version]), [[null, 7], ["research-a", 8]]);
    assert.equal(JSON.stringify(investigations), originalInvestigations);
  } finally { globalThis.fetch = originalFetch; }
});

test("1656 uncertain null-focus outcome remains retained; rail cannot replace or resend it", async () => {
  const {ledger, store, durable} = commandHarness();
  const originalFetch = globalThis.fetch;
  const head = "1".repeat(64), draft = "Unsent words stay.\n";
  let sends = 0;
  globalThis.fetch = async () => {sends++; throw new Error("deliberately unknown synthetic response");};
  try {
    const onSelectInvestigation = (id: string | null) => {
      ledger.prepare("human_focus", {branch_id: id, expected_version: 7}, head);
    };
    button(props({onSelectInvestigation}), "General conversation").props.onClick!();
    const result = await durable.send("synthetic-local-token", head);
    assert.equal(result.phase, "uncertain");
    const retained = store.read();
    assert.equal(retained?.command.type, "human_focus");
    assert.equal(retained?.command.payload.branch_id, null);
    assert.equal(draftAfterCommand(draft, result), draft);
    // This is App's existing non-idle command gate, not inferred remote cancellation.
    const input = props({pending: ledger.state.phase !== "idle", onSelectInvestigation});
    for (const item of buttons(input)) {
      assert.equal(item.props.disabled, true);
      item.props.onClick!();
    }
    renderToStaticMarkup(createElement(InvestigationFocusRail, input));
    assert.deepEqual(store.read(), retained);
    assert.equal(sends, 1);
  } finally { globalThis.fetch = originalFetch; }
});

test("1656 rendering and repeated reads are inert even when activity and unsent obligations exist", () => {
  const originalFetch = globalThis.fetch;
  let calls = 0, selections = 0;
  globalThis.fetch = async () => {calls++; throw new Error("render cannot fetch");};
  const input = props({onSelectInvestigation: () => {selections++;}});
  const before = JSON.stringify(input.investigations);
  try {
    const first = renderToStaticMarkup(createElement(InvestigationFocusRail, input));
    assert.equal(renderToStaticMarkup(createElement(InvestigationFocusRail, input)), first);
    assert.equal(calls, 0);
    assert.equal(selections, 0);
    assert.equal(JSON.stringify(input.investigations), before);
  } finally {globalThis.fetch = originalFetch;}
});

test("1656 actual OneSeshView mounts the focus rail, retains supplied draft and performs no selection during SSR", async () => {
  // Node's built-in TS stripper does not accept TSX. Compile only this exact
  // existing component closure in memory; omit its stylesheet for this nonvisual
  // SSR check. No DOM, build output, dependency installation or app server.
  const {registerHooks} = await import("node:module");
  const {readFileSync} = await import("node:fs");
  const {default: typescript} = await import("typescript");
  const componentUrls = new Set(["OneSeshView.tsx", "ConversationTimeline.tsx", "HumanOperatingControls.tsx"]
    .map((name) => new URL(name, import.meta.url).href));
  const stylesheet = new URL("OneSeshView.css", import.meta.url).href;
  const compiled: string[] = [];
  const hook = registerHooks({
    resolve(specifier, context, next) {
      if (specifier === "./onesesh" && context.parentURL === new URL("OneSeshView.tsx", import.meta.url).href)
        return next(new URL("onesesh.ts", import.meta.url).href, context);
      return next(specifier, context);
    },
    load(url, context, next) {
      if (url === stylesheet) return {format: "module", source: "export {};", shortCircuit: true};
      if (!componentUrls.has(url)) return next(url, context);
      compiled.push(url);
      return {format: "module", source: typescript.transpileModule(readFileSync(new URL(url), "utf8"), {
        compilerOptions: {jsx: typescript.JsxEmit.ReactJSX, module: typescript.ModuleKind.ESNext,
          target: typescript.ScriptTarget.ES2022}, fileName: new URL(url).pathname,
      }).outputText, shortCircuit: true};
    },
  });
  const originalFetch = globalThis.fetch;
  let requests = 0, selections = 0;
  globalThis.fetch = async () => {requests++; throw new Error("SSR cannot request work");};
  try {
    const {OneSeshView} = await import("./OneSeshView.tsx");
    const draft = "Still composing this thought.";
    const html = renderToStaticMarkup(createElement(OneSeshView, {
      snapshot: {schema_version: 1, session_id: "owner-1656", version: 1,
        focus_branch_id: "research-a", head: "1".repeat(64), read_only: true, messages: [],
        attention_events: [{ordinal: 1, from_branch_id: null, to_branch_id: "research-a", after_message_id: null}]},
      investigations: freshInvestigations(), draft,
      onSelectInvestigation: () => {selections++;}, onSubmitMessage: () => {throw new Error("SSR cannot submit");},
    }));
    assert.match(html, /General conversation/);
    assert.match(html, /Current focus: Memory study/);
    assert.ok(html.includes(draft));
    assert.equal(requests, 0);
    assert.equal(selections, 0);
    assert.deepEqual(new Set(compiled), componentUrls);
  } finally {globalThis.fetch = originalFetch; hook.deregister();}
});
