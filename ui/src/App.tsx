import { useEffect, useMemo, useRef, useState } from "react";
import { OwnerInputAdmission } from "./OwnerInputAdmission.tsx";
import { admissionAvailability, admissionCandidate } from "./ownerAdmission.ts";
import { CommandWorkbench } from "./CommandWorkbench.tsx";
import { DurableCommands } from "./durableCommands.ts";
import { PendingCommandStore } from "./pendingCommand.ts";
import {
  CommandLedger,
  commandsBlocked,
  draftAfterCommand,
  type CommandState,
  type CommandType,
} from "./commands.ts";
import { RunComparison } from "./RunComparison.tsx";
import { needsReconciliation, reconciliationLabel } from "./comparison.ts";
import { ResultsView } from "./ResultsView.tsx";
import { RelationshipsView } from "./RelationshipsView.tsx";
import { OneSeshView } from "./OneSeshView.tsx";
import { RequestContextInspector } from "./RequestContextInspector.tsx";
import { FutureContextSelection } from "./FutureContextSelection.tsx";
import { selectionAdvertised, selectionCommand, type SelectionCommand } from "./futureContextSelection.ts";
import { contextRequests } from "./contextRequests.ts";
import { requestContextSchema, requestContextSupported, type ContextInspection } from "./requestContext.ts";
import { OwnerContinuityPanel } from "./OwnerContinuityPanel.tsx";
import { ReturnViewPanel } from "./ReturnViewPanel.tsx";
import { returnViewProjection } from "./returnView.ts";
import { OperatingQueuePanel } from "./OperatingQueuePanel.ts";
import { operatingQueueProjection } from "./operatingQueue.ts";
import { advertisedOwnerContinuity } from "./advertisedContinuity.ts";
import { conversationProjection } from "./oneseshProjection.ts";
import type { ConversationProjection } from "./oneseshProjection.ts";
import { humanCommandSupported } from "./ownerCommandSupport.ts";
import { emptyHumanPlan, type HumanPlanDraft } from "./humanPlan.ts";
import type { HumanOperatingCommand } from "./HumanOperatingControls.tsx";
import { visibleRepliesProjection, type ReplyTimeline } from "./visibleReplies.ts";
import { parseEvidenceSummary } from "./results.ts";
import {
  errorMessage,
  getEvidence,
  getSnapshot,
  getRequestContext,
  getVisibleReply,
  ReadCoordinator,
} from "./api.ts";
import {
  branchDepth,
  budgetAmount,
  digestLabel,
  field,
  filterRuns,
  isLinked,
  isObject,
  linkedEvidence,
  readable,
  selectedEntity,
  toReadModel,
} from "./model.ts";
import type {
  Entity,
  Evidence,
  JsonObject,
  ReadModel,
  RemoteState,
  Selection,
} from "./types.ts";

function Status({ value }: { value: string | null }) {
  const risk =
    value && /uncertain|fail|error|dispatch|reassess|unresolved/.test(value);
  return (
    <span className={`state-label ${risk ? "state-risk" : ""}`}>
      {value ? readable(value) : "Not recorded"}
    </span>
  );
}

function EntityButton({
  entity,
  selected,
  model,
  onSelect,
  children,
}: {
  entity: Entity;
  selected: Entity | null;
  model: ReadModel;
  onSelect: (selection: Selection) => void;
  children?: React.ReactNode;
}) {
  const active = selected?.id === entity.id && selected.kind === entity.kind;
  return (
    <button
      className={`entity-button ${isLinked(entity, selected, model) ? "linked" : ""}`}
      aria-pressed={active}
      onClick={() => onSelect({ kind: entity.kind, id: entity.id })}
    >
      {children ?? (
        <>
          <span>{entity.label}</span>
          <small>{digestLabel(entity.id)}</small>
        </>
      )}
    </button>
  );
}

export function App() {
  const token = useRef("");
  const request = useRef(new ReadCoordinator());
  const contextRead = useRef(new ReadCoordinator());
  const [contextSelection, setContextSelection] = useState("");
  const [contextInspection, setContextInspection] = useState<ContextInspection>({phase:"idle"});
  const commandLedger = useRef(new CommandLedger());
  const durable = useRef<DurableCommands | null>(null);
  const commandInFlight = useRef(false);
  const [commandsReady, setCommandsReady] = useState(false);
  const [checkingCommand, setCheckingCommand] = useState(false);
  const [commandState, setCommandState] = useState<CommandState>({
    phase: "idle",
  });
  const [commandError, setCommandError] = useState("");
  const [compareRunId, setCompareRunId] = useState("");
  const [tokenInput, setTokenInput] = useState("");
  const [snapshot, setSnapshot] = useState<RemoteState<ReadModel>>({
    phase: "idle",
  });
  const [selection, setSelection] = useState<Selection>(null);
  const [query, setQuery] = useState("");
  const [questionId, setQuestionId] = useState("");
  const [loadedAt, setLoadedAt] = useState<string | null>(null);
  const [conversation, setConversation] = useState<ConversationProjection | null>(null);
  const [conversationError, setConversationError] = useState("");
  const [replyTimeline, setReplyTimeline] = useState<ReplyTimeline>();
  const contextChoices = useMemo(() => {
    try { return {requests:contextRequests(replyTimeline), error:""}; }
    catch (cause) { return {requests:[], error:errorMessage(cause)}; }
  }, [replyTimeline]);
  const [configuredSessionId, setConfiguredSessionId] = useState<string | null>(null);
  const [workspaceView, setWorkspaceView] = useState<"conversation" | "records">("conversation");
  const [ownerDraft, setOwnerDraft] = useState("");
  const [planDrafts, setPlanDrafts] = useState<Record<string, HumanPlanDraft>>({});
  const draftSession = useRef<string | null>(null);

  useEffect(() => () => { request.current.cancel(); contextRead.current.cancel(); }, []);
  useEffect(() => {
    if (!commandsBlocked(commandState)) return;
    const protectPendingCommand = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", protectPendingCommand);
    return () =>
      window.removeEventListener("beforeunload", protectPendingCommand);
  }, [commandState]);

  async function refresh(sessionToken: string) {
    if (commandInFlight.current) return;
    contextRead.current.cancel();
    setContextSelection("");
    setContextInspection({phase:"idle"});
    token.current = sessionToken;
    setTokenInput("");
    setSnapshot({ phase: "loading" });
    try {
      let timeline: ReplyTimeline | undefined;
      const result = await request.current.run(async (signal) => {
        const value = await getSnapshot(sessionToken, signal);
        try {
          const owner = conversationProjection(value);
          if (owner) timeline = await visibleRepliesProjection(value, owner.session, owner.investigations);
        } catch { /* Original owner projection below reports its own bounded error. */ }
        return value;
      });
      if (!result.current) return;
      setReplyTimeline(timeline);
      const model = toReadModel(result.value);
      try {
        const projected = conversationProjection(result.value);
        const configured = (result.value as unknown as JsonObject).configured_human_session_id;
        const sessionId = typeof configured === "string" && configured.trim() && configured.length <= 200 ? configured : null;
        const scope = sessionId ? `${model.snapshot.coordinator_id}:${sessionId}` : null;
        if (draftSession.current !== scope) { setOwnerDraft(""); setPlanDrafts({}); }
        draftSession.current = scope;
        setConfiguredSessionId(sessionId);
        setConversation(projected);
        setConversationError("");
      } catch (cause) {
        setConversation(null);
        setConfiguredSessionId(null);
        setConversationError(errorMessage(cause));
      }
      setSnapshot({ phase: "ready", value: model });
      setCommandsReady(false);
      try {
        const coordinator = model.snapshot.coordinator_id;
        if (!coordinator || !navigator.locks)
          throw new Error("Reading is available. Commands require coordinator identity, browser storage and Web Locks.");
        if (durable.current?.store.coordinator !== coordinator) {
          if (commandsBlocked(commandLedger.current.state) || durable.current?.store.read())
            throw new Error("Reconnect to the original lab to reconcile its pending command.");
          commandLedger.current.discardReview();
          durable.current = new DurableCommands(commandLedger.current,
            new PendingCommandStore(window.localStorage, coordinator),
            (name, action) => navigator.locks.request(name, action));
        }
        durable.current.humanSessionId = typeof (result.value as unknown as JsonObject).configured_human_session_id === "string"
          ? String((result.value as unknown as JsonObject).configured_human_session_id) : undefined;
        durable.current.restore();
        const restored = commandLedger.current.state;
        if (restored.phase === "uncertain" && restored.command.type === "human_message" &&
            typeof restored.command.payload.text === "string") {
          const retainedText = restored.command.payload.text;
          setOwnerDraft((current) => current || retainedText);
        }
        if (commandLedger.current.state.phase === "committed" || commandLedger.current.state.phase === "admitted")
          commandLedger.current.discardReview();
        setCommandState(commandLedger.current.state);
        setCommandsReady(true);
        setCommandError("");
      } catch (cause) {
        setCommandError(errorMessage(cause));
      }
      setSelection((current) =>
        selectedEntity(model, current) ? current : null,
      );
      setQuestionId((current) =>
        model.questions.some((question) => question.id === current)
          ? current
          : "",
      );
      setLoadedAt(
        new Date().toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }),
      );
    } catch (error) {
      setSnapshot({ phase: "error", message: errorMessage(error) });
    }
  }

  function disconnect() {
    if (commandInFlight.current) return;
    request.current.cancel();
    contextRead.current.cancel();
    setContextSelection("");
    setContextInspection({phase:"idle"});
    token.current = "";
    setTokenInput("");
    setSnapshot({ phase: "idle" });
    setSelection(null);
    setLoadedAt(null);
    setQuery("");
    setQuestionId("");
    setCompareRunId("");
    setCommandsReady(false);
    setConversation(null);
    setConversationError("");
    setReplyTimeline(undefined);
    setConfiguredSessionId(null);
    setOwnerDraft("");
    setPlanDrafts({});
    draftSession.current = null;
  }

  async function inspectContext(key: string) {
    contextRead.current.cancel();
    setContextSelection(key);
    setContextInspection({phase:"idle"});
    if (!key || snapshot.phase !== "ready" || !conversation || !requestContextSupported(snapshot.value.snapshot)) return;
    const selected = contextChoices.requests.find(value => value.key === key);
    if (!selected) return;
    const head = snapshot.value.snapshot.head;
    if (typeof head !== "string") return;
    setContextInspection({phase:"loading"});
    try {
      const result = await contextRead.current.run(signal => getRequestContext(token.current,
        {owner: conversation.session.session_id, request:selected, head, schema:requestContextSchema(snapshot.value.snapshot)}, signal));
      if (result.current) setContextInspection({phase:"ready", value:result.value});
    } catch (cause) { setContextInspection({phase:"error", message:errorMessage(cause)}); }
  }

  function reviewCommand(type: CommandType, payload: JsonObject) {
    if (!commandsReady || commandInFlight.current)
      throw new Error("Connect to a lab with durable command recovery before preparing a command.");
    if (snapshot.phase !== "ready")
      throw new Error("Read a snapshot before preparing a command.");
    setCommandError("");
    setCommandState(
      commandLedger.current.prepare(
        type,
        payload,
        snapshot.value.snapshot.head,
      ),
    );
  }

  async function sendReviewedCommand() {
    if (snapshot.phase !== "ready" || !commandsReady || commandInFlight.current ||
        !durable.current || durable.current.store.coordinator !== snapshot.value.snapshot.coordinator_id ||
        typeof snapshot.value.snapshot.head !== "string") return;
    let accepted = false;
    commandInFlight.current = true;
    setCheckingCommand(true);
    setCommandError("");
    try {
      const state = commandLedger.current.state;
      if (state.phase === "review") setCommandState({ phase: "sending", command: state.command });
      const pending = durable.current.send(
        token.current,
        snapshot.value.snapshot.head,
      );
      const outcome = await pending;
      setCommandState(outcome);
      accepted = acceptHumanCommand(outcome);
    } catch (cause) {
      setCommandError(errorMessage(cause));
    } finally {
      setCommandState(commandLedger.current.state);
      commandInFlight.current = false;
      setCheckingCommand(false);
    }
    if (accepted) await refresh(token.current);
  }

  function acceptHumanCommand(state: CommandState) {
    if (state.phase === "committed" && state.command.type === "human_message") {
      setOwnerDraft((current) => draftAfterCommand(current, state));
    }
    // Keep the exact selection receipt visible until an explicit refresh.
    // Neither receipt confirmation nor reconnect applies a pending choice.
    return state.phase === "committed" && state.command.type.startsWith("human_") && !selectionCommand(state.command.type);
  }

  async function sendHumanCommand(type: "human_start" | "human_message" | "human_focus", payload: JsonObject) {
    if (!configuredSessionId || !commandsReady || commandInFlight.current ||
        snapshot.phase !== "ready" || !durable.current ||
        commandLedger.current.state.phase !== "idle") return;
    try {
      reviewCommand(type, payload);
      await sendReviewedCommand();
    } catch (cause) { setCommandError(errorMessage(cause)); }
  }

  function reviewHumanOperatingCommand(type: HumanOperatingCommand, payload: JsonObject) {
    if (!conversation || snapshot.phase !== "ready" || commandLedger.current.state.phase !== "idle" ||
        !humanCommandSupported(snapshot.value.snapshot, type))
      throw new Error("This owner action is not available in the current snapshot, or another command needs resolution.");
    const selected = conversation.investigations.find((item) => item.branch_id === conversation.session.focus_branch_id);
    if (!selected) throw new Error("Select an investigation before reviewing this action.");
    if (type === "human_result_seen") {
      if (!conversation.results?.some((item) => item.outcome_id === payload.outcome_id && item.branch_id === selected.branch_id && !item.seen))
        throw new Error("Choose an unseen arrival from the selected investigation.");
    } else if (payload.branch_id !== selected.branch_id || selected.mode_version === undefined ||
        payload.expected_version !== selected.mode_version || type === "human_mode" && payload.mode === "Execution" && !selected.plan_digest)
      throw new Error("Refresh the selected investigation's mode version and accepted plan before reviewing this action.");
    reviewCommand(type, payload);
  }

  function reviewContextChoice(type: SelectionCommand, payload: JsonObject) {
    if (!conversation || snapshot.phase !== "ready" || commandLedger.current.state.phase !== "idle" ||
        !selectionAdvertised(snapshot.value.snapshot) || contextInspection.phase !== "ready" ||
        contextInspection.value.schema !== "request-context/2")
      throw new Error("Refresh current future-choice support before reviewing a choice.");
    const inspected = contextInspection.value, future = inspected.future_selection;
    const selected = contextChoices.requests.find(x => x.key === contextSelection);
    if (!future || future.head !== snapshot.value.snapshot.head || future.human_session_id !== conversation.session.session_id ||
        future.session_id !== selected?.investigator_id || payload.destination_id !== future.session_id ||
        payload.expected_session_version !== future.session_version || payload.expected_selection_revision !== future.selection_revision ||
        type === "human_context_selection_apply" && (!future.boundary.compatible ||
          payload.pending_selection_revision !== future.pending?.revision))
      throw new Error("The current discussion, snapshot or pending choice changed. Refresh before reviewing.");
    reviewCommand(type, payload);
  }

  async function checkCommandReceipt() {
    if (!commandsReady || commandInFlight.current || !durable.current ||
        snapshot.phase !== "ready" || durable.current.store.coordinator !== snapshot.value.snapshot.coordinator_id) return;
    commandInFlight.current = true;
    setCheckingCommand(true);
    setCommandError("");
    let accepted = false;
    try { accepted = acceptHumanCommand(await durable.current.reconcile(token.current)); }
    catch (cause) { setCommandError(errorMessage(cause)); }
    finally {
      setCommandState(commandLedger.current.state);
      commandInFlight.current = false;
      setCheckingCommand(false);
    }
    if (accepted) await refresh(token.current);
  }

  function reviewAdmission(messageId: string) {
    try {
      if (!durable.current || commandLedger.current.state.phase !== "idle" ||
          admissionAvailability(model?.snapshot, continuity) !== "available" || continuity.phase !== "ready")
        throw new Error("Refresh qualified owner admission support before reviewing this action.");
      const input = continuity.value.inputs.find((entry) => entry.message_id === messageId);
      if (!input || !admissionCandidate(input) || input.branch_id === null)
        throw new Error("Only a verified stored, branch-associated message without an admission can be reviewed.");
      durable.current.admissionSource = Object.freeze({branch_id: input.branch_id, ordinal: input.ordinal, text_sha256: input.text_sha256});
      reviewCommand("lab_enqueue", {item_id: crypto.randomUUID(), message_id: input.message_id});
    } catch (cause) { setCommandError(errorMessage(cause)); }
  }

  const model = snapshot.phase === "ready" ? snapshot.value : null;
  const continuity = useMemo(() => advertisedOwnerContinuity(model?.snapshot, conversation), [model, conversation]);
  const returnView = useMemo(() => returnViewProjection(model?.snapshot, conversation), [model, conversation]);
  const selected = model ? selectedEntity(model, selection) : null;
  const runs = model ? filterRuns(model, questionId, query) : [];
  const busy = snapshot.phase === "loading" || checkingCommand;
  const conversationBusy = busy || !commandsReady || commandState.phase !== "idle";

  return (
    <>
      <a className="skip-link" href="#workspace">
        Skip to research views
      </a>
      <header className="app-header">
        <div className="identity">
          <span className="lab-mark" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          <div>
            <h1>Research lab</h1>
            <p>Linked research workspace</p>
          </div>
        </div>
        <div className="header-actions">
          <span className="read-only">Own-lab alpha</span>
          {token.current && (
            <>
              <button
                disabled={busy}
                onClick={() => void refresh(token.current)}
              >
                Refresh snapshot
              </button>
              <button className="quiet" disabled={checkingCommand} onClick={disconnect}>
                Disconnect
              </button>
            </>
          )}
        </div>
      </header>
      <aside className="qualification">
        <strong>Local operations.</strong> Commands require a reviewed snapshot.
        Provider execution, branch forking, uncertain-work recovery and cloud
        operation are not qualified by this interface.
      </aside>
      {!model && (
        <section className="connection" aria-label="Connect to a lab">
          <div>
            <h2>Read your lab</h2>
            <p>
              Use the session token from the local service. It stays in this
              page’s memory and is cleared on disconnect or reload.
            </p>
          </div>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void refresh(tokenInput.trim());
            }}
          >
            <label htmlFor="token">Session token</label>
            <div className="connection-input">
              <input
                id="token"
                type="password"
                value={tokenInput}
                onChange={(event) => setTokenInput(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                required
                disabled={busy}
              />
              <button type="submit" disabled={busy || !tokenInput.trim()}>
                Read snapshot
              </button>
            </div>
          </form>
          {snapshot.phase === "error" && (
            <p className="error" role="alert">
              {snapshot.message}
            </p>
          )}
          {busy && <p role="status">Reading the current lab snapshot…</p>}
        </section>
      )}
      <main id="workspace" tabIndex={-1}>
        <div className="snapshot-line" aria-live="polite">
          {model ? (
            <>
              <span
                className={`pause-state ${model.snapshot.paused ? "paused" : ""}`}
              >
                {model.snapshot.paused
                  ? "New claims paused"
                  : "New claims not paused"}
              </span>
              <span title={String(model.snapshot.head)}>
                Head{" "}
                <code>
                  {model.snapshot.head === null
                    ? "Not recorded"
                    : digestLabel(String(model.snapshot.head))}
                </code>
              </span>
              <span>Read at {loadedAt}</span>
              <span className="snapshot-note">Manual refresh</span>
            </>
          ) : (
            <span>{busy ? "Snapshot pending" : "No snapshot loaded"}</span>
          )}
        </div>
        {(model || commandState.phase !== "idle") && (
          <CommandWorkbench
            model={model}
            selected={selected}
            state={commandState}
            admissionSource={durable.current?.admissionSource}
            commandsReady={commandsReady && !busy}
            onReconcile={() => void checkCommandReceipt()}
            onReview={reviewCommand}
            onSend={() => void sendReviewedCommand()}
            onDiscard={() => {
              setCommandError("");
              setCommandState(commandLedger.current.discardReview());
            }}
            onRefresh={() => {
              if (token.current) void refresh(token.current);
            }}
          />
        )}
        {commandError && (
          <p className="error" role="alert">
            {commandError}
          </p>
        )}
        {model && conversationError && <p className="error" role="alert">{conversationError}</p>}
        {model && configuredSessionId && !conversation && !conversationError && <section className="connection" aria-label="Start your conversation">
          <div><h2>Start your conversation</h2><p>Keep your messages and investigation focus in this lab.</p></div>
          <button type="button" disabled={conversationBusy} onClick={() => void sendHumanCommand("human_start", {})}>Start conversation</button>
        </section>}
        {model && conversation && <>
          <nav className="query-bar" aria-label="Research workspace">
            <button type="button" aria-pressed={workspaceView === "conversation"}
              onClick={() => setWorkspaceView("conversation")}>Conversation</button>
            <button type="button" aria-pressed={workspaceView === "records"}
              onClick={() => setWorkspaceView("records")}>Lab records</button>
          </nav>
          <div hidden={workspaceView !== "conversation"}>
            <OneSeshView snapshot={conversation.session} investigations={conversation.investigations}
              timeline={replyTimeline}
              exactContext={<RequestContextInspector supported={requestContextSupported(model.snapshot)}
                requests={contextChoices.requests} selected={contextSelection}
                inspection={contextChoices.error ? {phase:"error", message:contextChoices.error} : contextInspection}
                onSelect={key => void inspectContext(key)}
                futureControls={contextInspection.phase === "ready" && contextInspection.value.schema === "request-context/2" &&
                  contextInspection.value.future_selection && !contextChoices.error ?
                  <FutureContextSelection key={`${contextSelection}:${contextInspection.value.head}`}
                    value={contextInspection.value.future_selection} items={contextInspection.value.items}
                    available={selectionAdvertised(model.snapshot)} busy={conversationBusy} onReview={reviewContextChoice} /> : undefined} />}
              loadCompleteReply={(reply, signal) => getVisibleReply(token.current, reply, conversation.session.head, signal)}
              draft={ownerDraft} onDraftChange={setOwnerDraft}
              submissionPending={conversationBusy} commandError={commandError}
              onSubmitMessage={(text) => void sendHumanCommand("human_message", {
                message_id: crypto.randomUUID(), text, expected_version: conversation.session.version,
              })}
              onSelectInvestigation={(branchId) => void sendHumanCommand("human_focus", {
                branch_id: branchId, expected_version: conversation.session.version,
              })}
              operating={{results: conversation.results,
                supported: (["human_accept_plan", "human_mode", "human_result_seen"] as HumanOperatingCommand[])
                  .filter((kind) => humanCommandSupported(model.snapshot, kind)),
                planDraft: planDrafts[conversation.session.focus_branch_id ?? ""] ?? emptyHumanPlan(),
                onPlanDraftChange: (draft) => {
                  const branch = conversation.session.focus_branch_id;
                  if (branch) setPlanDrafts((current) => ({...current, [branch]: draft}));
                }, onReview: reviewHumanOperatingCommand}} />
            <ReturnViewPanel state={returnView}
              branchLabels={Object.fromEntries(conversation.investigations.map((branch) => [branch.branch_id, branch.label]))} />
            <OperatingQueuePanel state={operatingQueueProjection(model.snapshot)} />
            <OwnerContinuityPanel state={continuity}
              branchLabels={Object.fromEntries(conversation.investigations.map((branch) => [branch.branch_id, branch.label]))}
              focusBranchId={conversation.session.focus_branch_id} />
            <OwnerInputAdmission snapshot={model.snapshot} continuity={continuity}
              labels={Object.fromEntries(conversation.investigations.map((branch) => [branch.branch_id, branch.label]))}
              disabled={conversationBusy} onReview={reviewAdmission} />
          </div>
        </>}
        <div hidden={Boolean(model && conversation && workspaceView === "conversation")}>
        {model && (
          <div className="query-bar">
            <label>
              Question
              <select
                value={questionId}
                onChange={(event) => {
                  setQuestionId(event.target.value);
                  setSelection(
                    event.target.value
                      ? { kind: "question", id: event.target.value }
                      : null,
                  );
                }}
              >
                <option value="">All questions</option>
                {model.questions.map((question) => (
                  <option key={question.id} value={question.id}>
                    {question.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="search-field">
              Find a run
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Run, status, branch or model"
              />
            </label>
            <button
              className="quiet"
              disabled={!selection && !query && !questionId}
              onClick={() => {
                setSelection(null);
                setQuery("");
                setQuestionId("");
              }}
            >
              Clear selection
            </button>
          </div>
        )}
        {model && selected?.kind === "run" && (
          <RunComparison
            model={model}
            selected={selected}
            compareRunId={compareRunId}
            onCompare={setCompareRunId}
          />
        )}
        <div className="workspace-grid">
          <section className="pane run-pane" aria-labelledby="runs-title">
            <header className="pane-heading">
              <h2 id="runs-title">Runs</h2>
              <span>
                {model ? `${runs.length} of ${model.runs.length}` : "No data"}
              </span>
            </header>
            <p className="pane-description">
              Select a run to trace its retained relationships and evidence.
            </p>
            <div className="table-scroll">
              <table>
                <caption className="sr-only">
                  Research runs and their declared branch and model bindings
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Run / specification</th>
                    <th scope="col">Status</th>
                    <th scope="col">Branch / model</th>
                  </tr>
                </thead>
                <tbody>
                  {model &&
                    runs.map((run) => (
                      <tr
                        key={run.id}
                        className={
                          isLinked(run, selected, model) ? "linked-row" : ""
                        }
                      >
                        <td>
                          <EntityButton
                            entity={run}
                            selected={selected}
                            model={model}
                            onSelect={setSelection}
                          >
                            <span title={run.id}>{digestLabel(run.id)}</span>
                            <small
                              title={field(run.raw, "spec_id") ?? undefined}
                            >
                              {digestLabel(
                                field(run.raw, "spec_id") ??
                                  "Specification not recorded",
                              )}
                            </small>
                          </EntityButton>
                        </td>
                        <td>
                          <Status value={run.status} />
                          {needsReconciliation(run.raw) && <small className="state-label state-risk">
                            Reconciliation required; current outcome uncertain
                          </small>}
                          {typeof run.raw.resource === "string" && (
                            <small>{run.raw.resource}</small>
                          )}
                        </td>
                        <td>
                          <span title={run.branchId ?? undefined}>
                            {run.branchId
                              ? digestLabel(run.branchId)
                              : "Not recorded"}
                          </span>
                          <small title={run.modelId ?? undefined}>
                            {run.modelId
                              ? digestLabel(run.modelId)
                              : "Not recorded"}
                          </small>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
            {!model && (
              <Empty
                title="No run data loaded"
                text="Connect to the local service to inspect retained executions."
              />
            )}
            {model && runs.length === 0 && (
              <Empty
                title={
                  model.runs.length
                    ? "No matching runs"
                    : "No executions recorded"
                }
                text={
                  model.runs.length
                    ? "Clear the search or choose another question."
                    : "This snapshot contains no runs. The inspector does not start experiments."
                }
              />
            )}
            {model && <Budget budget={model.snapshot.budget} />}
          </section>
          <section
            className="pane relationship-pane"
            aria-labelledby="relationships-title"
          >
            <header className="pane-heading">
              <h2 id="relationships-title">Relationships</h2>
              <span className="link-key">
                <i /> Linked selection
              </span>
            </header>
            <p className="pane-description">
              Declared branch ancestry and model lineage. Missing bindings stay
              visible.
            </p>
            <div className="relationship-columns">
              <section>
                <h3>Branches</h3>
                {model?.branches.map((branch) => (
                  <div
                    key={branch.id}
                    className="lineage-row"
                    style={{
                      paddingInlineStart: `${Math.min(branchDepth(branch, model.branches), 6) * 12}px`,
                    }}
                  >
                    <EntityButton
                      entity={branch}
                      selected={selected}
                      model={model}
                      onSelect={setSelection}
                    />
                    {branch.parentId && (
                      <p className="lineage-label">
                        From {digestLabel(branch.parentId)}
                      </p>
                    )}
                  </div>
                ))}
                {(!model || model.branches.length === 0) && (
                  <p className="empty-inline">
                    {model ? "No branches recorded." : "No branch data loaded."}
                  </p>
                )}
              </section>
              <section>
                <h3>Models</h3>
                {model?.models.map((item) => (
                  <div key={item.id} className="lineage-row">
                    <EntityButton
                      entity={item}
                      selected={selected}
                      model={model}
                      onSelect={setSelection}
                    >
                      <span title={item.id}>{digestLabel(item.label)}</span>
                      <small>
                        {field(item.raw, "backend") ?? "Backend not recorded"}
                      </small>
                    </EntityButton>
                    {item.status && (
                      <p className="lineage-label">
                        Load {readable(item.status)}
                      </p>
                    )}
                    {Array.isArray(item.raw.parents) &&
                      item.raw.parents.length > 0 && (
                        <p className="lineage-label">
                          From{" "}
                          {item.raw.parents
                            .filter(
                              (value): value is string =>
                                typeof value === "string",
                            )
                            .map(digestLabel)
                            .join(", ")}
                        </p>
                      )}
                  </div>
                ))}
                {(!model || model.models.length === 0) && (
                  <p className="empty-inline">
                    {model ? "No models recorded." : "No model data loaded."}
                  </p>
                )}
              </section>
            </div>
            {model && (
              <section className="records-section">
                <h3>Scientific records</h3>
                <p className="small-copy">
                  {selected
                    ? "Records connected to the selection are marked."
                    : "Select a record to read its statement and evidence."}
                </p>
                {model.records.map((record) => (
                  <div key={record.id} className="record-row">
                    <EntityButton
                      entity={record}
                      selected={selected}
                      model={model}
                      onSelect={setSelection}
                    >
                      <span>
                        {field(record.raw, "kind")
                          ? readable(String(record.raw.kind))
                          : "Record"}
                      </span>
                      <small>{record.label}</small>
                    </EntityButton>
                    {record.raw.needs_reassessment === true && (
                      <span className="reassessment">Needs reassessment</span>
                    )}
                  </div>
                ))}
                {!model.records.length && (
                  <p className="empty-inline">
                    No scientific records recorded.
                  </p>
                )}
              </section>
            )}
          </section>
          <section
            className="pane detail-pane"
            aria-labelledby="evidence-title"
          >
            <header className="pane-heading">
              <h2 id="evidence-title">Evidence &amp; detail</h2>
              {selected && <span>{readable(selected.kind)}</span>}
            </header>
            {model && selected ? (
              <Detail
                key={`${selected.kind}:${selected.id}`}
                model={model}
                selected={selected}
                token={token.current}
                onSelect={setSelection}
              />
            ) : (
              <Empty
                title="Select a retained item"
                text="A run, branch, model or scientific record opens its detail here. Only authorized evidence can be read."
              />
            )}
          </section>
        </div>
        <footer className="app-footer">
          <p>
            Selection links declared identifiers; it does not establish
            causality or validate a scientific claim.
          </p>
          <p>Pause stops new claims. Committed work may still be in flight.</p>
        </footer>
        </div>
      </main>
    </>
  );
}

function Empty({ title, text }: { title: string; text: string }) {
  return (
    <div className="empty-state">
      <h3>{title}</h3>
      <p>{text}</p>
    </div>
  );
}

function Budget({ budget }: { budget: JsonObject }) {
  const rows = [
    ["ceiling_nano_usd", "Ceiling"],
    ["reserved_nano_usd", "Reserved"],
    ["spent_nano_usd", "Spent"],
    ["available_nano_usd", "Available"],
  ];
  return (
    <section className="budget">
      <h3>Recorded budget</h3>
      <dl>
        {rows.map(([key, label]) => (
          <div key={key}>
            <dt>{label}</dt>
            <dd>{budgetAmount(budget[key])}</dd>
          </div>
        ))}
      </dl>
      <p>
        Reserved cost includes unresolved obligations. Values are from this
        snapshot.
      </p>
    </section>
  );
}

function Detail({
  model,
  selected,
  token,
  onSelect,
}: {
  model: ReadModel;
  selected: Entity;
  token: string;
  onSelect: (selection: Selection) => void;
}) {
  const evidence = linkedEvidence(model, selected);
  const [digest, setDigest] = useState(evidence[0] ?? "");
  const visibleDigest = evidence.includes(digest)
    ? digest
    : (evidence[0] ?? "");
  const [source, setSource] = useState<RemoteState<Evidence>>({
    phase: "idle",
  });
  const [retry, setRetry] = useState(0);
  const request = useRef(new ReadCoordinator());
  const head = model.snapshot.head;

  useEffect(() => {
    if (!visibleDigest) {
      setSource({ phase: "idle" });
      return;
    }
    setSource({ phase: "loading" });
    void request.current
      .run((signal) => getEvidence(token, visibleDigest, head, signal))
      .then((result) => {
        if (result.current) setSource({ phase: "ready", value: result.value });
      })
      .catch((error: unknown) =>
        setSource({ phase: "error", message: errorMessage(error) }),
      );
    return () => request.current.cancel();
  }, [visibleDigest, head, token, retry]);

  const statement = field(selected.raw, "statement", "text", "description");
  const bindings = [
    ["Identifier", selected.id],
    ["Status", selected.status ? readable(selected.status) : null],
    ["Current reconciliation", selected.kind === "run" ? reconciliationLabel(selected.raw) : null],
    ["Question", selected.questionId],
    ["Branch", selected.branchId],
    ["Model", selected.modelId],
    ["Run", selected.runId],
  ];
  return (
    <div className="detail-body">
      <header className="detail-title">
        <h3>
          {selected.kind === "record"
            ? readable(field(selected.raw, "kind") ?? "Scientific record")
            : selected.label}
        </h3>
        {selected.raw.needs_reassessment === true && (
          <p className="notice">
            A declared dependency changed. This record needs reassessment; it is
            not automatically false.
          </p>
        )}
      </header>
      {statement && <p className="source-prose statement">{statement}</p>}
      {selected.kind === "run" && needsReconciliation(selected.raw) && (
        <p className="notice">
          Reconciliation is required. The current outcome is uncertain even if a
          completed status was recorded earlier. Retained status and evidence do
          not resolve this ambiguity or authorize a retry.
        </p>
      )}
      {selected.status && /uncertain|dispatch/.test(selected.status) && (
        <p className="notice">
          Execution may have occurred. This status does not authorize a resend
          or establish non-execution.
        </p>
      )}
      <dl className="binding-list">
        {bindings
          .filter(([, value]) => value !== null)
          .map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
      </dl>
      {selected.kind === "run" && (!selected.branchId || !selected.modelId) && (
        <p className="small-copy">
          {!selected.branchId ? "Branch binding is not recorded. " : ""}
          {!selected.modelId ? "No direct model field is recorded. Recorded relationships below may identify an input or adopted output." : ""}
        </p>
      )}
      {selected.kind === "run" && <ExecutionTrace raw={selected.raw} />}
      <RelationshipsView model={model} selected={selected} onSelect={onSelect} />
      <section className="source-desk" aria-label="Authorized evidence reader">
        <header>
          <h3>Visible evidence</h3>
          <span>
            {evidence.length} reference{evidence.length === 1 ? "" : "s"}
          </span>
        </header>
        {!evidence.length && (
          <p className="empty-inline">
            No visible evidence reference is attached to this selection.
          </p>
        )}
        {evidence.length > 0 && (
          <label className="evidence-select">
            Source
            <select
              value={visibleDigest}
              onChange={(event) => setDigest(event.target.value)}
            >
              {evidence.map((sha) => (
                <option key={sha} value={sha}>
                  {digestLabel(sha)}
                </option>
              ))}
            </select>
          </label>
        )}
        {source.phase === "loading" && (
          <p role="status">Reading verified retained evidence…</p>
        )}
        {source.phase === "error" && (
          <div className="error" role="alert">
            <p>{source.message}</p>
            <button onClick={() => setRetry((value) => value + 1)}>
              Retry evidence read
            </button>
          </div>
        )}
        {source.phase === "ready" &&
          source.value.sha256 === visibleDigest &&
          source.value.head === head && (
            <article className="source-page">
              <div className="source-meta">
                <span>{source.value.media_type}</span>
                <span>{source.value.size_bytes.toLocaleString()} bytes</span>
              </div>
              <ResultsView
                evidence={source.value}
                onSelect={onSelect}
                available={{
                  runs: new Set(model.runs.map((run) => run.id)),
                  models: new Set(model.models.map((item) => item.id)),
                }}
              />
              {source.value.text.length ? (
                parseEvidenceSummary(source.value) ? (
                  <details className="raw-details">
                    <summary>Retained source text</summary>
                    <pre tabIndex={0}>{source.value.text}</pre>
                  </details>
                ) : (
                  <pre className="source-prose" tabIndex={0}>
                    {source.value.text}
                  </pre>
                )
              ) : (
                <p className="empty-inline">
                  This retained evidence is an empty text artifact.
                </p>
              )}
              <details className="source-origin">
                <summary>Source and provenance</summary>
                <dl>
                  <div>
                    <dt>Content SHA-256</dt>
                    <dd>{source.value.sha256}</dd>
                  </div>
                  <div>
                    <dt>Snapshot head</dt>
                    <dd>{String(source.value.head)}</dd>
                  </div>
                </dl>
                <p>
                  The service authorizes this reference and verifies retained
                  bytes before returning text. A verified artifact does not
                  establish that its interpretation is true.
                </p>
              </details>
            </article>
          )}
      </section>
      <details className="raw-details">
        <summary>Recorded fields</summary>
        <pre>{JSON.stringify(selected.raw, null, 2)}</pre>
      </details>
    </div>
  );
}

function ExecutionTrace({ raw }: { raw: JsonObject }) {
  const attempts = Array.isArray(raw.attempts)
    ? raw.attempts.filter(isObject)
    : [];
  const outcomes = Array.isArray(raw.outcomes)
    ? raw.outcomes.filter(isObject)
    : [];
  return (
    <section className="execution-trace">
      <h3>Execution trace</h3>
      {attempts.length > 0 ? (
        <ol>
          {attempts.map((attempt, index) => (
            <li key={field(attempt, "id") ?? index}>
              <div>
                <span title={field(attempt, "id") ?? undefined}>
                  {digestLabel(
                    field(attempt, "id") ?? "Attempt identifier not recorded",
                  )}
                </span>
                <Status value={field(attempt, "status")} />
              </div>
              {outcomes
                .filter((outcome) => outcome.attempt_id === attempt.id)
                .map((outcome, outcomeIndex) => (
                  <p key={field(outcome, "id") ?? outcomeIndex}>
                    {readable(
                      field(outcome, "status") ?? "Status not recorded",
                    )}
                    {outcome.accepted === true
                      ? "; accepted result"
                      : "; not accepted"}
                    {outcome.anomaly === true ? "; retained anomaly" : ""}
                  </p>
                ))}
            </li>
          ))}
        </ol>
      ) : (
        <p className="empty-inline">No execution attempts recorded.</p>
      )}
    </section>
  );
}
