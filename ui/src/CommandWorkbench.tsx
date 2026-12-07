import { useState } from "react";
import {
  commandsBlocked,
  parseSpecification,
  reservationNanos,
  type CommandState,
  type CommandType,
} from "./commands.ts";
import { budgetAmount, digestLabel, isObject } from "./model.ts";
import type { Entity, JsonObject, ReadModel } from "./types.ts";
import { workbenchCommands, type WorkbenchCommand } from "./ownerCommandSupport.ts";
import type { AdmissionSource } from "./ownerAdmission.ts";
import { selectionCommand } from "./futureContextSelection.ts";

export function CommandWorkbench({
  model,
  selected,
  state,
  onReview,
  onSend,
  onDiscard,
  onRefresh,
  onReconcile,
  commandsReady,
  admissionSource,
}: {
  model: ReadModel | null;
  selected: Entity | null;
  state: CommandState;
  onReview: (type: CommandType, payload: JsonObject) => void;
  onSend: () => void;
  onDiscard: () => void;
  onRefresh: () => void;
  onReconcile: () => void;
  commandsReady: boolean;
  admissionSource?: AdmissionSource;
}) {
  const [requestedMode, setMode] = useState<WorkbenchCommand>("record");
  const supported = workbenchCommands(model?.snapshot ?? null);
  const mode = supported.includes(requestedMode) ? requestedMode : supported[0] ?? "create_question";
  const [text, setText] = useState("");
  const [title, setTitle] = useState("");
  const [branchId, setBranchId] = useState("");
  const [questionId, setQuestionId] = useState("");
  const [kind, setKind] = useState("observation");
  const [spec, setSpec] = useState("");
  const [reservation, setReservation] = useState("0");
  const [resource, setResource] = useState("cpu");
  const [error, setError] = useState("");
  const selectedBranch =
    branchId ||
    (selected?.kind === "branch" ? selected.id : selected?.branchId) ||
    "";
  const branchQuestion =
    model?.branches.find((branch) => branch.id === selectedBranch)
      ?.questionId ?? "";
  const selectedQuestion =
    mode === "create_branch"
      ? questionId ||
        (selected?.kind === "question" ? selected.id : selected?.questionId) ||
        branchQuestion
      : branchQuestion;
  const locked =
    commandsBlocked(state) ||
    state.phase === "review" ||
    state.phase === "acknowledged" || state.phase === "committed" || state.phase === "admitted";
  const available = commandsReady && supported.length > 0 && !!model && typeof model.snapshot.head === "string";

  function review() {
    setError("");
    try {
      if (!model)
        throw new Error("Read a snapshot before reviewing a command.");
      if (!supported.includes(mode))
        throw new Error("This service does not support the selected command.");
      let payload: JsonObject;
      switch (mode) {
        case "create_question":
          if (!text.trim()) throw new Error("Write the research question.");
          payload = { text: text.trim() };
          break;
        case "create_branch":
          if (
            !model.questions.some(
              (question) => question.id === selectedQuestion,
            ) ||
            !title.trim()
          )
            throw new Error(
              "Choose a current question and name the new branch.",
            );
          payload = { question_id: selectedQuestion, title: title.trim() };
          break;
        case "record":
          if (
            !model.branches.some((branch) => branch.id === selectedBranch) ||
            !text.trim()
          )
            throw new Error(
              "Choose a current branch and write the scientific statement.",
            );
          payload = {
            record: {
              kind,
              branch_id: selectedBranch,
              statement: text.trim(),
              evidence: [],
              dependencies: [],
              schema_version: 1,
            },
          };
          break;
        case "propose_experiment": {
          if (!model.snapshot.paused)
            throw new Error(
              "Pause new claims before queuing a proposal in this console.",
            );
          if (
            !model.branches.some((branch) => branch.id === selectedBranch) ||
            !selectedQuestion
          )
            throw new Error(
              "Choose the current branch that will own this proposal.",
            );
          const specification = parseSpecification(spec);
          if (
            specification.branch_id &&
            specification.branch_id !== selectedBranch
          )
            throw new Error(
              "The specification's branch does not match the selected branch.",
            );
          if (
            specification.question_id &&
            specification.question_id !== selectedQuestion
          )
            throw new Error(
              "The specification's question does not match the branch's question.",
            );
          const nanos = reservationNanos(reservation);
          const availableBudget = model.snapshot.budget.available_nano_usd;
          if (
            typeof availableBudget !== "number" ||
            !Number.isSafeInteger(availableBudget) ||
            nanos > availableBudget
          )
            throw new Error(
              "The reservation cannot be verified against the available budget. Refresh and review the released authority.",
            );
          payload = {
            specification: {
              ...specification,
              branch_id: selectedBranch,
              question_id: selectedQuestion,
            },
            resource,
            reservation_nano_usd: nanos,
            replication: false,
          };
          break;
        }
        case "pause":
          payload = { paused: !model.snapshot.paused };
          break;
        default:
          throw new Error("Use the conversation controls for owner messages and focus.");
      }
      onReview(mode, payload);
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "The command could not be prepared.",
      );
    }
  }

  return (
    <section id="lab-command-workbench" className="command-workbench" aria-label="Lab command workbench">
      <details open={state.phase !== "idle" || undefined}>
        <summary>
          Lab commands{" "}
          <span>Review against the current snapshot before sending</span>
        </summary>
        {state.phase !== "idle" && (
          <CommandReceipt
            state={state}
            currentHead={model?.snapshot.head ?? null}
            onSend={onSend}
            onDiscard={onDiscard}
            onRefresh={onRefresh}
            onReconcile={onReconcile}
            commandsReady={commandsReady}
            admissionSource={admissionSource}
          />
        )}
        <form
          onSubmit={(event) => {
            event.preventDefault();
            review();
          }}
        >
          <fieldset disabled={!available || locked}>
            <legend>Prepare a command</legend>
            <div className="command-fields">
              <label>
                Action
                <select
                  value={mode}
                  onChange={(event) => {
                    setMode(event.target.value as WorkbenchCommand);
                    setError("");
                  }}
                >
                  {supported.includes("record") && <option value="record">Record a scientific statement</option>}
                  {supported.includes("propose_experiment") && <option value="propose_experiment">
                    Queue an experiment proposal
                  </option>}
                  {supported.includes("create_question") && <option value="create_question">
                    Create a research question
                  </option>}
                  {supported.includes("create_branch") && <option value="create_branch">Create an empty branch</option>}
                  {supported.includes("pause") && <option value="pause">
                    {model?.snapshot.paused
                      ? "Resume new claims"
                      : "Pause new claims"}
                  </option>}
                  {supported.length === 0 && <option value="create_question">No supported lab commands</option>}
                </select>
              </label>
              {mode === "create_branch" && (
                <label>
                  Question
                  <select
                    value={selectedQuestion}
                    onChange={(event) => setQuestionId(event.target.value)}
                    required
                  >
                    <option value="">Choose a question</option>
                    {model?.questions.map((question) => (
                      <option key={question.id} value={question.id}>
                        {question.label}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {(mode === "record" || mode === "propose_experiment") && (
                <label>
                  Branch
                  <select
                    value={selectedBranch}
                    onChange={(event) => setBranchId(event.target.value)}
                    required
                  >
                    <option value="">Choose a branch</option>
                    {model?.branches.map((branch) => (
                      <option key={branch.id} value={branch.id}>
                        {branch.label}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {mode === "record" && (
                <label>
                  Record type
                  <select
                    value={kind}
                    onChange={(event) => setKind(event.target.value)}
                  >
                    <option value="observation">Observation</option>
                    <option value="hypothesis">Hypothesis</option>
                    <option value="interpretation">Interpretation</option>
                    <option value="contradiction">Contradiction</option>
                  </select>
                </label>
              )}
              {mode === "create_branch" && (
                <label>
                  Branch title
                  <input
                    value={title}
                    onChange={(event) => setTitle(event.target.value)}
                    required
                    maxLength={500}
                  />
                </label>
              )}
              {(mode === "record" || mode === "create_question") && (
                <label className="command-wide">
                  {mode === "record"
                    ? "Scientific statement"
                    : "Research question"}
                  <textarea
                    value={text}
                    onChange={(event) => setText(event.target.value)}
                    required
                    maxLength={20000}
                    rows={3}
                  />
                </label>
              )}
              {mode === "propose_experiment" && (
                <>
                  <label>
                    Resource
                    <select
                      value={resource}
                      onChange={(event) => setResource(event.target.value)}
                    >
                      <option value="cpu">CPU</option>
                      <option value="gpu">GPU</option>
                    </select>
                  </label>
                  <label>
                    Maximum reservation (USD)
                    <input
                      inputMode="decimal"
                      value={reservation}
                      onChange={(event) => setReservation(event.target.value)}
                      required
                    />
                  </label>
                  <label className="command-wide">
                    Scientific specification (JSON)
                    <textarea
                      className="spec-input"
                      rows={6}
                      value={spec}
                      onChange={(event) => setSpec(event.target.value)}
                      spellCheck={false}
                      required
                    />
                  </label>
                </>
              )}
            </div>
            <p className="command-explanation">
              {mode === "record"
                ? "This records a statement without attached evidence. It does not turn an interpretation into a verified finding."
                : mode === "propose_experiment"
                  ? "This reserves budget and queues a CPU or GPU execution under existing authority. New claims must be paused here; a worker may claim queued work after claims resume. Investigator requests and recovery use the dedicated coordinator path. No automatic replication is requested."
                  : mode === "pause"
                    ? model?.snapshot.paused
                      ? "Resuming allows workers to claim queued work under existing authority. Review the queue before resuming."
                      : "Pausing denies new claims. It does not cancel work already claimed or resolve uncertain execution."
                    : mode === "create_branch"
                      ? "This creates an empty branch under the question. It does not copy evidence, records or model state."
                      : "This adds a question to the retained lab state."}
            </p>
            <button type="submit">Review command</button>
          </fieldset>
        </form>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <p className="command-limit">
          Branch forking is unavailable: the current server gate does not fully
          qualify settlement and reconciliation. Uncertain-work recovery
          requires the operator workflow. Neither command can be sent from this
          console.
        </p>
      </details>
    </section>
  );
}

function CommandReceipt({
  state,
  currentHead,
  onSend,
  onDiscard,
  onRefresh,
  onReconcile,
  commandsReady,
  admissionSource,
}: {
  state: Exclude<CommandState, { phase: "idle" }>;
  currentHead: ReadModel["snapshot"]["head"];
  onSend: () => void;
  onDiscard: () => void;
  onRefresh: () => void;
  onReconcile: () => void;
  commandsReady: boolean;
  admissionSource?: AdmissionSource;
}) {
  const stale = state.command.expected_head !== currentHead;
  const record = state.command.payload.record;
  const actionLabel =
    state.command.type === "pause"
      ? state.command.payload.paused === true
        ? "Pause new claims"
        : "Resume new claims"
      : {
          create_question: "Create a research question",
          create_branch: "Create an empty branch",
          record: "Record a scientific statement",
          propose_experiment: "Queue an experiment proposal",
          human_start: "Start the owner conversation",
          human_message: "Retain your message",
          human_focus: "Change investigation focus",
          human_accept_plan: "Accept plan and return to Planning (no execution)",
          human_mode: "Change the selected investigation mode",
          human_result_seen: "Mark result seen (not scientific agreement)",
          lab_enqueue: "Admit stored message to its original investigation inbox (no dispatch)",
          human_context_selection: "Save a future optional-evidence choice (no dispatch)",
          human_context_selection_apply: "Apply the exact saved choice at a compatible boundary (no dispatch)",
        }[state.command.type];
  function saveEnvelope() {
    const blob = new Blob(
      [
        JSON.stringify(
          {
            command: state.command,
            phase: state.phase,
            ...(state.phase === "acknowledged" || state.phase === "committed" || state.phase === "admitted"
              ? { receipt: state.receipt }
              : {}),
          },
          null,
          2,
        ),
      ],
      { type: "application/json" },
    );
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `lab-command-${state.command.command_id}.json`;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <section
      className={`command-receipt command-${state.phase}`}
      aria-live="polite"
    >
      <h3>
        {state.phase === "review"
          ? "Review this command"
          : state.phase === "sending"
            ? "Command awaiting receipt"
            : state.phase === "uncertain"
              ? "Command outcome unknown"
              : state.phase === "acknowledged"
                ? "Command acknowledged"
                : state.phase === "admitted" ? "Inbox admission journal completed"
                  : state.phase === "committed" ? "Command commit confirmed" : "Command rejected"}
      </h3>
      <p>
        {actionLabel}{" "}
        {isObject(record) && typeof record.kind === "string"
          ? `(${record.kind})`
          : ""}
      </p>
      {state.command.type === "lab_enqueue" && <p>This action requests only the stored message’s inbox admission. This is not
        a provider delivery receipt, a scientific result, or a change of mode or focus.</p>}
      <dl className="binding-list">
        <div>
          <dt>Command</dt>
          <dd>{state.command.command_id}</dd>
        </div>
        <div>
          <dt>Based on</dt>
          <dd title={state.command.expected_head}>
            {digestLabel(state.command.expected_head)}
          </dd>
        </div>
        {typeof state.command.payload.reservation_nano_usd === "number" && (
          <div>
            <dt>Reservation</dt>
            <dd>{budgetAmount(state.command.payload.reservation_nano_usd)}</dd>
          </div>
        )}
      </dl>
      {state.command.type === "lab_enqueue" && admissionSource && <dl className="binding-list">
        <div><dt>Original investigation</dt><dd>{admissionSource.branch_id}</dd></div>
        <div><dt>Stored message ordinal</dt><dd>{admissionSource.ordinal}</dd></div>
        <div><dt>Stored text SHA-256</dt><dd>{admissionSource.text_sha256}</dd></div>
      </dl>}
      <details open={state.phase === "review" || undefined}>
        <summary>Exact command fields</summary>
        <pre>{JSON.stringify(state.command, null, 2)}</pre>
      </details>
      <button className="quiet save-command" onClick={saveEnvelope}>
        Save command envelope
      </button>
      {state.phase === "review" && (
        <>
          <p>
            {stale
              ? "The snapshot changed. Discard this unsent review and prepare it again."
              : "Sending will change the retained lab at this exact snapshot head."}
          </p>
          <div className="command-actions">
            <button disabled={stale || !commandsReady} onClick={onSend}>
              Send reviewed command
            </button>
            <button className="quiet" onClick={onDiscard}>
              Discard unsent review
            </button>
          </div>
        </>
      )}
      {state.phase === "sending" && (
        <p role="status">
          Keep this page open. No other command can be prepared while this
          receipt is pending.
        </p>
      )}
      {state.phase === "uncertain" && (
        <>
          <p role="alert">{state.message}</p>
          <p>
            The exact command is saved in this browser, without your session token.
            Reconnect after a reload to check it. A missing receipt does not permit
            resending. New commands remain blocked until the lab confirms this
            command or an operator reconciles it.
          </p>
          <button disabled={!commandsReady} onClick={onReconcile}>Check saved command receipt</button>
          <button onClick={onRefresh}>Refresh state for reconciliation</button>
        </>
      )}
      {state.phase === "rejected" && (
        <>
          <p role="alert">{state.message}</p>
          <div className="command-actions">
            <button onClick={onRefresh}>Refresh snapshot</button>
            <button className="quiet" onClick={onDiscard}>
              Close rejected command
            </button>
          </div>
        </>
      )}
      {(state.phase === "acknowledged" || state.phase === "committed" || state.phase === "admitted") && (
        <>
          {selectionCommand(state.command.type) && isObject(state.receipt.selection) && <p>
            {state.receipt.selection.status === "pending_boundary" ? "Choice saved pending a compatible boundary. It has not been applied." :
              "Choice applied to a future preparation boundary. No provider request was sent."}
            {" "}Read an updated snapshot to inspect current state. Applying a pending choice is a separate explicit command.
          </p>}
          {state.phase === "admitted" ? <p>Original journal status: completed. Observed at revision {String(state.receipt.observed_head)}.
            This is not a SQL command commit assertion. Read an updated snapshot for current custody and delivery status.</p> : <p>
            Receipt head: {String(state.phase === "committed" || selectionCommand(state.command.type) ?
              state.receipt.committed_head : state.receipt.head)}. Refresh the snapshot
            before preparing the next command.
          </p>}
          <details>
            <summary>Command receipt</summary>
            <pre>{JSON.stringify(state.receipt, null, 2)}</pre>
          </details>
          <button onClick={onRefresh}>Read updated snapshot</button>
        </>
      )}
    </section>
  );
}
