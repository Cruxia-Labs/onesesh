import type { Snapshot } from "./types.ts";
import type { HumanCommand } from "./commands.ts";

export function humanCommandSupported(snapshot: Snapshot | null, kind: HumanCommand): boolean {
  // New owner controls require an explicit declaration; never legacy fallback.
  return snapshot?.supported_owner_commands?.includes(kind) === true;
}

export const WORKBENCH_COMMANDS = [
  "record", "propose_experiment", "create_question", "create_branch", "pause",
] as const;
export type WorkbenchCommand = typeof WORKBENCH_COMMANDS[number];

// Compatibility with the original owner service. An explicit empty declaration
// means no supported actions; unknown future commands are never rendered here.
export function workbenchCommands(snapshot: Snapshot | null): WorkbenchCommand[] {
  if (!snapshot) return [];
  const advertised = snapshot.supported_owner_commands;
  return WORKBENCH_COMMANDS.filter((kind) => advertised === undefined || advertised.includes(kind));
}
