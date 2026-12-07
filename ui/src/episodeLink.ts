export interface EpisodeLink {
  generation: string;
  session: string;
  investigation: string;
  execution?: string;
  view?: "checkpoints";
}

/** Only the canonical, same-workbench Codex fragment. It never selects a network origin. */
export function parseEpisodeLink(fragment: string, search = ""): EpisodeLink | null {
  if (fragment === "") return null;
  const match = /^#episode=1&generation=([A-Za-z0-9_-]{1,120})&session=(cx-session-[a-f0-9]{64})&investigation=(cx-investigation-[a-f0-9]{64})(?:&execution=([A-Za-z0-9_-]{1,120})|&view=(checkpoints))?$/.exec(fragment);
  if (search || !match || match[0] !== fragment) throw new Error("Invalid episode link.");
  return {generation: match[1], session: match[2], investigation: match[3],
    ...(match[4] && {execution: match[4]}), ...(match[5] && {view: "checkpoints"})};
}
