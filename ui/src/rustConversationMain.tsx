import React, {useSyncExternalStore} from "react";
import {createRoot} from "react-dom/client";
import {RustConversation} from "./RustConversation.tsx";
import "./styles.css";
import "./rustInspector.css";
import "./rustConversation.css";
import {parseEpisodeLink} from "./episodeLink.ts";

function subscribe(listener: () => void) {
  window.addEventListener("hashchange", listener);
  return () => window.removeEventListener("hashchange", listener);
}

function Workbench() {
  const fragment = useSyncExternalStore(subscribe, () => window.location.hash);
  try {
    const link = parseEpisodeLink(fragment, window.location.search);
    return <RustConversation key={fragment} link={link}/>;
  } catch {
    return <main className="rust-conversation"><p role="alert">Invalid episode link.</p>
      <a href="/rust-conversation/">Open the workbench without the link</a></main>;
  }
}

createRoot(document.getElementById("root")!).render(<React.StrictMode><Workbench/></React.StrictMode>);
