import React from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { ScientificRevisionPanel2093 } from "./ScientificRevisionPanel2093.tsx";
import "./styles.css";
import "./scientificRevision2093.css";

const root = document.getElementById("root");
if (!root) throw new Error("The scientific inspector root is missing.");
createRoot(root).render(<React.StrictMode><App /><ScientificRevisionPanel2093 /></React.StrictMode>);
