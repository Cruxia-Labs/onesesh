"""Local Read-Only `.crux` (`CANON_VERSION = 2`) Visual Timeline Scrubber Studio (`onesesh_studio.py`).

Unites `Buto Studio`'s playback scrubber philosophy with `1sesh` `<episode>.crux/` capsules:
  - Discovers one `<episode>.crux/` capsule or a gallery of capsules under a directory.
  - Verifies every capsule completely OFFLINE with network sockets monkey-blocked during verification.
  - Reconstructs cumulative laboratory belief state at every event sequence `1..N` (`investigations`,
    `profiles`, `grants`, `causal_turns`, `catches`, `mouths`, and externalized `mind/`).
  - Serves an interactive zero-external-asset HTML5 scrubber UI strictly on `127.0.0.1:<port>`
    (or emits `--dump-json` for headless testing and CI).
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
from typing import Any
from urllib.parse import parse_qs, urlparse

from .onesesh_crux_capsule import forbid_network_in_current_thread, verify_capsule
from .onesesh_crux_router import CruxHybridRouter


def discover_capsules(target: str | Path) -> list[Path]:
    p = Path(target).resolve()
    if p.is_dir() and (p / "manifest.json").is_file() and (p / "receipts" / "capsule.er1.json").is_file():
        return [p]
    found: list[Path] = []
    if p.is_dir():
        for cand in sorted(p.rglob("*.crux")):
            if cand.is_dir() and (cand / "manifest.json").is_file() and (cand / "receipts" / "capsule.er1.json").is_file():
                found.append(cand)
    return found


def build_capsule_timeline_dossier(capsule_dir: str | Path) -> dict[str, Any]:
    """Verify `<episode>.crux/` with sockets blocked and build an event-by-event `1..N` scrubber model."""
    cpath = Path(capsule_dir).resolve()
    manifest = json.loads((cpath / "manifest.json").read_text(encoding="utf-8"))
    receipt = json.loads((cpath / "receipts" / "capsule.er1.json").read_text(encoding="utf-8"))
    pub = receipt["signature"]["public_key"]

    with forbid_network_in_current_thread("network forbidden during offline verify!"):
        verification = verify_capsule(cpath, trusted_pubkeys=[pub], require_tsa=False)

    events = []
    ev_file = cpath / "events" / "events.jsonl"
    if ev_file.is_file():
        for ln in ev_file.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                events.append(json.loads(ln))

    timelines = json.loads((cpath / "timelines.json").read_text(encoding="utf-8")) if (cpath / "timelines.json").is_file() else {}
    catches = json.loads((cpath / "catches.json").read_text(encoding="utf-8")) if (cpath / "catches.json").is_file() else {}

    mouths: dict[str, Any] = {}
    mouths_dir = cpath / "mouths"
    if mouths_dir.is_dir():
        for mf in sorted(mouths_dir.glob("*.json")):
            mouths[mf.name] = json.loads(mf.read_text(encoding="utf-8"))

    mind_manifest = None
    if (cpath / "mind" / "manifest.json").is_file():
        mind_manifest = json.loads((cpath / "mind" / "manifest.json").read_text(encoding="utf-8"))

    # Build cumulative scrubber frames `1..N`
    frames: list[dict[str, Any]] = []
    active_profiles: list[str] = []
    active_investigations: list[str] = []
    active_grants: list[dict[str, Any]] = []
    queue_states: dict[str, str] = {}

    for idx, ev in enumerate(events, 1):
        seq = int(ev.get("sequence", idx))
        cmd = ev.get("command", {}) if isinstance(ev.get("command"), dict) else {}
        ev_type = str(ev.get("event_type") or cmd.get("type") or ev.get("kind") or "ledger.event")
        payload = cmd.get("payload", ev.get("payload", {})) if isinstance(cmd.get("payload", ev.get("payload", {})), dict) else {}

        if "profile" in ev_type and payload.get("profile_id"):
            pid = str(payload["profile_id"])
            if pid not in active_profiles:
                active_profiles.append(pid)
        if "investigation" in ev_type and payload.get("investigation_id"):
            iid = str(payload["investigation_id"])
            if iid not in active_investigations:
                active_investigations.append(iid)
        if ev_type == "science.grant" or ("grant_id" in payload and "artifact_sha256" in payload):
            active_grants.append({
                "grant_id": payload.get("grant_id"),
                "investigation_id": payload.get("investigation_id"),
                "artifact_sha256": payload.get("artifact_sha256"),
                "at_sequence": seq,
            })
        if "item_id" in payload and ev_type.startswith("queue."):
            queue_states[str(payload["item_id"])] = ev_type.split(".", 1)[1]

        frames.append({
            "sequence": seq,
            "event_type": ev_type,
            "command_id": cmd.get("command_id", ev.get("command_id", f"seq-{seq}")),
            "head": ev.get("head", ""),
            "active_profiles": list(active_profiles),
            "active_investigations": list(active_investigations),
            "grant_count": len(active_grants),
            "latest_grants": active_grants[-5:],
            "queue_states": dict(queue_states),
        })

    mind_excluded = all(not k.startswith("mind/") for k in manifest.get("files", {}))
    return {
        "capsule_id": cpath.name,
        "episode_id": manifest.get("episode_id", cpath.stem),
        "schema": manifest.get("schema"),
        "canon_version": manifest.get("canon_version", manifest.get("crux_version", 2)),
        "generation": manifest.get("authority_generation", manifest.get("generation")),
        "verification": verification,
        "honesty_contract": {
            "mind_excluded_from_manifest_files": mind_excluded,
            "mind_present": mind_manifest is not None,
            "mind_badge": (
                "UNATTESTED_MODEL_WEIGHTS: mind/ excluded from byte-stability manifest per HONESTY.md"
                if mind_excluded
                else "VIOLATION: mind/ present in manifest.files!"
            ),
        },
        "event_count": len(events),
        "frames": frames,
        "timelines": timelines,
        "catches": catches,
        "mouths": mouths,
        "mind_manifest": mind_manifest,
    }


STUDIO_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>1sesh · Buto .crux Capsule Studio</title>
<style>
  :root { --bg:#0b0f17; --panel:#131a26; --border:#243044; --fg:#e6edf7; --muted:#8fa1bc; --ok:#2dd4bf; --warn:#f59e0b; --accent:#60a5fa; }
  body { margin:0; font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:var(--bg); color:var(--fg); }
  header { padding:16px 24px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; background:var(--panel); }
  .badge { padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:#112e2a; color:var(--ok); border:1px solid #1f5e56; }
  .badge.warn { background:#2e2211; color:var(--warn); border-color:#6b4c1b; }
  main { max-width:1180px; margin:20px auto; padding:0 20px; display:grid; gap:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }
  select, input[type=range], input[type=text], button { font-size:14px; }
  select, input[type=text] { background:#0b0f17; color:var(--fg); border:1px solid var(--border); padding:8px 10px; border-radius:6px; }
  button { background:var(--accent); color:#07101e; border:none; padding:8px 14px; border-radius:6px; font-weight:600; cursor:pointer; }
  pre { background:#080b11; padding:12px; border-radius:8px; overflow-x:auto; font-size:12px; border:1px solid var(--border); }
  .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
</style>
</head>
<body>
<header>
  <div><strong>1sesh · Buto .crux Studio</strong> <span style="color:var(--muted);font-size:13px;margin-left:8px;">Offline Socket-Blocked Capsule Scrubber (CANON_VERSION = 2)</span></div>
  <div style="display:flex;gap:8px;align-items:center;">
    <select id="capSelect"></select>
    <span id="verBadge" class="badge">VERIFYING...</span>
    <span id="honestyBadge" class="badge warn">HONESTY: mind/ externalized</span>
  </div>
</header>
<main>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <strong>Timeline Scrubber (<span id="seqLabel">0 / 0</span>)</strong>
      <span id="evType" style="color:var(--accent);font-family:monospace;"></span>
    </div>
    <input id="scrubber" type="range" min="1" max="1" value="1" style="width:100%;"/>
    <div class="grid2" style="margin-top:12px;">
      <div><div style="color:var(--muted);font-size:12px;">Frame State @ Sequence</div><pre id="framePre"></pre></div>
      <div><div style="color:var(--muted);font-size:12px;">Cryptographic Proof & Time Witnesses</div><pre id="proofPre"></pre></div>
    </div>
  </div>
  <div class="card">
    <strong>Crux Hybrid Deterministic Router (`1sesh ask`)</strong>
    <div style="display:flex;gap:8px;margin-top:10px;">
      <input id="askInput" type="text" value="Is this capsule valid and what is its ledger head?" style="flex:1;"/>
      <button id="askBtn">Ask Record</button>
    </div>
    <pre id="askPre" style="margin-top:10px;">Ready.</pre>
  </div>
</main>
<script>
let currentDossier = null;
async function init() {
  const list = await (await fetch('/api/capsules')).json();
  const sel = document.getElementById('capSelect');
  list.capsules.forEach(c => {
    const opt = document.createElement('option');
    opt.value = c.capsule_id;
    opt.textContent = `${c.capsule_id} (${c.event_count} events)`;
    sel.appendChild(opt);
  });
  sel.onchange = () => loadCap(sel.value);
  if (list.capsules.length) await loadCap(list.capsules[0].capsule_id);
}
async function loadCap(id) {
  currentDossier = await (await fetch('/api/capsule/' + encodeURIComponent(id))).json();
  const ok = currentDossier.verification && currentDossier.verification.ok;
  const vb = document.getElementById('verBadge');
  vb.textContent = ok ? 'OFFLINE VERIFIED (ER1 + CHAIN)' : 'FAILED';
  document.getElementById('proofPre').textContent = JSON.stringify({
    verification: currentDossier.verification,
    honesty: currentDossier.honesty_contract,
    mouths: Object.keys(currentDossier.mouths || {})
  }, null, 2);
  const sc = document.getElementById('scrubber');
  sc.max = Math.max(1, currentDossier.frames.length);
  sc.value = sc.max;
  sc.oninput = () => renderFrame(parseInt(sc.value, 10));
  renderFrame(parseInt(sc.value, 10));
}
function renderFrame(idx) {
  if (!currentDossier || !currentDossier.frames.length) return;
  const f = currentDossier.frames[idx - 1];
  document.getElementById('seqLabel').textContent = `${f.sequence} / ${currentDossier.frames.length}`;
  document.getElementById('evType').textContent = `${f.event_type} (${f.command_id})`;
  document.getElementById('framePre').textContent = JSON.stringify(f, null, 2);
}
document.getElementById('askBtn').onclick = async () => {
  if (!currentDossier) return;
  const q = document.getElementById('askInput').value;
  const r = await (await fetch(`/api/ask?capsule=${encodeURIComponent(currentDossier.capsule_id)}&q=${encodeURIComponent(q)}`)).json();
  document.getElementById('askPre').textContent = JSON.stringify(r, null, 2);
};
init();
</script>
</body>
</html>
"""


def create_studio_server(target: str | Path, host: str = "127.0.0.1", port: int = 8788) -> tuple[ThreadingHTTPServer, dict[str, dict[str, Any]]]:
    if host != "127.0.0.1":
        raise ValueError("1sesh studio binds strictly to 127.0.0.1 for local custody safety")
    cap_paths = discover_capsules(target)
    if not cap_paths:
        raise ValueError(f"No .crux capsules found under {target}")
    dossiers = {cp.name: build_capsule_timeline_dossier(cp) for cp in cap_paths}
    path_map = {cp.name: cp for cp in cap_paths}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                raw = STUDIO_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/capsules":
                summary = [
                    {
                        "capsule_id": cid,
                        "episode_id": d["episode_id"],
                        "event_count": d["event_count"],
                        "verified": bool(d["verification"].get("ok")),
                        "mind_excluded": d["honesty_contract"]["mind_excluded_from_manifest_files"],
                    }
                    for cid, d in sorted(dossiers.items())
                ]
                self._send_json(200, {"ok": True, "capsules": summary})
                return
            if parsed.path.startswith("/api/capsule/"):
                cid = parsed.path[len("/api/capsule/") :]
                if cid in dossiers:
                    self._send_json(200, dossiers[cid])
                else:
                    self._send_json(404, {"ok": False, "error": f"Unknown capsule: {cid}"})
                return
            if parsed.path == "/api/ask":
                qs = parse_qs(parsed.query)
                cid = (qs.get("capsule") or [""])[0]
                q = (qs.get("q") or [""])[0]
                if cid not in path_map:
                    self._send_json(404, {"ok": False, "error": f"Unknown capsule: {cid}"})
                    return
                router = CruxHybridRouter(path_map[cid])
                self._send_json(200, router.route_and_answer(q))
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    return srv, dossiers
