#!/usr/bin/env python3
"""Crash-safe cross-host hook CLI (Agent Plugins 1.1 default, Codex, Claude, Antigravity).

Prompt Mini v3.1 Execution Guard fixes:
- Checks `Path` (Antigravity `edit_file`/`write_file`/`read_file` PascalCase arg key) alongside
  `path`, `file_path`, and `TargetFile`, and parses Codex `apply_patch` patch headers
  (`*** (Add|Update|Delete) File: <path>` / `*** Move to: <path>`) from dict or string `tool_input`.
- Honors `<core>/.disabled` marker or `PROMPT_MINI_V3_DISABLED=1` without altering hooks.json trust.
"""
from __future__ import annotations

import argparse, json, os, re, sys
from pathlib import Path

V3_ROOT = Path(__file__).resolve().parent
if str(V3_ROOT) not in sys.path:
    sys.path.insert(0, str(V3_ROOT))

import gate  # noqa: E402
import verifier_engine as ve  # noqa: E402

MAX_STOP_BLOCKS = 2
DISABLE_MARKER = V3_ROOT / ".disabled"
READ_ONLY_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "list_dir",
        "find_by_name",
        "grep_search",
        "Read",
        "Glob",
        "Grep",
        "LS",
    }
)
PATCH_TOOLS = frozenset({"apply_patch", "patch"})
PATCH_FILE_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$", re.M)


def _is_disabled() -> bool:
    return os.environ.get("PROMPT_MINI_V3_DISABLED") == "1" or os.path.lexists(DISABLE_MARKER)


def _state_path(event: dict) -> Path:
    sid = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(event.get("session_id") or event.get("conversationId") or "default"))[:80]
    return Path(os.environ.get("TMPDIR") or "/tmp") / f"pm-v3-{sid}.json"


def _rel_path(ws: Path, raw: str) -> str:
    if not raw:
        return ""
    p = Path(raw)
    try:
        return p.resolve().relative_to(ws).as_posix() if p.is_absolute() else raw.lstrip("./")
    except ValueError:
        return raw


def _target_paths(ws: Path, tool_name: str, raw_ti: object) -> list[str]:
    if tool_name.lower() in PATCH_TOOLS:
        if isinstance(raw_ti, str):
            patch_text = raw_ti
        elif isinstance(raw_ti, dict):
            patch_text = str(raw_ti.get("command") or raw_ti.get("patch") or raw_ti.get("patchText") or raw_ti.get("input") or "")
        else:
            patch_text = ""
        out: list[str] = []
        for m in PATCH_FILE_RE.finditer(patch_text[:256 * 1024]):
            norm = _rel_path(ws, m.group(1).strip())
            if norm and norm not in out:
                out.append(norm)
        return out
    if isinstance(raw_ti, dict):
        single = _rel_path(ws, str(raw_ti.get("path") or raw_ti.get("file_path") or raw_ti.get("Path") or raw_ti.get("TargetFile") or ""))
        return [single] if single else []
    return []


def _ctx_out(host: str, event_name: str, text: str) -> dict:
    if not text:
        return {}
    if host == "ap11":
        return {"additional_context": text}
    if host == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": text}}]}
    return {"hookSpecificOutput": {"hookEventName": event_name, "additionalContext": text}}


def handle(host: str, action: str, event: dict) -> dict:
    ws = Path(event.get("cwd") or (event.get("workspacePaths") or [os.getcwd()])[0]).resolve()
    sp = _state_path(event)
    st = json.loads(sp.read_text(encoding="utf-8")) if sp.is_file() else {}
    if action in ("user-prompt-submit", "pre-invocation"):
        if host == "antigravity" and event.get("invocationNum", 0) != 0:
            pending = st.pop("pending_notes", [])
            if pending:
                sp.write_text(json.dumps(st), encoding="utf-8")
                return _ctx_out(host, "PreInvocation", "\n".join(pending))
            return {}
        prompt = event.get("prompt") or event.get("lastUserInput") or ""
        cls = gate.classify_prompt(prompt)
        snap = ve.snapshot_workspace(ws) if ws.is_dir() else {}
        sp.write_text(json.dumps({"cls": cls, "prompt": prompt, "snapshot": snap, "stop_blocks": 0, "pending_notes": []}), encoding="utf-8")
        return _ctx_out(host, "UserPromptSubmit", gate.turn0_context(cls, ws, prompt=prompt))

    cls = st.get("cls", {})
    tc = event.get("toolCall") if isinstance(event.get("toolCall"), dict) else {}
    tool_name = str(tc.get("name") or event.get("tool_name") or "")
    raw_ti = event.get("tool_input") if event.get("tool_input") is not None else tc.get("args")
    ti = raw_ti if isinstance(raw_ti, dict) else {}
    rels = _target_paths(ws, tool_name, raw_ti)
    if action == "pre-tool-use":
        cmd = "" if tool_name.lower() in PATCH_TOOLS else str(ti.get("command") or ti.get("CommandLine") or "")
        reason = "User prompt prohibited tool use." if cls.get("no_tools") else None
        if not reason and cls.get("read_only") and tool_name not in READ_ONLY_TOOLS:
            snap = st.get("snapshot", {})
            hit = next((rel for rel in rels if rel in snap), None)
            if hit:
                reason = f"Read-only lock: cannot modify existing file `{hit}`."
        if not reason and cmd:
            reason = next((f"Execution lock: prompt forbade executing `{t}`." for t in cls.get("no_exec_targets", []) if ve.is_forbidden_execution(cmd, t)), None)
        if reason:
            return {"decision": "deny", "reason": reason} if host in ("ap11", "antigravity") else {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}}
        return {"decision": "allow"} if host == "antigravity" else {}
    if action == "post-tool-use":
        errs = [err for rel in rels if (err := ve.check_static_file(ws, rel))]
        if not errs:
            return {}
        if host == "antigravity":
            st.setdefault("pending_notes", []).extend(errs)
            sp.write_text(json.dumps(st), encoding="utf-8")
            return {}
        return _ctx_out(host, "PostToolUse", "\n".join(errs))
    if action == "stop":
        if not st or (cls.get("mode") == "routine" and not any(ve.diff_workspace(ws, st.get("snapshot", {})).values())):
            return {}
        if st.get("stop_blocks", 0) >= MAX_STOP_BLOCKS:
            return {}
        defects = ve.verify_turn(ws, cls, st.get("snapshot", {}), [], st.get("prompt", ""))
        if not defects:
            return {}
        st["stop_blocks"] = st.get("stop_blocks", 0) + 1
        sp.write_text(json.dumps(st), encoding="utf-8")
        return {"decision": "continue" if host in ("ap11", "antigravity") else "block", "reason": "\n".join(defects[:6])}
    return {}


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--host", choices=("ap11", "codex", "claude", "antigravity"), default="ap11")
    ap.add_argument("action", choices=("user-prompt-submit", "pre-invocation", "pre-tool-use", "post-tool-use", "stop"))
    args = ap.parse_args()
    if _is_disabled():
        if args.host == "antigravity" and args.action == "pre-tool-use":
            print(json.dumps({"decision": "allow"}))
        return 0
    try:
        raw = sys.stdin.read().strip()
        out = handle(args.host, args.action, json.loads(raw) if raw else {})
    except Exception:
        out = {"decision": "allow"} if (args.host == "antigravity" and args.action == "pre-tool-use") else {}
    if out:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
