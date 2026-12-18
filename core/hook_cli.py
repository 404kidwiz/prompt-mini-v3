#!/usr/bin/env python3
"""Crash-safe cross-host hook CLI.

Hosts: Agent Plugins 1.1 (`ap11`), Codex, Claude Code, Antigravity, Cursor, Gemini CLI, Hermes.

Prompt Mini v3.1 Execution Guard fixes:
- Checks `Path` (Antigravity `edit_file`/`write_file`/`read_file` PascalCase arg key) alongside
  `path`, `file_path`, `TargetFile`, `filePath`, `target_file`, and `absolute_path`, and parses
  Codex/Hermes `apply_patch`/`patch` headers (`*** (Add|Update|Delete) File: <path>` /
  `*** Move to: <path>`) from dict or string `tool_input` (plus replace-mode `path`).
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
PATCH_TOOLS = frozenset({"apply_patch", "applypatch", "patch"})
PATCH_FILE_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$", re.M)
FILE_KEYS = ("path", "file_path", "Path", "TargetFile", "filePath", "target_file", "absolute_path")
HOST_CHOICES = ("ap11", "codex", "claude", "antigravity", "cursor", "gemini", "hermes")


def _is_disabled() -> bool:
    return os.environ.get("PROMPT_MINI_V3_DISABLED") == "1" or os.path.lexists(DISABLE_MARKER)


def _text_of(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(
            part["text"]
            for part in value
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    return ""


def _state_path(event: dict) -> Path:
    raw_sid = (
        event.get("session_id")
        or event.get("conversationId")
        or event.get("conversation_id")
        or "default"
    )
    sid = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(raw_sid))[:80]
    return Path(os.environ.get("TMPDIR") or "/tmp") / f"pm-v3-{sid}.json"


def _rel_path(ws: Path, raw: str) -> str:
    if not raw:
        return ""
    p = Path(raw)
    try:
        return p.resolve().relative_to(ws).as_posix() if p.is_absolute() else raw.lstrip("./")
    except ValueError:
        return raw


def _first_file_key(raw_ti: dict) -> str:
    for key in FILE_KEYS:
        val = raw_ti.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _target_paths(ws: Path, tool_name: str, raw_ti: object) -> list[str]:
    if tool_name.lower() in PATCH_TOOLS:
        out: list[str] = []
        if isinstance(raw_ti, str):
            patch_text = raw_ti
        elif isinstance(raw_ti, dict):
            direct = _rel_path(ws, _first_file_key(raw_ti))
            if direct:
                out.append(direct)
            patch_text = str(raw_ti.get("command") or raw_ti.get("patch") or raw_ti.get("patchText") or raw_ti.get("input") or "")
        else:
            patch_text = ""
        for m in PATCH_FILE_RE.finditer(patch_text[:256 * 1024]):
            norm = _rel_path(ws, m.group(1).strip())
            if norm and norm not in out:
                out.append(norm)
        return out
    if isinstance(raw_ti, dict):
        single = _rel_path(ws, _first_file_key(raw_ti))
        return [single] if single else []
    return []


def _ctx_out(host: str, event_name: str, text: str) -> dict:
    if not text:
        return {"continue": True} if (host == "cursor" and event_name == "UserPromptSubmit") else {}
    if host == "ap11":
        return {"additional_context": text}
    if host == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": text}}]}
    if host == "cursor":
        return {"continue": True, "additional_context": text} if event_name == "UserPromptSubmit" else {"additional_context": text}
    if host == "hermes":
        return {"context": text}
    return {"hookSpecificOutput": {"hookEventName": event_name, "additionalContext": text}}


def _silent_out(host: str, action: str) -> dict | None:
    if host == "antigravity" and action == "pre-tool-use":
        return {"decision": "allow"}
    if host == "cursor" and action == "user-prompt-submit":
        return {"continue": True}
    if host == "hermes" and action in ("user-prompt-submit", "pre-tool-use"):
        return {}
    return None


def _emit(host: str, action: str, out: dict | None) -> None:
    if out:
        print(json.dumps(out))
        return
    fallback = _silent_out(host, action)
    if fallback is not None:
        print(json.dumps(fallback))


def handle(host: str, action: str, event: dict) -> dict:
    ws_list = event.get("workspacePaths") or event.get("workspace_roots") or [os.getcwd()]
    ws = Path(event.get("cwd") or ws_list[0]).resolve()
    sp = _state_path(event)
    st = json.loads(sp.read_text(encoding="utf-8")) if sp.is_file() else {}
    if action in ("user-prompt-submit", "pre-invocation"):
        if host == "antigravity" and event.get("invocationNum", 0) != 0:
            pending = st.pop("pending_notes", [])
            if pending:
                sp.write_text(json.dumps(st), encoding="utf-8")
                return _ctx_out(host, "PreInvocation", "\n".join(pending))
            return {}
        if host == "hermes":
            extra = event.get("extra") if isinstance(event.get("extra"), dict) else {}
            prompt = _text_of(extra.get("user_message") if "user_message" in extra else event.get("prompt") or "")
        else:
            prompt = _text_of(event.get("prompt") or event.get("lastUserInput") or "")
        cls = gate.classify_prompt(prompt)
        snap = ve.snapshot_workspace(ws) if ws.is_dir() else {}
        sp.write_text(json.dumps({"cls": cls, "prompt": prompt, "snapshot": snap, "stop_blocks": 0, "pending_notes": []}), encoding="utf-8")
        ev_name = "BeforeAgent" if host == "gemini" else "UserPromptSubmit"
        return _ctx_out(host, ev_name, gate.turn0_context(cls, ws, prompt=prompt))

    cls = st.get("cls", {})
    tc = event.get("toolCall") if isinstance(event.get("toolCall"), dict) else {}
    tool_name = str(tc.get("name") or event.get("tool_name") or "")
    raw_ti = event.get("tool_input") if event.get("tool_input") is not None else tc.get("args")
    ti = raw_ti if isinstance(raw_ti, dict) else {}
    rels = _target_paths(ws, tool_name, raw_ti)
    if action == "pre-tool-use":
        cmd = "" if tool_name.lower() in PATCH_TOOLS else str(ti.get("command") or ti.get("CommandLine") or event.get("command") or "")
        reason = "User prompt prohibited tool use." if cls.get("no_tools") else None
        if not reason and cls.get("read_only") and tool_name not in READ_ONLY_TOOLS:
            snap = st.get("snapshot", {})
            hit = next((rel for rel in rels if rel in snap), None)
            if hit:
                reason = f"Read-only lock: cannot modify existing file `{hit}`."
        if not reason and cmd:
            reason = next(
                (
                    f"Execution lock: prompt forbade executing `{tc_target}`."
                    for raw_t in cls.get("no_exec_targets", [])
                    if (tc_target := raw_t.rstrip(".,;:!?")) and ve.is_forbidden_execution(cmd, tc_target)
                ),
                None,
            )
        if reason:
            if host in ("ap11", "antigravity", "gemini"):
                return {"decision": "deny", "reason": reason}
            if host == "cursor":
                return {"permission": "deny", "user_message": reason, "agent_message": reason}
            if host == "hermes":
                return {"decision": "block", "reason": reason}
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}}
        return {"decision": "allow"} if host == "antigravity" else {}
    if action == "post-tool-use":
        errs = [err for rel in rels if (err := ve.check_static_file(ws, rel))]
        if not errs:
            return {}
        if host == "antigravity":
            st.setdefault("pending_notes", []).extend(errs)
            sp.write_text(json.dumps(st), encoding="utf-8")
            return {}
        ev_name = "AfterTool" if host == "gemini" else "PostToolUse"
        return _ctx_out(host, ev_name, "\n".join(errs))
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
        msg = "\n".join(defects[:6])
        if host == "cursor":
            return {"followup_message": msg}
        if host == "gemini":
            return {"decision": "deny", "reason": msg}
        return {"decision": "continue" if host in ("ap11", "antigravity") else "block", "reason": msg}
    return {}


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--host", choices=HOST_CHOICES, default="ap11")
    ap.add_argument("action", choices=("user-prompt-submit", "pre-invocation", "pre-tool-use", "post-tool-use", "stop"))
    args = ap.parse_args()
    if _is_disabled():
        _emit(args.host, args.action, None)
        return 0
    try:
        raw = sys.stdin.read().strip()
        out = handle(args.host, args.action, json.loads(raw) if raw else {})
    except Exception:
        out = None
    _emit(args.host, args.action, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
