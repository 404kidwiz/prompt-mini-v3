#!/usr/bin/env python3
"""Safe, reversible multi-host installer for Prompt Mini v3.1 Execution Guard.

Targets:
  - codex:       Installs payload into <profile>/plugins/prompt-mini-v3/ + skill into
                 <profile>/skills/prompt-mini-v3/, patches <profile>/hooks.json in-place
                 (replacing legacy v1 evaluate-prompt.py while preserving indices and all
                 unrelated hooks such as SkillRouter).
  - antigravity: Installs payload into <profile>/prompt-mini-v3/ + skill into
                 <profile>/skills/prompt-mini-v3/, merges ONLY top-level key
                 "prompt-mini-v3" into <profile>/hooks.json (disabling legacy
                 "prompt-mini" if present) with narrowed PostToolUse matcher.
  - claude:      Installs payload into <profile>/plugins/prompt-mini-v3/, patches ONLY
                 "hooks" inside <profile>/settings.json (preserving all unrelated keys
                 and hooks such as SkillRouter).
  - cursor:      Installs payload into <profile>/prompt-mini-v3/, patches <profile>/hooks.json
                 preserving version: 1 and SkillRouter, replacing legacy prompt-mini/hook.py.
  - gemini:      Installs payload into <profile>/prompt-mini-v3/, patches ONLY "hooks"
                 inside <profile>/settings.json with millisecond timeouts, replacing legacy
                 prompt-mini/hook.py and preserving SkillRouter + codebase-memory-mcp.
  - opencode:    Installs payload into <profile>/prompt-mini-v3/ and writes an ESM plugin
                 to <profile>/plugins/prompt-mini-v3.js (leaves opencode.json untouched).
  - hermes:      Installs payload into <profile>/prompt-mini-v3/ and applies a surgical
                 line-preserving update to hooks.{pre_llm_call,pre_tool_call} inside
                 <profile>/config.yaml (NEVER touches shell-hooks-allowlist.json).
  - ap11:        Stages a portable Agent Plugins 1.1 bundle into <profile>/prompt-mini-v3/.

Safety defaults:
  - Requires explicit --profile <DIR> (never guesses or mutates live globals).
  - Defaults to dry-run preview unless --apply is explicitly passed.
  - Refuses symlinks, duplicate JSON keys, and non-finite JSON numbers.
  - Atomic writes with flush() + fsync() + os.replace().
  - disable/enable toggles <core>/.disabled without editing host config (preserves trust).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import tempfile

PKG_ROOT = Path(__file__).resolve().parent
CORE_FILES = ("gate.py", "binary_assets.py", "verifier_engine.py", "hook_cli.py")
SKILL_REL = Path("skills/prompt-mini-v3/SKILL.md")
HOOK_TAG = "prompt-mini-v3"
LEGACY_AGY_KEY = "prompt-mini"
V1_MARKERS = ("evaluate-prompt.py", "prompt-mini/hook.py")
AGY_POST_MATCHER = "edit_file|write_file|write_to_file|replace_file_content|multi_replace_file_content|run_command"
CLAUDE_MATCHER = "Edit|Write|MultiEdit|NotebookEdit|Bash"
CURSOR_MATCHER = "Shell|Write|StrReplace|Edit|MultiEdit|ApplyPatch"
GEMINI_MATCHER = "write_file|replace|run_shell_command"
HERMES_PRE_TOOL_MATCHER = "^(?:terminal|write_file|patch|execute_code)$"
TARGETS = ("codex", "antigravity", "claude", "cursor", "gemini", "opencode", "hermes", "ap11")
DISABLED_BYTES = b"Prompt Mini v3 automatic hooks disabled.\n"
_SAFE_YAML_PLAIN_RE = re.compile(r"^[A-Za-z0-9_./+=-][A-Za-z0-9_ ./+=-]*$")


class InstallError(RuntimeError):
    pass


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise InstallError(msg)


def _sha256(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _default_python() -> str:
    hb = Path("/opt/homebrew/bin/python3")
    if hb.is_file() and os.access(hb, os.X_OK):
        return str(hb)
    found = shutil.which("python3")
    if found and "/Cellar/" not in found and "/opt/python@" not in found:
        return found
    return sys.executable


def _reject_symlink(path: Path) -> None:
    _require(not path.is_symlink(), f"Refusing symlink path: {path}")


def _reject_symlink_chain(path: Path, stop_at: Path) -> None:
    cur = path
    while True:
        _reject_symlink(cur)
        if cur == stop_at or cur.parent == cur:
            break
        cur = cur.parent


def _decode_json_obj(raw: bytes, label: str) -> dict:
    def unique(pairs):
        obj = dict(pairs)
        _require(len(obj) == len(pairs), f"Duplicate JSON key in {label}")
        return obj

    def bad_const(tok):
        raise InstallError(f"Non-finite JSON constant {tok} in {label}")

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_const)
    except InstallError:
        raise
    except Exception as exc:
        raise InstallError(f"Malformed JSON in {label}: {exc}") from exc
    _require(isinstance(data, dict), f"Expected JSON object in {label}")
    return data


def _encode_json(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _atomic_write(path: Path, data: bytes) -> None:
    _reject_symlink(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pm-v3-", delete=False)
    try:
        with tmp:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        _reject_symlink(path)
        os.replace(tmp.name, path)
    except BaseException:
        Path(tmp.name).unlink(missing_ok=True)
        raise


def _paths(target: str, profile: Path) -> dict[str, Path]:
    if target in ("codex", "claude"):
        plugin_dir = profile / "plugins" / HOOK_TAG
    else:
        plugin_dir = profile / HOOK_TAG
    if target in ("claude", "gemini"):
        config_path = profile / "settings.json"
    elif target == "opencode":
        config_path = profile / "plugins" / f"{HOOK_TAG}.js"
    elif target == "hermes":
        config_path = profile / "config.yaml"
    else:
        config_path = profile / "hooks.json"
    return {
        "profile": profile,
        "plugin": plugin_dir,
        "core": plugin_dir / "core",
        "disabled": plugin_dir / "core" / ".disabled",
        "backup": plugin_dir / "backup.json",
        "skill": profile / SKILL_REL,
        "hooks": config_path,
    }


def _is_v3_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    cmd = str(entry.get("command", ""))
    return entry.get("description") == HOOK_TAG or f"{HOOK_TAG}/core/hook_cli.py" in cmd


def _is_v1_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    cmd = str(entry.get("command", ""))
    return any(marker in cmd for marker in V1_MARKERS)


def _strip_nested_hook_entries(
    doc: dict, *, remove_v1: bool, remove_v3: bool
) -> tuple[dict, bool, dict[str, int]]:
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        return doc, False, {}
    out_hooks = {}
    changed = False
    first_removed: dict[str, int] = {}
    for ev_name, groups in hooks.items():
        if not isinstance(groups, list):
            out_hooks[ev_name] = groups
            continue
        new_groups = []
        for grp in groups:
            if not isinstance(grp, dict) or not isinstance(grp.get("hooks"), list):
                new_groups.append(grp)
                continue
            kept = []
            removed_here = False
            for entry in grp["hooks"]:
                if (remove_v3 and _is_v3_entry(entry)) or (remove_v1 and _is_v1_entry(entry)):
                    changed = True
                    removed_here = True
                else:
                    kept.append(entry)
            if removed_here and ev_name not in first_removed:
                first_removed[ev_name] = len(new_groups)
            if kept:
                new_groups.append({**grp, "hooks": kept})
        if new_groups:
            out_hooks[ev_name] = new_groups
    return (
        ({**doc, "hooks": out_hooks} if out_hooks or not remove_v3 else {k: v for k, v in doc.items() if k != "hooks"}),
        changed,
        first_removed,
    )


def _strip_flat_hook_entries(
    doc: dict, *, remove_v1: bool, remove_v3: bool
) -> tuple[dict, bool, dict[str, int]]:
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        return doc, False, {}
    out_hooks = {}
    changed = False
    first_removed: dict[str, int] = {}
    for ev_name, items in hooks.items():
        if not isinstance(items, list):
            out_hooks[ev_name] = items
            continue
        kept = []
        for item in items:
            if (remove_v3 and _is_v3_entry(item)) or (remove_v1 and _is_v1_entry(item)):
                changed = True
                if ev_name not in first_removed:
                    first_removed[ev_name] = len(kept)
            else:
                kept.append(item)
        if kept:
            out_hooks[ev_name] = kept
    return (
        ({**doc, "hooks": out_hooks} if out_hooks or not remove_v3 else {k: v for k, v in doc.items() if k != "hooks"}),
        changed,
        first_removed,
    )


def _build_nested_hooks(
    existing: dict,
    python_exe: str,
    hook_cli: Path,
    *,
    host: str,
    events: list[tuple[str, str | None, str, int]],
) -> dict:
    cleaned, _, first_removed = _strip_nested_hook_entries(existing, remove_v1=True, remove_v3=True)
    hooks = dict(cleaned.get("hooks", {})) if isinstance(cleaned.get("hooks"), dict) else {}
    py_q = shlex.quote(python_exe)
    cli_q = shlex.quote(str(hook_cli))

    for ev_name, matcher, action, timeout in events:
        entry = {
            "type": "command",
            "command": f"{py_q} -B {cli_q} --host {host} {action}",
            "description": HOOK_TAG,
            "timeout": timeout,
        }
        group = {"matcher": matcher, "hooks": [entry]} if matcher is not None else {"hooks": [entry]}
        arr = list(hooks.get(ev_name, []))
        idx = first_removed.get(ev_name)
        if idx is not None and 0 <= idx <= len(arr):
            arr.insert(idx, group)
        else:
            arr.append(group)
        hooks[ev_name] = arr
    return {**cleaned, "hooks": hooks}


def _build_codex_hooks(existing: dict, python_exe: str, hook_cli: Path) -> dict:
    return _build_nested_hooks(
        existing,
        python_exe,
        hook_cli,
        host="codex",
        events=[
            ("UserPromptSubmit", ".*", "user-prompt-submit", 5),
            ("PreToolUse", "Bash|apply_patch", "pre-tool-use", 5),
            ("PostToolUse", "Bash|apply_patch", "post-tool-use", 10),
            ("Stop", None, "stop", 30),
        ],
    )


def _build_claude_hooks(existing: dict, python_exe: str, hook_cli: Path) -> dict:
    return _build_nested_hooks(
        existing,
        python_exe,
        hook_cli,
        host="claude",
        events=[
            ("UserPromptSubmit", None, "user-prompt-submit", 5),
            ("PreToolUse", CLAUDE_MATCHER, "pre-tool-use", 5),
            ("PostToolUse", CLAUDE_MATCHER, "post-tool-use", 10),
            ("Stop", None, "stop", 30),
        ],
    )


def _build_gemini_hooks(existing: dict, python_exe: str, hook_cli: Path) -> dict:
    # Gemini CLI hook timeouts are expressed in milliseconds.
    return _build_nested_hooks(
        existing,
        python_exe,
        hook_cli,
        host="gemini",
        events=[
            ("BeforeAgent", None, "user-prompt-submit", 5000),
            ("BeforeTool", GEMINI_MATCHER, "pre-tool-use", 5000),
            ("AfterTool", GEMINI_MATCHER, "post-tool-use", 10000),
            ("AfterAgent", None, "stop", 30000),
        ],
    )


def _build_cursor_hooks(existing: dict, python_exe: str, hook_cli: Path) -> dict:
    cleaned, _, first_removed = _strip_flat_hook_entries(existing, remove_v1=True, remove_v3=True)
    hooks = dict(cleaned.get("hooks", {})) if isinstance(cleaned.get("hooks"), dict) else {}
    py_q = shlex.quote(python_exe)
    cli_q = shlex.quote(str(hook_cli))

    def place(ev_name: str, entry: dict) -> None:
        arr = list(hooks.get(ev_name, []))
        idx = first_removed.get(ev_name)
        if idx is not None and 0 <= idx <= len(arr):
            arr.insert(idx, entry)
        else:
            arr.append(entry)
        hooks[ev_name] = arr

    def cmd(action: str) -> str:
        return f"{py_q} -B {cli_q} --host cursor {action}"

    place("beforeSubmitPrompt", {"command": cmd("user-prompt-submit"), "timeout": 5})
    place("preToolUse", {"command": cmd("pre-tool-use"), "matcher": CURSOR_MATCHER, "timeout": 5})
    place("postToolUse", {"command": cmd("post-tool-use"), "matcher": CURSOR_MATCHER, "timeout": 10})
    place("stop", {"command": cmd("stop"), "timeout": 30, "loop_limit": 2})

    out = dict(cleaned)
    out.setdefault("version", 1)
    out["hooks"] = hooks
    return out


def _build_antigravity_hooks(existing: dict, python_exe: str, hook_cli: Path) -> dict:
    py_q = shlex.quote(python_exe)
    cli_q = shlex.quote(str(hook_cli))

    def cmd(action: str) -> str:
        return f"{py_q} -B {cli_q} --host antigravity {action}"

    group = {
        "enabled": True,
        "PreInvocation": [{"type": "command", "command": cmd("pre-invocation"), "timeout": 5}],
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": cmd("pre-tool-use"), "timeout": 5}]}],
        "PostToolUse": [{"matcher": AGY_POST_MATCHER, "hooks": [{"type": "command", "command": cmd("post-tool-use"), "timeout": 10}]}],
        "Stop": [{"type": "command", "command": cmd("stop"), "timeout": 30}],
    }
    out = dict(existing)
    if LEGACY_AGY_KEY in out and isinstance(out[LEGACY_AGY_KEY], dict):
        out[LEGACY_AGY_KEY] = {**out[LEGACY_AGY_KEY], "enabled": False}
    out[HOOK_TAG] = group
    return out


def _render_opencode_plugin(python_exe: str, hook_cli: Path) -> bytes:
    py_lit = json.dumps(python_exe)
    cli_lit = json.dumps(str(hook_cli))
    src = f"""// Prompt Mini v3.1 Execution Guard — OpenCode plugin (installed by release-v3/install_v3.py).
// Fail-open on spawn/timeout/JSON errors; throws on explicit PreToolUse deny.
import {{ spawn }} from "node:child_process";

const PYTHON = {py_lit};
const HOOK_CLI = {cli_lit};
const TOOLS = /^(bash|edit|write|multiedit|patch|apply_patch)$/i;
const hints = new Map();

function ask(payload, action, timeoutMs) {{
  return new Promise((resolve) => {{
    let child;
    try {{
      child = spawn(PYTHON, ["-B", HOOK_CLI, "--host", "ap11", action], {{
        stdio: ["pipe", "pipe", "ignore"],
        windowsHide: true,
      }});
    }} catch {{
      resolve(null);
      return;
    }}
    let out = "";
    let settled = false;
    const done = (val) => {{
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    }};
    const timer = setTimeout(() => {{
      try {{ child.kill("SIGKILL"); }} catch {{}}
      done(null);
    }}, timeoutMs);
    child.stdout.on("data", (chunk) => {{
      out += chunk;
      if (out.length > 65536) {{
        try {{ child.kill("SIGKILL"); }} catch {{}}
        done(null);
      }}
    }});
    child.on("error", () => done(null));
    child.stdin.on("error", () => {{}});
    child.on("close", () => {{
      const trimmed = out.trim();
      if (!trimmed) return done(null);
      try {{
        done(JSON.parse(trimmed));
      }} catch {{
        done(null);
      }}
    }});
    child.stdin.end(JSON.stringify(payload));
  }});
}}

export const PromptMiniV3 = async (ctx) => ({{
  "chat.message": async (_input, output) => {{
    try {{
      const id = output?.message?.id;
      const text = (output?.parts ?? [])
        .filter((p) => p.type === "text" && !p.synthetic)
        .map((p) => p.text)
        .join("\\n")
        .trim();
      if (!id || !text) return;
      const res = await ask(
        {{
          session_id: output?.message?.sessionID || "default",
          cwd: ctx?.directory || process.cwd(),
          prompt: text,
        }},
        "user-prompt-submit",
        5000,
      );
      if (res && typeof res.additional_context === "string" && res.additional_context) {{
        hints.set(id, res.additional_context);
      }}
    }} catch {{
      /* fail-open */
    }}
  }},
  "experimental.chat.messages.transform": async (_input, output) => {{
    try {{
      const messages = output?.messages ?? [];
      for (const m of messages) {{
        const hint = m?.info?.role === "user" && hints.get(m.info.id);
        const base = hint && m.parts?.find((p) => p.type === "text");
        const hintId = base ? `${{base.id}}-prompt-mini-v3` : "";
        if (base && !m.parts.some((p) => p.id === hintId)) {{
          m.parts.push({{ ...base, id: hintId, text: hint, synthetic: true }});
        }}
      }}
    }} catch {{
      /* fail-open */
    }}
  }},
  "tool.execute.before": async (input) => {{
    const tool = String(input?.tool ?? "");
    if (!TOOLS.test(tool)) return;
    const res = await ask(
      {{
        session_id: input?.sessionID || "default",
        cwd: ctx?.directory || process.cwd(),
        tool_name: tool,
        tool_input: input?.args,
      }},
      "pre-tool-use",
      5000,
    );
    if (res && res.decision === "deny") {{
      throw new Error(res.reason || "Blocked by prompt-mini-v3.");
    }}
  }},
  "tool.execute.after": async (input, output) => {{
    try {{
      const tool = String(input?.tool ?? "");
      if (!TOOLS.test(tool) || typeof output?.output !== "string") return;
      const res = await ask(
        {{
          session_id: input?.sessionID || "default",
          cwd: ctx?.directory || process.cwd(),
          tool_name: tool,
          tool_input: input?.args,
        }},
        "post-tool-use",
        10000,
      );
      if (res && typeof res.additional_context === "string" && res.additional_context) {{
        output.output += "\\n\\n" + res.additional_context;
      }}
    }} catch {{
      /* fail-open */
    }}
  }},
}});

export default PromptMiniV3;
"""
    return src.encode("utf-8")


def _yaml_scalar(value: str) -> str:
    if value and _SAFE_YAML_PLAIN_RE.match(value):
        return value
    return json.dumps(value)


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _item_matches(item_lines: list[str], *, remove_v1: bool, remove_v3: bool) -> bool:
    blob = "".join(item_lines)
    if remove_v3 and f"{HOOK_TAG}/core/hook_cli.py" in blob:
        return True
    if remove_v1 and any(marker in blob for marker in V1_MARKERS):
        return True
    return False


def _update_hermes_yaml(
    existing_text: str,
    python_exe: str,
    hook_cli: Path,
    *,
    install: bool,
    remove_v1: bool,
    remove_v3: bool,
) -> tuple[str, bool]:
    py_q = shlex.quote(python_exe)
    cli_q = shlex.quote(str(hook_cli))
    pre_llm_cmd = _yaml_scalar(f"{py_q} -B {cli_q} --host hermes user-prompt-submit")
    pre_tool_cmd = _yaml_scalar(f"{py_q} -B {cli_q} --host hermes pre-tool-use")
    desired: dict[str, list[str]] = {
        "pre_llm_call": [
            f"    - command: {pre_llm_cmd}\n",
            "      timeout: 5\n",
        ],
        "pre_tool_call": [
            f"    - matcher: {HERMES_PRE_TOOL_MATCHER}\n",
            f"      command: {pre_tool_cmd}\n",
            "      timeout: 5\n",
        ],
    }

    lines = existing_text.splitlines(keepends=True)
    hooks_idx = next((i for i, ln in enumerate(lines) if re.match(r"^hooks:\s*(?:#.*)?$", ln.rstrip("\r\n"))), None)
    if hooks_idx is None:
        if not install:
            return existing_text, False
        prefix = existing_text
        if prefix and not prefix.endswith("\n"):
            prefix += "\n"
        block = (
            "hooks:\n"
            "  pre_llm_call:\n" + "".join(desired["pre_llm_call"])
            + "  pre_tool_call:\n" + "".join(desired["pre_tool_call"])
        )
        return prefix + block, True

    hooks_end = len(lines)
    for i in range(hooks_idx + 1, len(lines)):
        stripped = lines[i].strip()
        if stripped and not stripped.startswith("#") and _line_indent(lines[i]) == 0:
            hooks_end = i
            break

    block_lines = lines[hooks_idx + 1 : hooks_end]
    # Split block into header lines + subsections keyed by indent-2 "<name>:"
    sections: list[tuple[str | None, list[str]]] = []
    cur_name: str | None = None
    cur_lines: list[str] = []
    for ln in block_lines:
        m = re.match(r"^  ([A-Za-z0-9_]+):\s*(?:\[\])?\s*(?:#.*)?$", ln.rstrip("\r\n"))
        if m:
            if cur_name is not None or cur_lines:
                sections.append((cur_name, cur_lines))
            cur_name = m.group(1)
            cur_lines = [ln]
        else:
            cur_lines.append(ln)
    if cur_name is not None or cur_lines:
        sections.append((cur_name, cur_lines))

    seen: set[str] = set()
    new_block: list[str] = []
    changed = False

    def rewrite_section(name: str, sec_lines: list[str]) -> list[str]:
        nonlocal changed
        header = sec_lines[0]
        body = sec_lines[1:]
        items: list[list[str]] = []
        prefix_comments: list[str] = []
        cur_item: list[str] | None = None
        for ln in body:
            if re.match(r"^\s+-\s", ln):
                if cur_item is not None:
                    items.append(cur_item)
                cur_item = [ln]
            elif cur_item is not None:
                cur_item.append(ln)
            else:
                prefix_comments.append(ln)
        if cur_item is not None:
            items.append(cur_item)

        kept_items: list[list[str]] = []
        insert_idx: int | None = None
        removed_any = False
        for item in items:
            if _item_matches(item, remove_v1=remove_v1, remove_v3=remove_v3):
                removed_any = True
                if insert_idx is None:
                    insert_idx = len(kept_items)
            else:
                kept_items.append(item)

        if install:
            new_item = desired[name]
            if insert_idx is not None:
                kept_items.insert(insert_idx, new_item)
            else:
                kept_items.append(new_item)
            new_header = f"  {name}:\n" if re.search(r":\s*\[\]", header) else header
            if not new_header.endswith("\n"):
                new_header += "\n"
            rebuilt = [new_header, *prefix_comments, *[ln for it in kept_items for ln in it]]
            if rebuilt != sec_lines:
                changed = True
            return rebuilt
        else:
            if not removed_any:
                return sec_lines
            changed = True
            if not kept_items:
                return [f"  {name}: []\n", *prefix_comments]
            return [header, *prefix_comments, *[ln for it in kept_items for ln in it]]

    for name, sec_lines in sections:
        if name in desired:
            seen.add(name)
            new_block.extend(rewrite_section(name, sec_lines))
        else:
            new_block.extend(sec_lines)

    if install:
        for name, item_lines in desired.items():
            if name not in seen:
                if new_block and not new_block[-1].endswith("\n"):
                    new_block[-1] += "\n"
                new_block.append(f"  {name}:\n")
                new_block.extend(item_lines)
                changed = True

    rebuilt_text = "".join(lines[: hooks_idx + 1] + new_block + lines[hooks_end:])
    return rebuilt_text, changed


def _hermes_hooks_registered(config_path: Path) -> bool:
    if not config_path.is_file() or config_path.is_symlink():
        return False
    # Decode the scalar and shell quoting emitted by _update_hermes_yaml.
    # Comparing tokens keeps paths with spaces and apostrophes unambiguous.
    cli = str(config_path.parent / HOOK_TAG / "core" / "hook_cli.py")
    required = {"user-prompt-submit", "pre-tool-use"}
    for line in config_path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s+(?:-\s+)?command:\s+(.+)$", line)
        if not match or HOOK_TAG not in line:
            continue
        value = match.group(1)
        try:
            args = shlex.split(json.loads(value) if value.startswith('"') else value)
        except ValueError:
            continue
        if len(args) == 6 and args[1:5] == ["-B", cli, "--host", "hermes"]:
            required.discard(args[5])
    return not required


def _load_existing_json_config(cfg_path: Path) -> tuple[bytes | None, dict]:
    _reject_symlink(cfg_path)
    if not cfg_path.exists():
        return None, {}
    _require(cfg_path.is_file(), f"Config is not a regular file: {cfg_path}")
    raw = cfg_path.read_bytes()
    return raw, _decode_json_obj(raw, str(cfg_path))


def _load_existing_raw(cfg_path: Path) -> bytes | None:
    _reject_symlink(cfg_path)
    if not cfg_path.exists():
        return None
    _require(cfg_path.is_file(), f"Config is not a regular file: {cfg_path}")
    return cfg_path.read_bytes()


def _stage_ap11(plugin_dir: Path, apply: bool) -> dict:
    files: dict[str, bytes] = {}
    for rel in ("plugin.json", "hooks.json", str(SKILL_REL)):
        files[rel] = (PKG_ROOT / rel).read_bytes()
    for name in CORE_FILES:
        files[f"core/{name}"] = (PKG_ROOT / "core" / name).read_bytes()
    sums = "\n".join(f"{_sha256(data)}  {rel}" for rel, data in sorted(files.items())) + "\n"
    files["SHA256SUMS"] = sums.encode("utf-8")

    for rel in files:
        _reject_symlink_chain(plugin_dir / rel, plugin_dir)
    pending = [rel for rel, data in sorted(files.items()) if not (plugin_dir / rel).is_file() or (plugin_dir / rel).read_bytes() != data]
    if apply and pending:
        for rel, data in sorted(files.items()):
            dest = plugin_dir / rel
            _reject_symlink(dest)
            _atomic_write(dest, data)
    return {"target": "ap11", "plugin_dir": str(plugin_dir), "applied": apply, "changed": bool(pending), "writes": pending}


def cmd_install(
    target: str,
    profile: Path,
    python_exe: str,
    apply: bool,
    *,
    skills_dir: Path | None = None,
    no_skill: bool = False,
) -> dict:
    _reject_symlink(profile)
    p = _paths(target, profile)
    if target == "ap11":
        return _stage_ap11(p["plugin"], apply)

    for key in ("plugin", "core", "hooks", "backup"):
        _reject_symlink_chain(p[key], profile)

    if no_skill:
        skill_path: Path | None = None
    else:
        skills_root = skills_dir.expanduser().absolute() if skills_dir is not None else (profile / "skills")
        _require(
            not skills_root.is_symlink(),
            f"Refusing symlinked skills directory: {skills_root} (pass --skills-dir <DIR> or --no-skill)",
        )
        skill_path = skills_root / HOOK_TAG / "SKILL.md"
        _reject_symlink_chain(skill_path, skills_root)

    hook_cli = p["core"] / "hook_cli.py"
    if target == "opencode":
        orig_raw = _load_existing_raw(p["hooks"])
        desired_raw = _render_opencode_plugin(python_exe, hook_cli)
    elif target == "hermes":
        orig_raw = _load_existing_raw(p["hooks"])
        existing_text = orig_raw.decode("utf-8") if orig_raw is not None else ""
        updated_text, _ = _update_hermes_yaml(
            existing_text,
            python_exe,
            hook_cli,
            install=True,
            remove_v1=True,
            remove_v3=True,
        )
        desired_raw = updated_text.encode("utf-8")
    else:
        orig_raw, existing = _load_existing_json_config(p["hooks"])
        builders = {
            "codex": _build_codex_hooks,
            "claude": _build_claude_hooks,
            "cursor": _build_cursor_hooks,
            "gemini": _build_gemini_hooks,
            "antigravity": _build_antigravity_hooks,
        }
        desired_raw = _encode_json(builders[target](existing, python_exe, hook_cli))

    writes: list[str] = []
    file_plan: dict[Path, bytes] = {}
    for name in CORE_FILES:
        src = PKG_ROOT / "core" / name
        dst = p["core"] / name
        _reject_symlink(dst)
        data = src.read_bytes()
        if not dst.is_file() or dst.read_bytes() != data:
            file_plan[dst] = data
            writes.append(str(dst))

    if skill_path is not None:
        skill_data = (PKG_ROOT / SKILL_REL).read_bytes()
        if not skill_path.is_file() or skill_path.read_bytes() != skill_data:
            file_plan[skill_path] = skill_data
            writes.append(str(skill_path))

    config_changed = orig_raw != desired_raw
    if config_changed:
        file_plan[p["hooks"]] = desired_raw
        writes.append(str(p["hooks"]))

    backup_needed = not p["backup"].exists()
    if backup_needed:
        backup_obj = {
            "target": target,
            "hooks_existed": orig_raw is not None,
            "hooks_sha256": _sha256(orig_raw),
            "hooks_b64": base64.b64encode(orig_raw).decode("ascii") if orig_raw is not None else None,
            "installed_hooks_sha256": _sha256(desired_raw),
            "skill_path": str(skill_path) if skill_path is not None else None,
        }
        file_plan[p["backup"]] = _encode_json(backup_obj)
        writes.append(str(p["backup"]))

    if apply and file_plan:
        profile.mkdir(parents=True, exist_ok=True)
        for dest, data in file_plan.items():
            _atomic_write(dest, data)
    return {
        "action": "install",
        "target": target,
        "profile": str(profile),
        "config_path": str(p["hooks"]),
        "python": python_exe,
        "skill_path": str(skill_path) if skill_path is not None else None,
        "applied": apply,
        "changed": bool(writes),
        "writes": writes,
    }


def cmd_toggle(target: str, profile: Path, disable: bool, apply: bool) -> dict:
    p = _paths(target, profile)
    _reject_symlink(profile)
    _reject_symlink(p["disabled"])
    present = os.path.lexists(p["disabled"])
    changed = (not present) if disable else present
    if apply and changed:
        if disable:
            _atomic_write(p["disabled"], DISABLED_BYTES)
        else:
            p["disabled"].unlink()
    return {
        "action": "disable" if disable else "enable",
        "target": target,
        "profile": str(profile),
        "applied": apply,
        "changed": changed,
        "disabled": disable if apply else present,
    }


def cmd_restore(
    target: str,
    profile: Path,
    action: str,
    apply: bool,
    *,
    skills_dir: Path | None = None,
    no_skill: bool = False,
) -> dict:
    p = _paths(target, profile)
    _reject_symlink(profile)
    _reject_symlink(p["hooks"])
    _reject_symlink(p["backup"])
    if target == "ap11":
        existed = p["plugin"].exists()
        if apply and existed:
            shutil.rmtree(p["plugin"])
        return {"action": action, "target": target, "profile": str(profile), "applied": apply, "changed": existed}

    note = ""
    changed = False
    cur_raw = _load_existing_raw(p["hooks"])
    backup = _decode_json_obj(p["backup"].read_bytes(), str(p["backup"])) if p["backup"].is_file() else None

    if backup and "skill_path" in backup:
        skill_path: Path | None = Path(backup["skill_path"]) if backup["skill_path"] else None
    elif no_skill:
        skill_path = None
    elif skills_dir is not None:
        skill_path = skills_dir.expanduser().absolute() / HOOK_TAG / "SKILL.md"
    else:
        skill_path = None if (profile / "skills").is_symlink() else p["skill"]

    if backup and cur_raw is not None and _sha256(cur_raw) == backup.get("installed_hooks_sha256"):
        changed = True
        if apply:
            if backup.get("hooks_existed"):
                restored = base64.b64decode(backup["hooks_b64"].encode("ascii"))
                _atomic_write(p["hooks"], restored)
            elif p["hooks"].exists():
                p["hooks"].unlink()
        note = "exact_backup_restored"
    elif cur_raw is not None:
        if target == "opencode":
            if p["hooks"].exists() and f"{HOOK_TAG}/core/hook_cli.py" in cur_raw.decode("utf-8", errors="ignore"):
                changed = True
                if apply:
                    p["hooks"].unlink()
                note = "removed_opencode_plugin"
            else:
                note = "no_v3_hooks_found"
        elif target == "hermes":
            stripped_text, did_strip = _update_hermes_yaml(
                cur_raw.decode("utf-8"),
                _default_python(),
                p["core"] / "hook_cli.py",
                install=False,
                remove_v1=False,
                remove_v3=True,
            )
            if did_strip:
                changed = True
                if apply:
                    _atomic_write(p["hooks"], stripped_text.encode("utf-8"))
                note = "surgical_remove_preserved_concurrent_edits"
            else:
                note = "no_v3_hooks_found"
        else:
            cur_obj = _decode_json_obj(cur_raw, str(p["hooks"]))
            if target in ("codex", "claude", "gemini"):
                stripped, did_strip, _ = _strip_nested_hook_entries(cur_obj, remove_v1=False, remove_v3=True)
            elif target == "cursor":
                stripped, did_strip, _ = _strip_flat_hook_entries(cur_obj, remove_v1=False, remove_v3=True)
            else:
                did_strip = HOOK_TAG in cur_obj
                stripped = {k: v for k, v in cur_obj.items() if k != HOOK_TAG}
            if did_strip:
                changed = True
                if apply:
                    if stripped:
                        _atomic_write(p["hooks"], _encode_json(stripped))
                    else:
                        p["hooks"].unlink()
                note = "surgical_remove_preserved_concurrent_edits"
            else:
                note = "no_v3_hooks_found"

    skill_removable = (
        skill_path is not None
        and not skill_path.is_symlink()
        and not skill_path.parent.is_symlink()
        and not skill_path.parent.parent.is_symlink()
        and skill_path.exists()
    )
    if p["plugin"].exists() or skill_removable:
        changed = True
        if apply:
            if p["plugin"].exists():
                shutil.rmtree(p["plugin"])
            if skill_removable and skill_path is not None:
                skill_path.unlink()
                if skill_path.parent.is_dir() and not any(skill_path.parent.iterdir()):
                    skill_path.parent.rmdir()
                if (
                    skill_path.parent.parent == profile / "skills"
                    and skill_path.parent.parent.is_dir()
                    and not any(skill_path.parent.parent.iterdir())
                ):
                    skill_path.parent.parent.rmdir()

    return {
        "action": action,
        "target": target,
        "profile": str(profile),
        "applied": apply,
        "changed": changed,
        "note": note,
    }


def cmd_status(target: str, profile: Path) -> dict:
    p = _paths(target, profile)
    _reject_symlink(profile)
    installed = (p["core"] / "hook_cli.py").is_file()
    disabled = os.path.lexists(p["disabled"])
    hooks_registered = False
    if target == "opencode":
        if p["hooks"].is_file() and not p["hooks"].is_symlink():
            hooks_registered = f"{HOOK_TAG}/core/hook_cli.py" in p["hooks"].read_text(encoding="utf-8")
    elif target == "hermes":
        hooks_registered = _hermes_hooks_registered(p["hooks"])
    elif target != "ap11" and p["hooks"].is_file() and not p["hooks"].is_symlink():
        _, doc = _load_existing_json_config(p["hooks"])
        if target in ("codex", "claude", "gemini"):
            hooks_registered = any(
                _is_v3_entry(e)
                for grps in (doc.get("hooks", {}) or {}).values() if isinstance(grps, list)
                for g in grps if isinstance(g, dict)
                for e in (g.get("hooks", []) or [])
            )
        elif target == "cursor":
            hooks_registered = any(
                _is_v3_entry(e)
                for items in (doc.get("hooks", {}) or {}).values() if isinstance(items, list)
                for e in items
            )
        else:
            hooks_registered = HOOK_TAG in doc and bool((doc.get(HOOK_TAG) or {}).get("enabled", True))
    return {
        "target": target,
        "profile": str(profile),
        "config_path": str(p["hooks"]),
        "installed": installed,
        "disabled": disabled,
        "hooks_registered": hooks_registered,
        "backup_present": p["backup"].is_file(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("action", choices=("install", "disable", "enable", "rollback", "uninstall", "status"))
    ap.add_argument("--target", choices=TARGETS, required=True)
    ap.add_argument("--profile", type=Path, required=True, help="Explicit profile directory (never defaults to live globals)")
    ap.add_argument("--python", default=_default_python(), help="Python interpreter written into hook commands")
    sk = ap.add_mutually_exclusive_group()
    sk.add_argument("--skills-dir", type=Path, default=None, help="Override skills root directory instead of <profile>/skills")
    sk.add_argument("--no-skill", action="store_true", help="Skip installing/removing SKILL.md")
    ap.add_argument("--apply", action="store_true", help="Write changes (default is dry-run preview)")
    args = ap.parse_args()

    try:
        profile = args.profile.expanduser().absolute()
        if args.action == "install":
            res = cmd_install(args.target, profile, args.python, args.apply, skills_dir=args.skills_dir, no_skill=args.no_skill)
        elif args.action == "disable":
            res = cmd_toggle(args.target, profile, True, args.apply)
        elif args.action == "enable":
            res = cmd_toggle(args.target, profile, False, args.apply)
        elif args.action in ("rollback", "uninstall"):
            res = cmd_restore(args.target, profile, args.action, args.apply, skills_dir=args.skills_dir, no_skill=args.no_skill)
        else:
            res = cmd_status(args.target, profile)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except InstallError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
