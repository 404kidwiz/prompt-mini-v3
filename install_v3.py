#!/usr/bin/env python3
"""Safe, reversible multi-host installer for Prompt Mini v3.1 Execution Guard.

Targets:
  - codex:       Installs payload into <profile>/plugins/prompt-mini-v3/ + skill into
                 <profile>/skills/prompt-mini-v3/, patches <profile>/hooks.json cleanly
                 (replacing legacy v1 evaluate-prompt.py if present and preserving all
                 unrelated hooks such as SkillRouter).
  - antigravity: Installs payload into <profile>/prompt-mini-v3/ + skill into
                 <profile>/skills/prompt-mini-v3/, merges ONLY top-level key
                 "prompt-mini-v3" into <profile>/hooks.json with narrowed PostToolUse
                 matcher (edit_file|write_file|write_to_file|replace_file_content|
                 multi_replace_file_content|run_command).
  - ap11:        Stages a portable Agent Plugins 1.1 bundle into <profile>/prompt-mini-v3/.

Safety defaults:
  - Requires explicit --profile <DIR> (never guesses or mutates ~/.codex or ~/.gemini).
  - Defaults to dry-run preview unless --apply is explicitly passed.
  - Refuses symlinks, duplicate JSON keys, and non-finite JSON numbers.
  - Atomic writes with flush() + fsync() + os.replace().
  - disable/enable toggles <core>/.disabled without editing hooks.json (preserves trust).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import tempfile

PKG_ROOT = Path(__file__).resolve().parent
CORE_FILES = ("gate.py", "verifier_engine.py", "hook_cli.py")
SKILL_REL = Path("skills/prompt-mini-v3/SKILL.md")
HOOK_TAG = "prompt-mini-v3"
LEGACY_AGY_KEY = "prompt-mini"
V1_MARKER = "evaluate-prompt.py"
AGY_POST_MATCHER = "edit_file|write_file|write_to_file|replace_file_content|multi_replace_file_content|run_command"
DISABLED_BYTES = b"Prompt Mini v3 automatic hooks disabled.\n"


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
    if target == "codex":
        plugin_dir = profile / "plugins" / HOOK_TAG
    else:
        plugin_dir = profile / HOOK_TAG
    return {
        "profile": profile,
        "plugin": plugin_dir,
        "core": plugin_dir / "core",
        "disabled": plugin_dir / "core" / ".disabled",
        "backup": plugin_dir / "backup.json",
        "skill": profile / SKILL_REL,
        "hooks": profile / "hooks.json",
    }


def _is_v3_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    cmd = str(entry.get("command", ""))
    return entry.get("description") == HOOK_TAG or f"{HOOK_TAG}/core/hook_cli.py" in cmd


def _is_v1_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    return V1_MARKER in str(entry.get("command", ""))


def _strip_codex_entries_with_positions(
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


def _strip_codex_entries(doc: dict, *, remove_v1: bool, remove_v3: bool) -> tuple[dict, bool]:
    cleaned, changed, _ = _strip_codex_entries_with_positions(doc, remove_v1=remove_v1, remove_v3=remove_v3)
    return cleaned, changed


def _build_codex_hooks(existing: dict, python_exe: str, hook_cli: Path) -> dict:
    cleaned, _, first_removed = _strip_codex_entries_with_positions(existing, remove_v1=True, remove_v3=True)
    hooks = dict(cleaned.get("hooks", {})) if isinstance(cleaned.get("hooks"), dict) else {}
    py_q = shlex.quote(python_exe)
    cli_q = shlex.quote(str(hook_cli))

    def entry(action: str, timeout: int) -> dict:
        return {
            "type": "command",
            "command": f"{py_q} -B {cli_q} --host codex {action}",
            "description": HOOK_TAG,
            "timeout": timeout,
        }

    def place(ev_name: str, group: dict) -> None:
        arr = list(hooks.get(ev_name, []))
        idx = first_removed.get(ev_name)
        if idx is not None and 0 <= idx <= len(arr):
            arr.insert(idx, group)
        else:
            arr.append(group)
        hooks[ev_name] = arr

    place("UserPromptSubmit", {"matcher": ".*", "hooks": [entry("user-prompt-submit", 5)]})
    place("PreToolUse", {"matcher": "Bash|apply_patch", "hooks": [entry("pre-tool-use", 5)]})
    place("PostToolUse", {"matcher": "Bash|apply_patch", "hooks": [entry("post-tool-use", 10)]})
    place("Stop", {"hooks": [entry("stop", 30)]})
    return {**cleaned, "hooks": hooks}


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


def _load_existing_hooks(hooks_path: Path) -> tuple[bytes | None, dict]:
    _reject_symlink(hooks_path)
    if not hooks_path.exists():
        return None, {}
    _require(hooks_path.is_file(), f"hooks.json is not a regular file: {hooks_path}")
    raw = hooks_path.read_bytes()
    return raw, _decode_json_obj(raw, str(hooks_path))


def _stage_ap11(plugin_dir: Path, apply: bool) -> dict:
    files: dict[str, bytes] = {}
    for rel in ("plugin.json", "hooks.json", str(SKILL_REL)):
        files[rel] = (PKG_ROOT / rel).read_bytes()
    for name in CORE_FILES:
        files[f"core/{name}"] = (PKG_ROOT / "core" / name).read_bytes()
    sums = "\n".join(f"{_sha256(data)}  {rel}" for rel, data in sorted(files.items())) + "\n"
    files["SHA256SUMS"] = sums.encode("utf-8")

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

    orig_raw, existing = _load_existing_hooks(p["hooks"])
    desired_hooks = (
        _build_codex_hooks(existing, python_exe, p["core"] / "hook_cli.py")
        if target == "codex"
        else _build_antigravity_hooks(existing, python_exe, p["core"] / "hook_cli.py")
    )
    desired_raw = _encode_json(desired_hooks)

    writes: list[str] = []
    file_plan: dict[Path, bytes] = {}
    for name in CORE_FILES:
        src = PKG_ROOT / "core" / name
        dst = p["core"] / name
        data = src.read_bytes()
        if not dst.is_file() or dst.read_bytes() != data:
            file_plan[dst] = data
            writes.append(str(dst))

    if skill_path is not None:
        skill_data = (PKG_ROOT / SKILL_REL).read_bytes()
        if not skill_path.is_file() or skill_path.read_bytes() != skill_data:
            file_plan[skill_path] = skill_data
            writes.append(str(skill_path))

    hooks_changed = orig_raw != desired_raw
    if hooks_changed:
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
    cur_raw, cur_obj = _load_existing_hooks(p["hooks"])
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
        if target == "codex":
            stripped, did_strip = _strip_codex_entries(cur_obj, remove_v1=False, remove_v3=True)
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
    if target != "ap11" and p["hooks"].is_file() and not p["hooks"].is_symlink():
        _, doc = _load_existing_hooks(p["hooks"])
        if target == "codex":
            hooks_registered = any(
                _is_v3_entry(e)
                for grps in (doc.get("hooks", {}) or {}).values() if isinstance(grps, list)
                for g in grps if isinstance(g, dict)
                for e in (g.get("hooks", []) or [])
            )
        else:
            hooks_registered = HOOK_TAG in doc
    return {
        "target": target,
        "profile": str(profile),
        "installed": installed,
        "disabled": disabled,
        "hooks_registered": hooks_registered,
        "backup_present": p["backup"].is_file(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("action", choices=("install", "disable", "enable", "rollback", "uninstall", "status"))
    ap.add_argument("--target", choices=("codex", "antigravity", "ap11"), required=True)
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
