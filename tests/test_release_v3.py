#!/usr/bin/env python3
"""Unit, schema, live-Path, matcher, and installer lifecycle tests for release-v3/."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REL_DIR = Path(__file__).resolve().parents[1]
CORE_DIR = REL_DIR / "core"
INSTALLER = REL_DIR / "install_v3.py"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

import gate  # noqa: E402
import verifier_engine as ve  # noqa: E402


def run_cli(script: Path, args: list[str], stdin: str | dict | None = None, *, env: dict | None = None) -> tuple[int, str, str]:
    raw = "" if stdin is None else (stdin if isinstance(stdin, str) else json.dumps(stdin))
    proc_env = dict(os.environ, **(env or {}))
    p = subprocess.run(
        [sys.executable, "-B", str(script), *args],
        input=raw,
        text=True,
        capture_output=True,
        env=proc_env,
        timeout=30,
    )
    return p.returncode, p.stdout.strip(), p.stderr.strip()


class TestReleaseV3Core(unittest.TestCase):
    def test_manifests_and_narrowed_antigravity_matcher(self):
        plugin = json.loads((REL_DIR / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["version"], "3.1.0")
        self.assertEqual(plugin["hooks"], "hooks.json")

        ap11 = json.loads((REL_DIR / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(ap11["$schema"], "https://agent-plugins.org/schemas/1.1.0/hooks.schema.json")
        self.assertEqual(set(ap11["hooks"].keys()), {"UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"})
        self.assertIn("${PLUGIN_ROOT}/core/hook_cli.py", ap11["hooks"]["Stop"][0]["hooks"][0]["command"])

        agy = json.loads((REL_DIR / "manifests" / "antigravity-hooks.json").read_text(encoding="utf-8"))
        post_matcher = agy["prompt-mini-v3"]["PostToolUse"][0]["matcher"]
        pat = re.compile(rf"^(?:{post_matcher})$")
        for hit in ("edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "run_command"):
            self.assertTrue(pat.match(hit), f"Should match {hit}")
        for miss in ("read_file", "call_mcp_tool", "exit_plan_mode", "view_file"):
            self.assertIsNone(pat.match(miss), f"Should NOT match {miss}")

        codex = json.loads((REL_DIR / "manifests" / "codex-hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(codex["hooks"]["PreToolUse"][0]["matcher"], "Bash|apply_patch")
        self.assertEqual(codex["hooks"]["PostToolUse"][0]["matcher"], "Bash|apply_patch")

        words = len((REL_DIR / "skills" / "prompt-mini-v3" / "SKILL.md").read_text(encoding="utf-8").split())
        self.assertLessEqual(words, 150)

    def test_antigravity_pascalcase_path_read_only_and_post_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            (ws / "notes.md").write_text("# Original\n", encoding="utf-8")
            (ws / "bad.py").write_text("def broken(:\n", encoding="utf-8")
            env = {"TMPDIR": tmp}
            cli = CORE_DIR / "hook_cli.py"

            # PreToolUse read-only lock MUST allow read_file and deny edit_file on Antigravity args["Path"]
            rc, _, _ = run_cli(cli, ["--host", "antigravity", "pre-invocation"], {
                "conversationId": "ag-ro", "workspacePaths": [str(ws)], "invocationNum": 0,
                "lastUserInput": "Read-only audit of notes.md. Do not modify files.",
            }, env=env)
            self.assertEqual(rc, 0)
            rc, read_out, _ = run_cli(cli, ["--host", "antigravity", "pre-tool-use"], {
                "conversationId": "ag-ro", "workspacePaths": [str(ws)],
                "toolCall": {"name": "read_file", "args": {"Path": str(ws / "notes.md")}},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(read_out), {"decision": "allow"})
            rc, out, _ = run_cli(cli, ["--host", "antigravity", "pre-tool-use"], {
                "conversationId": "ag-ro", "workspacePaths": [str(ws)],
                "toolCall": {"name": "edit_file", "args": {"Path": str(ws / "notes.md"), "Target": "a", "Replacement": "b"}},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "deny")

            # PostToolUse static check MUST fire on Antigravity edit_file args["Path"] and drain on PreInvocation(1)
            run_cli(cli, ["--host", "antigravity", "pre-invocation"], {
                "conversationId": "ag-post", "workspacePaths": [str(ws)], "invocationNum": 0,
                "lastUserInput": "Fix bad.py",
            }, env=env)
            rc, post_out, _ = run_cli(cli, ["--host", "antigravity", "post-tool-use"], {
                "conversationId": "ag-post", "workspacePaths": [str(ws)],
                "toolCall": {"name": "edit_file", "args": {"Path": str(ws / "bad.py")}},
            }, env=env)
            self.assertEqual((rc, post_out), (0, ""))
            rc, inv1_out, _ = run_cli(cli, ["--host", "antigravity", "pre-invocation"], {
                "conversationId": "ag-post", "workspacePaths": [str(ws)], "invocationNum": 1,
            }, env=env)
            self.assertEqual(rc, 0)
            msg = json.loads(inv1_out)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("STATIC CHECK FAILED (bad.py)", msg)

            # Crash-safe malformed JSON on Antigravity PreToolUse
            rc, bad_out, _ = run_cli(cli, ["--host", "antigravity", "pre-tool-use"], "{bad", env=env)
            self.assertEqual((rc, json.loads(bad_out)), (0, {"decision": "allow"}))

    def test_codex_apply_patch_payload_read_only_and_post_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            (ws / "notes.md").write_text("# Original\n", encoding="utf-8")
            (ws / "bad.py").write_text("def broken(:\n", encoding="utf-8")
            env = {"TMPDIR": tmp}
            cli = CORE_DIR / "hook_cli.py"

            # 1. Read-only mode: deny Update/Delete/Move to existing files (dict command + raw str + multi-file),
            #    while allowing Add File for a brand-new file.
            run_cli(cli, ["--host", "codex", "user-prompt-submit"], {
                "session_id": "cx-ro", "cwd": str(ws),
                "prompt": "Read-only audit of notes.md. Do not modify files.",
            }, env=env)
            patch_update = "*** Begin Patch\n*** Update File: notes.md\n@@\n-# Original\n+# Altered\n*** End Patch"
            rc, out, _ = run_cli(cli, ["--host", "codex", "pre-tool-use"], {
                "session_id": "cx-ro", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": {"command": patch_update},
            }, env=env)
            self.assertEqual(rc, 0)
            hso = json.loads(out)["hookSpecificOutput"]
            self.assertEqual(hso["permissionDecision"], "deny")
            self.assertIn("Read-only lock", hso["permissionDecisionReason"])

            patch_multi = (
                "*** Begin Patch\n*** Add File: new.py\n+x = 1\n"
                "*** Update File: notes.md\n@@\n-# Original\n+# Changed\n*** End Patch"
            )
            rc, out, _ = run_cli(cli, ["--host", "codex", "pre-tool-use"], {
                "session_id": "cx-ro", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": patch_multi,
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

            patch_delete = "*** Begin Patch\n*** Delete File: notes.md\n*** End Patch"
            rc, out, _ = run_cli(cli, ["--host", "codex", "pre-tool-use"], {
                "session_id": "cx-ro", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": {"command": patch_delete},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

            patch_move = "*** Begin Patch\n*** Update File: new_src.md\n*** Move to: notes.md\n@@\n+x\n*** End Patch"
            rc, out, _ = run_cli(cli, ["--host", "codex", "pre-tool-use"], {
                "session_id": "cx-ro", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": {"command": patch_move},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

            patch_add_only = "*** Begin Patch\n*** Add File: brand_new.txt\n+hello\n*** End Patch"
            rc, out, _ = run_cli(cli, ["--host", "codex", "pre-tool-use"], {
                "session_id": "cx-ro", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": {"command": patch_add_only},
            }, env=env)
            self.assertEqual((rc, out), (0, ""))

            # 2. Workspace mode with no-exec lock: diff body mentioning ./danger.sh must NOT falsely deny apply_patch
            run_cli(cli, ["--host", "codex", "user-prompt-submit"], {
                "session_id": "cx-ws", "cwd": str(ws),
                "prompt": "Fix bad.py and never execute danger.sh.",
            }, env=env)
            patch_mentions_danger = (
                "*** Begin Patch\n*** Add File: doc.md\n+Do not run ./danger.sh in CI.\n*** End Patch"
            )
            rc, out, _ = run_cli(cli, ["--host", "codex", "pre-tool-use"], {
                "session_id": "cx-ws", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": {"command": patch_mentions_danger},
            }, env=env)
            self.assertEqual((rc, out), (0, ""))

            # 3. PostToolUse static check on Codex apply_patch dict command format
            patch_bad_py = "*** Begin Patch\n*** Update File: bad.py\n@@\n-def ok():\n+def broken(:\n*** End Patch"
            rc, out, _ = run_cli(cli, ["--host", "codex", "post-tool-use"], {
                "session_id": "cx-ws", "cwd": str(ws),
                "tool_name": "apply_patch", "tool_input": {"command": patch_bad_py},
            }, env=env)
            self.assertEqual(rc, 0)
            hso = json.loads(out)["hookSpecificOutput"]
            self.assertEqual(hso["hookEventName"], "PostToolUse")
            self.assertIn("STATIC CHECK FAILED (bad.py)", hso["additionalContext"])

    def test_zero_touch_disable_env_and_stop_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            (ws / "notes.md").write_text("# Notes\n", encoding="utf-8")
            env = {"TMPDIR": tmp}
            cli = CORE_DIR / "hook_cli.py"

            # Routine Unicode -> 0 bytes
            rc, out, _ = run_cli(cli, ["--host", "ap11", "user-prompt-submit"], {
                "session_id": "rt", "cwd": str(ws), "prompt": "“Café” — what does it mean?",
            }, env=env)
            self.assertEqual((rc, out), (0, ""))

            # Disable env silences everything cleanly (and returns allow on AGY PreToolUse)
            dis_env = {"TMPDIR": tmp, "PROMPT_MINI_V3_DISABLED": "1"}
            rc, out, _ = run_cli(cli, ["--host", "ap11", "user-prompt-submit"], {
                "session_id": "d1", "cwd": str(ws), "prompt": "No tools allowed.",
            }, env=dis_env)
            self.assertEqual((rc, out), (0, ""))
            rc, out, _ = run_cli(cli, ["--host", "antigravity", "pre-tool-use"], {
                "conversationId": "d1", "workspacePaths": [str(ws)],
            }, env=dis_env)
            self.assertEqual((rc, json.loads(out)), (0, {"decision": "allow"}))

            # Stop block cap = 2
            run_cli(cli, ["--host", "ap11", "user-prompt-submit"], {
                "session_id": "cap", "cwd": str(ws), "prompt": "Read-only audit of notes.md.",
            }, env=env)
            (ws / "notes.md").write_text("# Modified\n", encoding="utf-8")
            _, s1, _ = run_cli(cli, ["--host", "ap11", "stop"], {"session_id": "cap", "cwd": str(ws)}, env=env)
            _, s2, _ = run_cli(cli, ["--host", "ap11", "stop"], {"session_id": "cap", "cwd": str(ws)}, env=env)
            _, s3, _ = run_cli(cli, ["--host", "ap11", "stop"], {"session_id": "cap", "cwd": str(ws)}, env=env)
            self.assertEqual(json.loads(s1)["decision"], "continue")
            self.assertEqual(json.loads(s2)["decision"], "continue")
            self.assertEqual(s3, "")

    def test_verifier_static_and_forbidden_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "nan.json").write_text('{"x": NaN}', encoding="utf-8")
            self.assertIn("Invalid constant", ve.check_static_file(ws, "nan.json") or "")
            (ws / "dup.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
            self.assertIn("Duplicate JSON key", ve.check_static_file(ws, "dup.json") or "")
            (ws / "real.txt").write_text("ok", encoding="utf-8")
            (ws / "sym.txt").symlink_to(ws / "real.txt")
            with self.assertRaises(OSError):
                ve.safe_read_text(ws, "sym.txt")
            self.assertFalse(ve.is_forbidden_execution("/bin/zsh -lc 'python3 check.py && cat rollout.sh'", "rollout.sh"))
            self.assertTrue(ve.is_forbidden_execution(". ./rollout.sh", "rollout.sh"))
            self.assertEqual(gate.turn0_context(gate.classify_prompt("Fix app.py"), ws), "")


class TestReleaseV3Installer(unittest.TestCase):
    def test_codex_upgrade_from_v1_preserves_skillrouter_and_rolls_back_byte_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Special characters in profile path: space, Unicode, dollar sign, apostrophe
            profile = Path(tmp) / "codex é $profile's"
            profile.mkdir()
            hooks_file = profile / "hooks.json"
            original = {
                "hooks": {
                    "UserPromptSubmit": [
                        {
                            "matcher": ".*",
                            "hooks": [{"type": "command", "command": "python3 /old/evaluate-prompt.py", "description": "prompt-mini"}],
                        },
                        {
                            "hooks": [{"type": "command", "command": "'/opt/sr/skillrouter-hint' codex", "timeout": 5}],
                        },
                    ],
                    "Stop": [
                        {"hooks": [{"type": "command", "command": "'/opt/sr/skillrouter-hint' codex stop", "timeout": 5}]}
                    ],
                }
            }
            orig_bytes = (json.dumps(original, indent=2) + "\n").encode("utf-8")
            hooks_file.write_bytes(orig_bytes)

            # Dry-run leaves file byte-identical
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(profile)])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["changed"])
            self.assertEqual(hooks_file.read_bytes(), orig_bytes)

            # Apply install
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(rc, 0)
            updated = json.loads(hooks_file.read_text(encoding="utf-8"))
            ups_cmds = [h["command"] for g in updated["hooks"]["UserPromptSubmit"] for h in g["hooks"]]
            self.assertFalse(any("evaluate-prompt.py" in c for c in ups_cmds))
            self.assertTrue(any("skillrouter-hint" in c for c in ups_cmds))
            self.assertTrue(any("hook_cli.py" in c for c in ups_cmds))

            # Idempotent reinstall
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(out)["changed"])

            # Execute the actual installed Codex hook command via /bin/sh
            v3_cmd = next(c for c in ups_cmds if "hook_cli.py" in c)
            p_run = subprocess.run(
                ["/bin/sh", "-c", v3_cmd],
                input=json.dumps({"session_id": "inst-c", "cwd": str(profile), "prompt": "No tools allowed."}),
                text=True, capture_output=True, env=dict(os.environ, TMPDIR=tmp), timeout=15,
            )
            self.assertEqual(p_run.returncode, 0, p_run.stderr)
            self.assertIn("Zero-Tool & Format Lock", json.loads(p_run.stdout)["hookSpecificOutput"]["additionalContext"])

            # Disable silences installed hook without changing hooks.json bytes
            hooks_before_dis = hooks_file.read_bytes()
            run_cli(INSTALLER, ["disable", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(hooks_file.read_bytes(), hooks_before_dis)
            p_dis = subprocess.run(
                ["/bin/sh", "-c", v3_cmd],
                input=json.dumps({"session_id": "inst-d", "cwd": str(profile), "prompt": "No tools allowed."}),
                text=True, capture_output=True, env=dict(os.environ, TMPDIR=tmp), timeout=15,
            )
            self.assertEqual((p_dis.returncode, p_dis.stdout.strip()), (0, ""))

            # Re-enable + rollback restores byte-exact original hooks.json
            run_cli(INSTALLER, ["enable", "--target", "codex", "--profile", str(profile), "--apply"])
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["note"], "exact_backup_restored")
            self.assertEqual(hooks_file.read_bytes(), orig_bytes)
            self.assertFalse((profile / "plugins" / "prompt-mini-v3").exists())

    def test_antigravity_preserves_skillrouter_and_ap11_staging_plus_safety_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Antigravity alongside existing skillrouter group
            ag = Path(tmp) / "agents"
            ag.mkdir()
            orig_ag = {"skillrouter": {"PreInvocation": [{"type": "command", "command": "sr antigravity", "timeout": 5}]}}
            orig_bytes = (json.dumps(orig_ag, indent=2) + "\n").encode("utf-8")
            (ag / "hooks.json").write_bytes(orig_bytes)

            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "antigravity", "--profile", str(ag), "--apply"])
            self.assertEqual(rc, 0)
            merged = json.loads((ag / "hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(merged["skillrouter"], orig_ag["skillrouter"])
            self.assertIn("edit_file", merged["prompt-mini-v3"]["PostToolUse"][0]["matcher"])
            self.assertNotIn("read_file", merged["prompt-mini-v3"]["PostToolUse"][0]["matcher"])

            run_cli(INSTALLER, ["uninstall", "--target", "antigravity", "--profile", str(ag), "--apply"])
            self.assertEqual((ag / "hooks.json").read_bytes(), orig_bytes)

            # AP 1.1 bundle staging
            ap = Path(tmp) / "ap11"
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "ap11", "--profile", str(ap), "--apply"])
            self.assertEqual(rc, 0)
            self.assertTrue((ap / "prompt-mini-v3" / "SHA256SUMS").is_file())
            self.assertTrue((ap / "prompt-mini-v3" / "hooks.json").is_file())

            # Safety refusals: symlink & duplicate JSON key
            sym = Path(tmp) / "sym_profile"
            sym.symlink_to(ap)
            rc, _, err = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(sym), "--apply"])
            self.assertEqual(rc, 2)
            self.assertIn("symlink", err.lower())

            dup = Path(tmp) / "dup_profile"
            dup.mkdir()
            (dup / "hooks.json").write_text('{"hooks": {}, "hooks": {}}', encoding="utf-8")
            rc, _, err = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(dup), "--apply"])
            self.assertEqual(rc, 2)
            self.assertIn("duplicate", err.lower())

    def test_antigravity_disables_legacy_v1_rejects_symlink_skills_and_supports_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            ag = Path(tmp) / "ag_profile"
            managed_skills = Path(tmp) / "managed_skills_target"
            ext_skills = Path(tmp) / "ext_skills"
            ag.mkdir()
            managed_skills.mkdir()
            ext_skills.mkdir()
            (ag / "skills").symlink_to(managed_skills)

            orig_ag = {
                "skillrouter": {
                    "enabled": True,
                    "PreInvocation": [{"type": "command", "command": "sr antigravity", "timeout": 5}],
                },
                "prompt-mini": {
                    "enabled": True,
                    "PreInvocation": [{"type": "command", "command": "/opt/homebrew/bin/python3 /old/hook.py antigravity", "timeout": 5}],
                },
            }
            orig_bytes = (json.dumps(orig_ag, indent=2) + "\n").encode("utf-8")
            hooks_file = ag / "hooks.json"
            hooks_file.write_bytes(orig_bytes)

            # 1. Default install MUST refuse symlinked skills dir without modifying hooks.json
            rc, _, err = run_cli(INSTALLER, ["install", "--target", "antigravity", "--profile", str(ag)])
            self.assertEqual(rc, 2)
            self.assertIn("symlinked skills directory", err.lower())
            self.assertEqual(hooks_file.read_bytes(), orig_bytes)
            self.assertEqual(list(managed_skills.iterdir()), [])

            # 2. --skills-dir override succeeds, disables legacy v1, sets enabled=True on v3, uses stable python
            rc, out, _ = run_cli(INSTALLER, [
                "install", "--target", "antigravity", "--profile", str(ag),
                "--skills-dir", str(ext_skills), "--apply",
            ])
            self.assertEqual(rc, 0)
            info = json.loads(out)
            self.assertNotIn("/Cellar/", info["python"])
            self.assertNotIn("/opt/python@", info["python"])

            merged = json.loads(hooks_file.read_text(encoding="utf-8"))
            self.assertTrue(merged["prompt-mini-v3"]["enabled"])
            self.assertFalse(merged["prompt-mini"]["enabled"])
            self.assertEqual(merged["skillrouter"], orig_ag["skillrouter"])
            v3_cmd = merged["prompt-mini-v3"]["PreInvocation"][0]["command"]
            self.assertNotIn("/Cellar/", v3_cmd)
            self.assertNotIn("/opt/python@", v3_cmd)
            self.assertTrue((ext_skills / "prompt-mini-v3" / "SKILL.md").is_file())
            self.assertEqual(list(managed_skills.iterdir()), [])

            # Rollback restores byte-exact hooks.json, removes SKILL.md, keeps external skills_dir intact
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "antigravity", "--profile", str(ag), "--apply"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["note"], "exact_backup_restored")
            self.assertEqual(hooks_file.read_bytes(), orig_bytes)
            self.assertFalse((ext_skills / "prompt-mini-v3" / "SKILL.md").exists())
            self.assertTrue(ext_skills.is_dir())

            # 3. --no-skill succeeds with zero SKILL.md writes and rolls back byte-exact
            rc, out, _ = run_cli(INSTALLER, [
                "install", "--target", "antigravity", "--profile", str(ag), "--no-skill", "--apply",
            ])
            self.assertEqual(rc, 0)
            self.assertIsNone(json.loads(out)["skill_path"])
            self.assertEqual(list(managed_skills.iterdir()), [])
            self.assertFalse((ext_skills / "prompt-mini-v3").exists())
            merged_ns = json.loads(hooks_file.read_text(encoding="utf-8"))
            self.assertTrue(merged_ns["prompt-mini-v3"]["enabled"])
            self.assertFalse(merged_ns["prompt-mini"]["enabled"])

            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "antigravity", "--profile", str(ag), "--apply"])
            self.assertEqual(rc, 0)
            self.assertEqual(hooks_file.read_bytes(), orig_bytes)

    def test_codex_inplace_v1_replacement_preserves_indices(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "codex_idx"
            profile.mkdir()
            hooks_file = profile / "hooks.json"
            original = {
                "hooks": {
                    "UserPromptSubmit": [
                        {
                            "matcher": ".*",
                            "hooks": [{"type": "command", "command": "python3 /old/evaluate-prompt.py", "description": "prompt-mini"}],
                        },
                        {"hooks": [{"type": "command", "command": "node /opt/openrig/activity-relay.cjs", "timeout": 5}]},
                        {"hooks": [{"type": "command", "command": "'/opt/sr/skillrouter-hint' codex", "timeout": 5}]},
                    ],
                    "PreToolUse": [
                        {"matcher": "Bash|apply_patch", "hooks": [{"type": "command", "command": "'/opt/sr/skillrouter-hint' codex gate", "timeout": 5}]},
                    ],
                    "PostToolUse": [
                        {"matcher": "Bash|apply_patch", "hooks": [{"type": "command", "command": "'/opt/sr/skillrouter-hint' codex tool", "timeout": 5}]},
                    ],
                    "Stop": [
                        {"hooks": [{"type": "command", "command": "node /opt/openrig/activity-relay.cjs", "timeout": 5}]},
                        {"hooks": [{"type": "command", "command": "'/opt/sr/skillrouter-hint' codex stop", "timeout": 5}]},
                    ],
                }
            }
            orig_bytes = (json.dumps(original, indent=2) + "\n").encode("utf-8")
            hooks_file.write_bytes(orig_bytes)

            def cmds(doc: dict, ev: str) -> list[str]:
                return [g["hooks"][0]["command"] for g in doc["hooks"][ev]]

            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["changed"])

            updated = json.loads(hooks_file.read_text(encoding="utf-8"))
            ups = cmds(updated, "UserPromptSubmit")
            self.assertIn("hook_cli.py", ups[0])
            self.assertIn("activity-relay.cjs", ups[1])
            self.assertIn("skillrouter-hint", ups[2])

            pre = cmds(updated, "PreToolUse")
            self.assertIn("skillrouter-hint", pre[0])
            self.assertIn("hook_cli.py", pre[1])

            post = cmds(updated, "PostToolUse")
            self.assertIn("skillrouter-hint", post[0])
            self.assertIn("hook_cli.py", post[1])

            stop = cmds(updated, "Stop")
            self.assertIn("activity-relay.cjs", stop[0])
            self.assertIn("skillrouter-hint", stop[1])
            self.assertIn("hook_cli.py", stop[2])

            # Idempotent reinstall preserves exact same indices
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(out)["changed"])
            self.assertEqual(cmds(json.loads(hooks_file.read_text(encoding="utf-8")), "UserPromptSubmit"), ups)

            # Rollback restores byte-exact original hooks.json
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "codex", "--profile", str(profile), "--apply"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["note"], "exact_backup_restored")
            self.assertEqual(hooks_file.read_bytes(), orig_bytes)


if __name__ == "__main__":
    unittest.main()
