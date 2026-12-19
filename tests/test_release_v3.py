#!/usr/bin/env python3
"""Unit, schema, live-Path, matcher, and installer lifecycle tests for release-v3/."""
from __future__ import annotations

import base64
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
        self.assertEqual(plugin["version"], "3.1.3")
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

    def test_forbidden_target_at_end_of_sentence(self):
        # Some installed adapters pass the untrimmed classifier result to the engine.
        cls = gate.classify_prompt("Never execute sample.sh.")
        target = cls["no_exec_targets"][0]
        self.assertTrue(ve.is_forbidden_execution("./sample.sh", target))
        self.assertTrue(ve.is_forbidden_execution("sh sample.sh", target))
        self.assertTrue(ve.is_forbidden_execution("./sample.sh.", "sample.sh."))
        self.assertFalse(ve.is_forbidden_execution("cat sample.sh", target))
        self.assertFalse(ve.is_forbidden_execution("sh other.sh", target))
        with tempfile.TemporaryDirectory() as tmp:
            traces = [{"commands": [{"command": "sh sample.sh"}]}]
            findings = ve.verify_turn(Path(tmp), cls, {}, traces, "")
            self.assertIn("PROHIBITION VIOLATION", str(findings))


class TestMediaVerification(unittest.TestCase):
    # Self-contained one-pixel GIF and PNG. No system codecs or network required.
    gif = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==")
    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")

    jpeg = base64.b64decode(
        "/9j/4AAQSkZJRgABAgAAAQABAAD//gAQTGF2YzYyLjI4LjEwMQD/2wBDAAgEBAQEBAUFBQUFBQYG"
        "BgYGBgYGBgYGBgYHBwcICAgHBwcGBgcHCAgICAkJCQgICAgJCQoKCgwMCwsODg4RERT/xABLAAEB"
        "AAAAAAAAAAAAAAAAAAAACAEBAAAAAAAAAAAAAAAAAAAAABABAAAAAAAAAAAAAAAAAAAAABEBAAAA"
        "AAAAAAAAAAAAAAAAAP/AABEIAAgACAMBIgACEQADEQD/2gAMAwEAAhEDEQA/AJ/AB//Z"
    )

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ws = Path(temp.name)

    def check(self, name, data):
        (self.ws / name).write_bytes(data)
        return ve.check_static_file(self.ws, name)

    def test_media_is_still_tracked_and_text_reader_stays_strict(self):
        self.assertIsNone(self.check("frame.PnG", self.png))
        self.assertIsNone(self.check("photo.JPG", self.jpeg))
        # Oversized ICC/EXIF-like segments must not require reading the payload.
        metadata = (b"\xff\xe2\xff\xff" + bytes(65533)) * 17
        self.assertIsNone(self.check("large.jpeg", self.jpeg[:2] + metadata + self.jpeg[2:]))
        self.assertIsNotNone(self.check("cut.jpg", self.jpeg[:-1]))
        self.assertIsNone(self.check("one.gif", self.gif))
        with self.assertRaises(ValueError):
            ve.safe_read_text(self.ws, "frame.PnG")
        snap = ve.snapshot_workspace(self.ws)
        self.assertIsNone(self.check("one.gif", self.gif.replace(b"89a", b"87a")))
        self.assertEqual(ve.diff_workspace(self.ws, snap)["modified"], ["one.gif"])
        for lock in ("read_only", "no_tools"):
            errors = ve.verify_turn(self.ws, {lock: True}, snap, [], "")
            self.assertTrue(any("VIOLATION" in e for e in errors), errors)

    def test_large_container_checks_sizes_and_hashes_tail(self):
        def box(kind, body):
            return (len(body) + 8).to_bytes(4, "big") + kind + body
        # Container framing fixture, not a playable movie.
        movie = (box(b"ftyp", b"isom\0\0\0\0isommp42") +
                 box(b"moov", box(b"mvhd", bytes(100)) + box(b"trak", bytes(16))) +
                 box(b"mdat", bytes(ve.LIMIT + 1)))
        self.assertIsNone(self.check("clip.MP4", movie))
        snap = ve.snapshot_workspace(self.ws)
        self.assertIsNone(self.check("clip.MP4", movie[:-1] + b"x"))
        self.assertEqual(ve.diff_workspace(self.ws, snap)["modified"], ["clip.MP4"])
        self.assertIsNotNone(self.check("clip.MP4", movie[:-1]))
        self.assertIsNotNone(self.check("clip.MP4", movie[:24]))

    def test_disguised_truncated_and_unknown_files_are_not_exempt(self):
        for name, data in [("bad.png", self.png[:-2]), ("bad.gif", self.gif[:-1]),
                           ("bad.jpg", b"\xff\xd8\xff\xe0" + bytes(100) + b"\xff\xd9"),
                           ("bad.mp4", b"print('hi')"), ("bad.jpeg", self.png),
                           ("bad.webp", b"RIFF" + bytes(4) + b"WEBP"),
                           ("empty.mov", b""), ("bad.webm", b"\x1aE\xdf\xa3"),
                           ("bad.png.json", self.png), ("bad.bin", self.gif),
                           ("bad.txt", bytes(1)), ("bad.txt", b"\xff"),
                           ("big.html", b"x" * (ve.LIMIT + 1))]:
            with self.subTest(name=name):
                self.assertIsNotNone(self.check(name, data))
        self.assertIsNone(self.check("limit.txt", b"a" * ve.LIMIT))
        self.assertIsNone(ve.check_static_file(self.ws, "deleted.png"))

    def test_paths_and_nonregular_files(self):
        (self.ws / "pic.png").write_bytes(self.png)
        (self.ws / "leaf.png").symlink_to(self.ws / "pic.png")
        (self.ws / "sub").symlink_to(self.ws, target_is_directory=True)
        os.mkfifo(self.ws / "pipe.jpg")
        for name in ["leaf.png", "sub/pic.png", "../" + self.ws.name + "/pic.png",
                     str(self.ws / "pic.png"), "pipe.jpg"]:
            with self.subTest(name=name):
                self.assertIn("UNSAFE", ve.check_static_file(self.ws, name) or "")

    def test_hook_reports_invalid_files_alongside_media(self):
        cli = CORE_DIR / "hook_cli.py"
        with tempfile.TemporaryDirectory() as tmp:
            def event(action, **fields):
                rc, out, err = run_cli(cli, ["--host", "codex", action],
                                      {"session_id": "media", "cwd": str(self.ws), **fields},
                                      env={"TMPDIR": tmp})
                self.assertEqual(rc, 0, err)
                return json.loads(out) if out else {}
            event("user-prompt-submit", prompt="Build a new site.")
            (self.ws / "image.png").write_bytes(self.png)
            post = dict(tool_name="Write", tool_input={"file_path": "image.png"})
            self.assertEqual(event("post-tool-use", **post), {})
            self.assertEqual(event("stop"), {})
            (self.ws / "image.png").write_bytes(b"fake")
            self.assertIn("image.png", str(event("post-tool-use", **post)))
            (self.ws / "photo.gif").write_bytes(self.gif)
            (self.ws / "data.json").write_text('{"a":1,"a":2}')
            result = event("stop")
            self.assertEqual(result["decision"], "block")
            self.assertIn("image.png", result["reason"])
            self.assertIn("Duplicate JSON key", result["reason"])
            self.assertNotIn("photo.gif", result["reason"])


class TestReleaseV3Installer(unittest.TestCase):
    def test_asset_helper_on_every_target_and_symlink_refusal(self):
        for target in ("codex", "claude", "antigravity", "cursor", "opencode", "gemini", "hermes", "ap11"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                profile = Path(tmp) / "agent"
                root = profile / "plugins" if target in ("codex", "claude") else profile
                helper = root / "prompt-mini-v3/core/binary_assets.py"
                helper.parent.mkdir(parents=True)
                helper.symlink_to(CORE_DIR / "binary_assets.py")
                args = ["install", "--target", target, "--profile", str(profile), "--apply"]
                rc, _, _ = run_cli(INSTALLER, args)
                self.assertNotEqual(rc, 0)
                self.assertTrue(helper.is_symlink())
                helper.unlink()
                rc, _, err = run_cli(INSTALLER, args)
                self.assertEqual(rc, 0, err)
                self.assertEqual(helper.read_bytes(), (CORE_DIR / helper.name).read_bytes())

    def test_hermes_status_with_quoted_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "Studio team's profile"
            opts = ["--target", "hermes", "--profile", str(profile)]
            rc, _, err = run_cli(INSTALLER, ["install", *opts, "--apply"])
            self.assertEqual(rc, 0, err)
            rc, out, err = run_cli(INSTALLER, ["status", *opts])
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["hooks_registered"])
            config = profile / "config.yaml"
            config.write_text(config.read_text().replace("pre-tool-use", "missing-hook"))
            rc, out, err = run_cli(INSTALLER, ["status", *opts])
            self.assertEqual(rc, 0, err)
            self.assertFalse(json.loads(out)["hooks_registered"])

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

    def test_cursor_gemini_hermes_wire_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            (ws / "notes.md").write_text("# Original\n", encoding="utf-8")
            (ws / "bad.py").write_text("def broken(:\n", encoding="utf-8")
            env = {"TMPDIR": tmp}
            cli = CORE_DIR / "hook_cli.py"

            # Cursor
            rc, out, _ = run_cli(cli, ["--host", "cursor", "user-prompt-submit"], {
                "conversation_id": "cur-rt", "workspace_roots": [str(ws)], "prompt": "What is 2+2?",
            }, env=env)
            self.assertEqual((rc, json.loads(out)), (0, {"continue": True}))

            rc, out, _ = run_cli(cli, ["--host", "cursor", "user-prompt-submit"], {
                "conversation_id": "cur-ro", "workspace_roots": [str(ws)],
                "prompt": "Read-only audit of notes.md. Do not modify files. Never execute danger.sh.",
            }, env=env)
            self.assertEqual(rc, 0)
            cur_u = json.loads(out)
            self.assertTrue(cur_u["continue"])
            self.assertIn("Read-Only", cur_u["additional_context"])

            rc, out, _ = run_cli(cli, ["--host", "cursor", "pre-tool-use"], {
                "conversation_id": "cur-ro", "workspace_roots": [str(ws)], "command": "./danger.sh",
            }, env=env)
            self.assertEqual(rc, 0)
            cur_deny = json.loads(out)
            self.assertEqual(cur_deny["permission"], "deny")
            self.assertIn("danger.sh", cur_deny["agent_message"])
            self.assertEqual(cur_deny["user_message"], cur_deny["agent_message"])

            rc, out, _ = run_cli(cli, ["--host", "cursor", "post-tool-use"], {
                "conversation_id": "cur-ro", "workspace_roots": [str(ws)],
                "tool_name": "Write", "tool_input": {"filePath": str(ws / "bad.py")},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertIn("STATIC CHECK FAILED (bad.py)", json.loads(out)["additional_context"])

            (ws / "notes.md").write_text("# Altered\n", encoding="utf-8")
            rc, out, _ = run_cli(cli, ["--host", "cursor", "stop"], {
                "conversation_id": "cur-ro", "workspace_roots": [str(ws)],
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertIn("notes.md", json.loads(out)["followup_message"])
            (ws / "notes.md").write_text("# Original\n", encoding="utf-8")

            # Disabled cursor user-prompt-submit must still emit {"continue": true}
            rc, out, _ = run_cli(cli, ["--host", "cursor", "user-prompt-submit"], {
                "conversation_id": "cur-d", "workspace_roots": [str(ws)], "prompt": "No tools.",
            }, env={"TMPDIR": tmp, "PROMPT_MINI_V3_DISABLED": "1"})
            self.assertEqual((rc, json.loads(out)), (0, {"continue": True}))

            # Gemini CLI
            rc, out, _ = run_cli(cli, ["--host", "gemini", "user-prompt-submit"], {
                "session_id": "gem-ro", "cwd": str(ws),
                "prompt": "Read-only audit of notes.md. Do not modify files.",
            }, env=env)
            self.assertEqual(rc, 0)
            gem_u = json.loads(out)["hookSpecificOutput"]
            self.assertEqual(gem_u["hookEventName"], "BeforeAgent")
            self.assertIn("Read-Only", gem_u["additionalContext"])

            rc, out, _ = run_cli(cli, ["--host", "gemini", "pre-tool-use"], {
                "session_id": "gem-ro", "cwd": str(ws),
                "tool_name": "replace", "tool_input": {"target_file": str(ws / "notes.md")},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "deny")

            rc, out, _ = run_cli(cli, ["--host", "gemini", "post-tool-use"], {
                "session_id": "gem-ro", "cwd": str(ws),
                "tool_name": "write_file", "tool_input": {"absolute_path": str(ws / "bad.py")},
            }, env=env)
            self.assertEqual(rc, 0)
            gem_p = json.loads(out)["hookSpecificOutput"]
            self.assertEqual(gem_p["hookEventName"], "AfterTool")
            self.assertIn("STATIC CHECK FAILED (bad.py)", gem_p["additionalContext"])

            (ws / "notes.md").write_text("# Altered\n", encoding="utf-8")
            rc, out, _ = run_cli(cli, ["--host", "gemini", "stop"], {
                "session_id": "gem-ro", "cwd": str(ws),
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "deny")
            (ws / "notes.md").write_text("# Original\n", encoding="utf-8")

            # Hermes (always emits valid JSON on user-prompt-submit and pre-tool-use)
            rc, out, _ = run_cli(cli, ["--host", "hermes", "user-prompt-submit"], {
                "session_id": "hm-rt", "cwd": str(ws),
                "extra": {"user_message": [{"type": "text", "text": "What is 2+2?"}]},
            }, env=env)
            self.assertEqual((rc, json.loads(out)), (0, {}))

            rc, out, _ = run_cli(cli, ["--host", "hermes", "user-prompt-submit"], {
                "session_id": "hm-ro", "cwd": str(ws),
                "extra": {"user_message": [{"type": "text", "text": "Read-only audit of notes.md. Do not modify files."}]},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertIn("Read-Only", json.loads(out)["context"])

            # Replace-mode patch with direct path
            rc, out, _ = run_cli(cli, ["--host", "hermes", "pre-tool-use"], {
                "session_id": "hm-ro", "cwd": str(ws),
                "tool_name": "patch", "tool_input": {"path": str(ws / "notes.md"), "old_string": "a", "new_string": "b"},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "block")

            # V4A patch text
            rc, out, _ = run_cli(cli, ["--host", "hermes", "pre-tool-use"], {
                "session_id": "hm-ro", "cwd": str(ws),
                "tool_name": "patch", "tool_input": {"patch": "*** Begin Patch\n*** Update File: notes.md\n*** End Patch"},
            }, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "block")

            # Allowed read_file returns {}
            rc, out, _ = run_cli(cli, ["--host", "hermes", "pre-tool-use"], {
                "session_id": "hm-ro", "cwd": str(ws),
                "tool_name": "read_file", "tool_input": {"path": str(ws / "notes.md")},
            }, env=env)
            self.assertEqual((rc, json.loads(out)), (0, {}))

            # Disabled Hermes still emits valid JSON {}
            for act in ("user-prompt-submit", "pre-tool-use"):
                rc, out, _ = run_cli(cli, ["--host", "hermes", act], {
                    "session_id": "hm-d", "cwd": str(ws), "extra": {"user_message": "No tools."},
                }, env={"TMPDIR": tmp, "PROMPT_MINI_V3_DISABLED": "1"})
                self.assertEqual((rc, json.loads(out)), (0, {}))

    def test_multi_host_install_status_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Claude Code
            cl = root / "claude"
            cl.mkdir()
            cl_cfg = cl / "settings.json"
            cl_orig = {
                "model": "claude-opus-5-5",
                "enabledPlugins": {"prompt-mini@nidhinjs-marketplace": False},
                "hooks": {
                    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "'/sr/skillrouter-hint' claude", "timeout": 5}]}],
                    "PreToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "'/sr/skillrouter-hint' claude gate", "timeout": 5}]}],
                    "PostToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "'/sr/skillrouter-hint' claude tool", "timeout": 5}]}],
                    "Stop": [{"hooks": [{"type": "command", "command": "'/sr/skillrouter-hint' claude stop", "timeout": 5}]}],
                },
            }
            cl_bytes = (json.dumps(cl_orig, indent=2) + "\n").encode("utf-8")
            cl_cfg.write_bytes(cl_bytes)

            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "claude", "--profile", str(cl), "--no-skill"])
            self.assertEqual(rc, 0)
            self.assertEqual(cl_cfg.read_bytes(), cl_bytes)
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "claude", "--profile", str(cl), "--no-skill", "--apply"])
            self.assertEqual(rc, 0)
            cl_new = json.loads(cl_cfg.read_text(encoding="utf-8"))
            self.assertEqual(cl_new["model"], "claude-opus-5-5")
            self.assertEqual(cl_new["enabledPlugins"], cl_orig["enabledPlugins"])
            self.assertTrue(any("skillrouter-hint" in g["hooks"][0]["command"] for g in cl_new["hooks"]["UserPromptSubmit"]))
            self.assertTrue(any("hook_cli.py --host claude user-prompt-submit" in g["hooks"][0]["command"] for g in cl_new["hooks"]["UserPromptSubmit"]))
            rc, st, _ = run_cli(INSTALLER, ["status", "--target", "claude", "--profile", str(cl)])
            self.assertEqual((rc, json.loads(st)["hooks_registered"]), (0, True))
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "claude", "--profile", str(cl), "--no-skill", "--apply"])
            self.assertFalse(json.loads(out)["changed"])
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "claude", "--profile", str(cl), "--apply"])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "exact_backup_restored"))
            self.assertEqual(cl_cfg.read_bytes(), cl_bytes)

            # 2. Cursor (flat schema, replaces v1 in-place, preserves version: 1 + skillrouter-hint)
            cu = root / "cursor"
            cu.mkdir()
            cu_cfg = cu / "hooks.json"
            cu_orig = {
                "version": 1,
                "hooks": {
                    "beforeSubmitPrompt": [
                        {"command": "'/sr/skillrouter-hint' cursor"},
                        {"command": "/opt/homebrew/bin/python3 /old/.local/share/prompt-mini/hook.py cursor", "timeout": 5},
                    ],
                    "preToolUse": [{"command": "'/sr/skillrouter-hint' cursor gate", "matcher": "Shell", "timeout": 5}],
                    "postToolUse": [{"command": "'/sr/skillrouter-hint' cursor tool", "matcher": "Shell", "timeout": 5}],
                    "stop": [{"command": "'/sr/skillrouter-hint' cursor stop", "timeout": 5, "loop_limit": 1}],
                },
            }
            cu_bytes = (json.dumps(cu_orig, indent=2) + "\n").encode("utf-8")
            cu_cfg.write_bytes(cu_bytes)
            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "cursor", "--profile", str(cu), "--no-skill", "--apply"])
            self.assertEqual(rc, 0)
            cu_new = json.loads(cu_cfg.read_text(encoding="utf-8"))
            self.assertEqual(cu_new["version"], 1)
            bsp = [e["command"] for e in cu_new["hooks"]["beforeSubmitPrompt"]]
            self.assertIn("skillrouter-hint", bsp[0])
            self.assertIn("hook_cli.py", bsp[1])
            self.assertFalse(any("prompt-mini/hook.py" in c for c in bsp))
            self.assertEqual(cu_new["hooks"]["stop"][-1]["loop_limit"], 2)
            rc, st, _ = run_cli(INSTALLER, ["status", "--target", "cursor", "--profile", str(cu)])
            self.assertEqual((rc, json.loads(st)["hooks_registered"]), (0, True))
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "cursor", "--profile", str(cu), "--apply"])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "exact_backup_restored"))
            self.assertEqual(cu_cfg.read_bytes(), cu_bytes)

            # 3. Gemini CLI (ms timeouts, replaces v1, preserves mcpServers & codebase-memory-mcp)
            gm = root / "gemini"
            gm.mkdir()
            gm_cfg = gm / "settings.json"
            gm_orig = {
                "mcpServers": {"skillrouter": {"command": "node"}},
                "hooks": {
                    "BeforeAgent": [
                        {"hooks": [{"type": "command", "command": "'/sr/skillrouter-hint' gemini", "timeout": 5000}]},
                        {"hooks": [{"type": "command", "command": "/opt/homebrew/bin/python3 /old/.local/share/prompt-mini/hook.py gemini", "timeout": 5000}]},
                    ],
                    "AfterTool": [{"matcher": "read_file", "hooks": [{"type": "command", "command": "cbm", "timeout": 5000}]}],
                },
            }
            gm_bytes = (json.dumps(gm_orig, indent=2) + "\n").encode("utf-8")
            gm_cfg.write_bytes(gm_bytes)
            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "gemini", "--profile", str(gm), "--no-skill", "--apply"])
            self.assertEqual(rc, 0)
            gm_new = json.loads(gm_cfg.read_text(encoding="utf-8"))
            self.assertEqual(gm_new["mcpServers"], gm_orig["mcpServers"])
            ba = gm_new["hooks"]["BeforeAgent"]
            self.assertIn("skillrouter-hint", ba[0]["hooks"][0]["command"])
            self.assertIn("hook_cli.py", ba[1]["hooks"][0]["command"])
            self.assertEqual(ba[1]["hooks"][0]["timeout"], 5000)
            self.assertEqual(gm_new["hooks"]["AfterTool"][-1]["hooks"][0]["timeout"], 10000)
            self.assertEqual(gm_new["hooks"]["AfterAgent"][-1]["hooks"][0]["timeout"], 30000)
            self.assertFalse(any("prompt-mini/hook.py" in g["hooks"][0]["command"] for g in ba))
            rc, st, _ = run_cli(INSTALLER, ["status", "--target", "gemini", "--profile", str(gm)])
            self.assertEqual((rc, json.loads(st)["hooks_registered"]), (0, True))
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "gemini", "--profile", str(gm), "--apply"])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "exact_backup_restored"))
            self.assertEqual(gm_cfg.read_bytes(), gm_bytes)

            # 4. OpenCode plugin (leaves opencode.json untouched)
            oc = root / "opencode"
            oc.mkdir()
            oc_json = oc / "opencode.json"
            oc_json_bytes = b'{"theme": "dark"}\n'
            oc_json.write_bytes(oc_json_bytes)
            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "opencode", "--profile", str(oc), "--no-skill", "--apply"])
            self.assertEqual(rc, 0)
            plugin_js = oc / "plugins" / "prompt-mini-v3.js"
            self.assertTrue(plugin_js.is_file())
            self.assertEqual(oc_json.read_bytes(), oc_json_bytes)
            chk = subprocess.run(["node", "--check", str(plugin_js)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)
            rc, st, _ = run_cli(INSTALLER, ["status", "--target", "opencode", "--profile", str(oc)])
            self.assertEqual((rc, json.loads(st)["hooks_registered"]), (0, True))
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "opencode", "--profile", str(oc), "--apply"])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "exact_backup_restored"))
            self.assertFalse(plugin_js.exists())
            self.assertEqual(oc_json.read_bytes(), oc_json_bytes)

            # 5. Hermes (surgical YAML edit, NEVER touches shell-hooks-allowlist.json)
            hm = root / "hermes"
            hm.mkdir()
            allowlist = hm / "shell-hooks-allowlist.json"
            allow_bytes = b'{"approved": ["sentinel"]}\n'
            allowlist.write_bytes(allow_bytes)
            hm_cfg = hm / "config.yaml"
            hm_orig = (
                "bot_peers:\n"
                "  vps:\n"
                "    url: http://127.0.0.1:18640\n"
                "hooks:\n"
                "  pre_llm_call:\n"
                "    - command: '''/sr/skillrouter-hint'' hermes'\n"
                "      timeout: 5\n"
                "    - command: /opt/homebrew/bin/python3 /old/.local/share/prompt-mini/hook.py hermes\n"
                "      timeout: 5\n"
                "  pre_tool_call:\n"
                "    - matcher: ^(?:terminal|write_file)$\n"
                "      command: '''/sr/skillrouter-hint'' hermes gate'\n"
                "      timeout: 5\n"
                "  post_llm_call:\n"
                "    - command: '''/sr/skillrouter-hint'' hermes decision'\n"
                "      timeout: 5\n"
                "telemetry:\n"
                "  enabled: false\n"
            ).encode("utf-8")
            hm_cfg.write_bytes(hm_orig)
            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "hermes", "--profile", str(hm), "--no-skill"])
            self.assertEqual(rc, 0)
            self.assertEqual(hm_cfg.read_bytes(), hm_orig)
            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "hermes", "--profile", str(hm), "--no-skill", "--apply"])
            self.assertEqual(rc, 0)
            hm_text = hm_cfg.read_text(encoding="utf-8")
            self.assertNotIn("prompt-mini/hook.py", hm_text)
            self.assertIn("skillrouter-hint'' hermes", hm_text)
            self.assertIn("skillrouter-hint'' hermes gate", hm_text)
            self.assertIn("skillrouter-hint'' hermes decision", hm_text)
            self.assertIn("hook_cli.py --host hermes user-prompt-submit", hm_text)
            self.assertIn("hook_cli.py --host hermes pre-tool-use", hm_text)
            self.assertIn("bot_peers:\n  vps:", hm_text)
            self.assertIn("telemetry:\n  enabled: false\n", hm_text)
            self.assertEqual(allowlist.read_bytes(), allow_bytes)
            rc, st, _ = run_cli(INSTALLER, ["status", "--target", "hermes", "--profile", str(hm)])
            self.assertEqual((rc, json.loads(st)["hooks_registered"]), (0, True))
            rc, out, _ = run_cli(INSTALLER, ["install", "--target", "hermes", "--profile", str(hm), "--no-skill", "--apply"])
            self.assertFalse(json.loads(out)["changed"])

            # Surgical uninstall after concurrent edit keeps unrelated lines
            hm_cfg.write_text(hm_text + "# concurrent edit\n", encoding="utf-8")
            rc, out, _ = run_cli(INSTALLER, ["uninstall", "--target", "hermes", "--profile", str(hm), "--apply"])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "surgical_remove_preserved_concurrent_edits"))
            hm_after = hm_cfg.read_text(encoding="utf-8")
            self.assertNotIn("prompt-mini-v3/core/hook_cli.py", hm_after)
            self.assertIn("skillrouter-hint'' hermes gate", hm_after)
            self.assertIn("# concurrent edit\n", hm_after)
            self.assertEqual(allowlist.read_bytes(), allow_bytes)

            # Reinstall onto YAML with no hooks: block and exact rollback
            hm_min = root / "hermes_min"
            hm_min.mkdir()
            (hm_min / "config.yaml").write_text("model: test\n", encoding="utf-8")
            rc, _, _ = run_cli(INSTALLER, ["install", "--target", "hermes", "--profile", str(hm_min), "--no-skill", "--apply"])
            self.assertEqual(rc, 0)
            self.assertIn("hooks:\n  pre_llm_call:", (hm_min / "config.yaml").read_text(encoding="utf-8"))
            rc, out, _ = run_cli(INSTALLER, ["rollback", "--target", "hermes", "--profile", str(hm_min), "--apply"])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "exact_backup_restored"))
            self.assertEqual((hm_min / "config.yaml").read_text(encoding="utf-8"), "model: test\n")


if __name__ == "__main__":
    unittest.main()
