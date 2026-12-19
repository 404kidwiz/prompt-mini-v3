# Installing Prompt Mini v3.1.3 Execution Guard

`install_v3.py` **requires an explicit `--profile <DIR>`** and runs in **dry-run preview mode by default** unless you pass `--apply`. It never modifies global directories unless you explicitly point `--profile` at them.

## Verify the download

Download [the installer ZIP](https://github.com/404kidwiz/prompt-mini-v3/releases/download/v3.1.3/prompt-mini-3.1.3-local.zip) and [its SHA-256 file](https://github.com/404kidwiz/prompt-mini-v3/releases/download/v3.1.3/prompt-mini-3.1.3-local.zip.sha256) into the same directory. From that directory, run the following commands. Stop if either checksum check fails.

```sh
shasum -a 256 -c prompt-mini-3.1.3-local.zip.sha256 &&
  unzip prompt-mini-3.1.3-local.zip &&
  cd prompt-mini-3.1.3-local &&
  shasum -a 256 -c SHA256SUMS
```

Run the installer from the extracted directory or the repository root using Python 3.10 or later. For upgrades, use the same target, profile and skill options as the original installation. Preview the proposed writes first. The installer preserves an existing `backup.json`. The rollback command restores the initial configuration, so keep the previous release if you need to reinstall its code.

### Decoder requirements

Use Python 3.14+ with `compression.zstd` for current Blender scenes. The base installer still runs on Python 3.10+. On Python 3.10–3.13, install `backports.zstd` in the hook interpreter to check Zstandard scenes. WOFF2 requires `Brotli>=1.2` with bounded streaming support. Raw and gzip scenes, TTF, OTF, WOFF, ZIP, TAR, TGZ and TAR.GZ require only the standard library.

The installer does not download packages. Choose a trusted interpreter with the needed codecs using `--python` for configured hosts. For the portable bundle check the interpreter used by its host. If a required decoder is missing, the verifier reports the affected asset. All other guards remain active. [Supported formats and size limits](README.md#binary-assets).

## Host Support Matrix

| Host | Target | Notes |
| --- | --- | --- |
| **Codex (`0.178.0`)** | `--target codex` | `plugin_hooks` is `removed / false` in Codex `0.178.0` and untrusted project-local `.codex/hooks.json` is disabled. Install into a trusted `$CODEX_HOME` profile (`hooks.json`). Legacy `v1` `evaluate-prompt.py` entries are replaced while SkillRouter and all other hooks are preserved verbatim. Re-approve changed hook trust in Codex when prompted. |
| **Antigravity (`agy`)** | `--target antigravity` | Installs into `<profile>/prompt-mini-v3/` and merges only the top-level `"prompt-mini-v3"` key into `<profile>/hooks.json`, preserving `"skillrouter"` and other hook groups. Uses narrowed `PostToolUse` matcher (`edit_file\|write_file\|write_to_file\|replace_file_content\|multi_replace_file_content\|run_command`). |
| **Claude Code** | `--target claude` | Installs into `<profile>/plugins/prompt-mini-v3/` and updates only `"hooks"` in `<profile>/settings.json`, preserving all unrelated settings and hooks (such as SkillRouter). |
| **Cursor** | `--target cursor` | Installs into `<profile>/prompt-mini-v3/` and updates `<profile>/hooks.json` in-place (preserving `version: 1` and SkillRouter, replacing legacy `prompt-mini/hook.py`, `loop_limit: 2` on `stop`). |
| **Gemini CLI** | `--target gemini` | Installs into `<profile>/prompt-mini-v3/` and updates only `"hooks"` in `<profile>/settings.json` with millisecond timeouts (`5000`/`10000`/`30000`), replacing legacy `prompt-mini/hook.py` and preserving SkillRouter + `codebase-memory-mcp`. |
| **OpenCode** | `--target opencode` | Installs into `<profile>/prompt-mini-v3/` and writes ESM plugin `<profile>/plugins/prompt-mini-v3.js` (leaves `opencode.json` untouched; fail-open except explicit `PreToolUse` deny). |
| **Hermes** | `--target hermes` | Installs into `<profile>/prompt-mini-v3/` and applies a surgical line-preserving YAML update to `hooks.{pre_llm_call,pre_tool_call}` inside `<profile>/config.yaml` (never touches `shell-hooks-allowlist.json`). Approve both new hooks once interactively in foreground `hermes chat`. |
| **Agent Plugins 1.1 Hosts** | `--target ap11` | Stages portable `plugin.json`, `hooks.json` (`https://agent-plugins.org/schemas/1.1.0/hooks.schema.json`), `core/`, and `skills/prompt-mini-v3/SKILL.md` into `<profile>/prompt-mini-v3/` with `SHA256SUMS`. |
| **Public Directories (No Hooks)** | Manual copy | Copy `skills/prompt-mini-v3/SKILL.md` only (complies with directory rules restricting lifecycle hooks). |

## Commands

Preview (dry-run, no writes):

```sh
python3 -B install_v3.py install --target codex --profile /path/to/profile
```

Apply installation:

```sh
python3 -B install_v3.py install --target codex --profile /path/to/profile --apply
```

Emergency disable / re-enable (touches `.disabled` marker only — never edits `hooks.json` trust):

```sh
python3 -B install_v3.py disable --target codex --profile /path/to/profile --apply
python3 -B install_v3.py enable  --target codex --profile /path/to/profile --apply
```

Status and exact rollback / uninstall:

```sh
python3 -B install_v3.py status   --target codex --profile /path/to/profile
python3 -B install_v3.py rollback --target codex --profile /path/to/profile --apply
```

For Antigravity workspace hooks, pass `--target antigravity --profile /path/to/project/.agents`.
