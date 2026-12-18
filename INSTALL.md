# Installing Prompt Mini v3.1 Execution Guard

`install_v3.py` **requires an explicit `--profile <DIR>`** and runs in **dry-run preview mode by default** unless you pass `--apply`. It never modifies global directories unless you explicitly point `--profile` at them.

## Host Support Matrix

| Host | Target | Notes |
| --- | --- | --- |
| **Codex (`0.178.0`)** | `--target codex` | `plugin_hooks` is `removed / false` in Codex `0.178.0` and untrusted project-local `.codex/hooks.json` is disabled. Install into a trusted `$CODEX_HOME` profile (`hooks.json`). Legacy `v1` `evaluate-prompt.py` entries are replaced while SkillRouter and all other hooks are preserved verbatim. Re-approve changed hook trust in Codex when prompted. |
| **Antigravity (`agy`)** | `--target antigravity` | Installs into `<profile>/prompt-mini-v3/` and merges only the top-level `"prompt-mini-v3"` key into `<profile>/hooks.json`, preserving `"skillrouter"` and other hook groups. Uses narrowed `PostToolUse` matcher (`edit_file\|write_file\|write_to_file\|replace_file_content\|multi_replace_file_content\|run_command`). |
| **Agent Plugins 1.1 Hosts** | `--target ap11` | Stages portable `plugin.json`, `hooks.json` (`https://agent-plugins.org/schemas/1.1.0/hooks.schema.json`), `core/`, and `skills/prompt-mini-v3/SKILL.md` into `<profile>/prompt-mini-v3/` with `SHA256SUMS`. |
| **Public Directories (No Hooks)** | Manual copy | Copy `skills/prompt-mini-v3/SKILL.md` only (complies with directory rules restricting lifecycle hooks). |

## Commands

Preview (dry-run, no writes):

```sh
python3 -B release-v3/install_v3.py install --target codex --profile /path/to/profile
```

Apply installation:

```sh
python3 -B release-v3/install_v3.py install --target codex --profile /path/to/profile --apply
```

Emergency disable / re-enable (touches `.disabled` marker only — never edits `hooks.json` trust):

```sh
python3 -B release-v3/install_v3.py disable --target codex --profile /path/to/profile --apply
python3 -B release-v3/install_v3.py enable  --target codex --profile /path/to/profile --apply
```

Status and exact rollback / uninstall:

```sh
python3 -B release-v3/install_v3.py status   --target codex --profile /path/to/profile
python3 -B release-v3/install_v3.py rollback --target codex --profile /path/to/profile --apply
```

For Antigravity workspace hooks, pass `--target antigravity --profile /path/to/project/.agents`.
