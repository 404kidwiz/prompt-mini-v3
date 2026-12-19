![Prompt Mini v3.1 — Execution Guard](assets/hero-banner.png)

# Prompt Mini v3.1 — Execution Guard

**v3.1.3** · **MIT License** · **Agent Plugins 1.1** · **Python 3.10+** · **Optional compressed-format decoders**

[Download v3.1.3](https://github.com/404kidwiz/prompt-mini-v3/releases/tag/v3.1.3) · [Install or upgrade](INSTALL.md)

Prompt Mini checks coding-agent work against your instructions. It enforces read-only and tool restrictions, checks edited files and reports issues through the hooks each host supports.

**New in v3.1.3** — Prompt Mini now checks Blender scenes, fonts and archives through its workspace file guard. The verifier keeps full-file hashing, execution restrictions and the existing text and media checks. [See format requirements](#binary-assets).

---

## Why v3.1 Exists (What Failed Before)

Across blind evaluations of Turn-0 prompt-rewriting strategies against a bare frontier coding agent (`eval/`, `E01`–`E11`, `N = 22` runs/arm, `gpt-6.3-astra` medium):

| Arm | Turn-1 Pass | Token Delta vs Bare Base |
| --- | ---: | ---: |
| **Bare Base (`A_base`)** | **`20/22` (`90.91%`)** | baseline |
| Forge (`F_forge`, rewrite first) | `20/22` (`90.91%`) | `+66.52%` (`p = 0.0043`) |
| Enhance (`E_enhance`, internal brief) | `19/22` (`86.36%`) | `+42.87%` (`p = 0.0043`) |
| Legacy v1 (`B_v1`, Turn-0 coaching prose) | `18/22` (`81.82%`) | higher |
| Adaptive Gate v2 (`X_adaptive_gate_v2`) | `17/22` (`77.27%`) | won blinded craft (`125` vs `95`, `p = 0.0129`) |

Adding coaching prose or rewriting prompts before execution added latency and tokens without beating the bare base agent on Turn-1 correctness. Moving verification **out of Turn-0 prose and into deterministic lifecycle hooks** produced the opposite result.

---

## Architecture & Hook Lifecycle

```mermaid
flowchart LR
    U["User Prompt"] --> G["Prompt Gate (core/gate.py)"]
    G -->|"routine"| Z["0 Bytes Emitted"]
    G -->|"no_tools / read_only / strict_format"| L["Short Deterministic Lock"]
    G -->|"workspace"| R["Factual Runtime Facts (test cmd, Chrome path)"]
    L --> P["PreToolUse Guard"]
    R --> P
    P -->|"deny violation"| D["Block Write / Forbidden Exec"]
    P -->|"allow"| T["Agent Tool Call"]
    T --> Q["PostToolUse Static Check"]
    Q -->|"py_compile / strict JSON / CSV / HTML"| F["Inject Defect Note"]
    F --> S["Stop Gate (max 2 retries)"]
```

### Static media checks

The verifier inspects the format of JPEG, PNG/APNG, GIF, WebP, AVIF, HEIC/HEIF, MP4/M4V, MOV, WebM, MKV and AVI files through the same workspace-relative, no-symlink regular-file reader. A recognized extension alone never grants a pass. Checks read bounded header, trailer or container metadata without launching a decoder or following external references. A pass identifies a format and does not certify playback, file integrity or safety for execution.

### Binary assets

The verifier opens a workspace-relative regular file without following symlinks. It reads the pinned file descriptor. It never starts Blender, installs fonts, executes members, extracts an archive or fetches linked resources. A suffix only selects a validator.

| Format | What is checked |
| --- | --- |
| Blender .blend | Legacy and Blender 5 headers, block lengths, GLOB, DNA1 and terminal ENDB. Raw, gzip and Zstandard streams are supported. Zstandard needs Python 3.14+ with compression.zstd or the optional backports.zstd package. The decoder window is limited to 8 MiB. |
| TTF, OTF, WOFF | Table ranges, required tables, outline family, head magic and table checksums. Native fonts also require a valid whole-file checksum. |
| WOFF2 | Bounded Brotli decompression, directory and transform sizes, required tables and head magic. Requires optional Brotli 1.2+. WOFF2 has no per-table CRC. |
| Classic ZIP | Central and local header agreement, member paths and types, stored or deflated streams, decoded sizes and CRCs. Encrypted, multipart, ZIP64 and unsupported extra records are rejected. |
| TAR, TGZ, TAR.GZ | USTAR headers, checksums, member sizes, padding, end blocks and gzip integrity where applicable. Only ordinary files, directories and limited PAX timestamp metadata are accepted. |

The file and expanded data limits are 512 MiB per asset. Fonts have a 32 MiB input limit and 64 MiB expansion limit. Archives allow up to 10,000 records with bounded names and metadata. Unsafe paths, duplicate names after case and Unicode normalization, links and special members fail verification. Nested files remain opaque. A structural pass is not a malware scan, proof of authorship or permission to run a file. Verify release checksums separately.

Missing required decoders and unsupported variants of recognized formats produce a finding. All other files, including SVG and unrecognized binary types, retain the 1 MiB, NUL-free UTF-8 text check. Workspace comparisons still hash every byte, including compressed data and bytes beyond the first MiB, for read-only and no-tools enforcement.

### Package Layout

| Path | Purpose |
| --- | --- |
| [`core/gate.py`](core/gate.py) | Unicode-safe deterministic classifier (`no_tools`, `read_only`, `strict_format`, `no_exec`, `routine`, `workspace`) and factual runtime discovery (test runner + Chrome path). Emits `""` on routine and plain coding turns. |
| [`core/binary_assets.py`](core/binary_assets.py) | Bounded structural validation for scenes, fonts and archives. |
| [`core/verifier_engine.py`](core/verifier_engine.py) | Safe static checks (`O_NOFOLLOW`, strict JSON duplicate-key + `parse_constant`, CSV rectangularity, `BalancedHTML`, `py_compile`), Chrome DOM smoke checks, auto-discovered test runner, and segment-safe `is_forbidden_execution()`. |
| [`core/hook_cli.py`](core/hook_cli.py) | Crash-safe cross-host CLI (`--host ap11\|codex\|claude\|antigravity\|cursor\|gemini\|hermes`). Handles Antigravity PascalCase `args["Path"]`, `READ_ONLY_TOOLS` allow-list, Codex/Hermes `apply_patch`/`patch` headers and replace-mode `path`, `filePath`/`target_file`/`absolute_path`/`workspace_roots`/`conversation_id`, multimodal Hermes `extra.user_message`, trailing punctuation stripping for `no_exec_targets`, valid silent JSON fallbacks (`{}` for Hermes, `{"continue": true}` for Cursor `beforeSubmitPrompt`), `.disabled` / `PROMPT_MINI_V3_DISABLED=1`, and `MAX_STOP_BLOCKS = 2`. |
| [`plugin.json`](plugin.json) + [`hooks.json`](hooks.json) | Portable **Agent Plugins 1.1** bundle (`additional_context`, `decision: "deny"\|"allow"`, `Stop` `decision: "continue"`). |
| [`manifests/antigravity-hooks.json`](manifests/antigravity-hooks.json) | Native Antigravity manifest with narrowed `PostToolUse` matcher (`edit_file\|write_file\|write_to_file\|replace_file_content\|multi_replace_file_content\|run_command`) and `PreInvocation` pending-note drain. |
| [`manifests/codex-hooks.json`](manifests/codex-hooks.json) | Native Codex manifest matching `Bash\|apply_patch` with `--host codex`. |
| [`skills/prompt-mini-v3/SKILL.md`](skills/prompt-mini-v3/SKILL.md) | Concise `122`-word opt-in manual skill. |
| [`install_v3.py`](install_v3.py) | Dry-run-by-default, reversible installer (`codex`, `antigravity`, `claude`, `cursor`, `gemini`, `opencode`, `hermes`, `ap11`) with in-place legacy v1 cleanup/disable, unrelated-hook preservation, symlink-chain refusal (`--skills-dir` / `--no-skill`), stable `python3` detection, surgical line-preserving YAML updates for Hermes, zero-touch `disable`/`enable`, and byte-exact `backup.json` rollback. |
| [`build_dist.py`](build_dist.py) | Deterministic local packager (`ZIP_STORED`, fixed timestamp, Unix perms, internal `SHA256SUMS`, atomic writes). |
| [`tests/test_release_v3.py`](tests/test_release_v3.py) | Unit, schema, Antigravity `args.Path`, Codex `apply_patch`, Cursor/Gemini/Hermes wire-format, multi-host install/status/rollback, disable-marker, and symlink-refusal lifecycle tests. |

---

## Benchmark Results (`eval_v2`)

Evaluated on an unseen 10-task suite (`H01`–`H10`, `N = 20` runs/arm, `gpt-6.3-astra` medium):

| Metric | Bare Base (`A_base`) | Legacy v1 (`B_v1`) | **Prompt Mini v3 (`X_v3_guard`)** |
| --- | ---: | ---: | ---: |
| **Turn-1 pass (hard tasks)** | `15/18` (`83.33%`) | lower than v3 | **`17/18` (`94.44%`)** (`+11.11 pp` / `+13.33%` rel) |
| **Overall Turn-1 / Final** | `17/20` Turn-1 | — | **`19/20` (`95.0%`) Turn-1 · `20/20` (`100%`) Final** |
| **Blinded craft score** (`98.0%` agreement) | `270` pts (`4` crit) | `268` pts (`2` crit) | **`300` pts (`0` crit) — `#1`** |
| **Total tokens vs base** | baseline | higher | **`84,253` (`-9.67%` fewer tokens)** |
| **Routine overhead (`H10`)** | baseline | Turn-0 prose tax | **`+0.16%`** (`0` bytes injected) |
| **Scope / permission violations** | `>0` on lock failures | `>0` | **`0`** |

**Honest limitations:** At `N = 20` runs/arm, the Turn-1 completion delta vs bare base has McNemar `p = 0.625` (directionally strong, small sample). An optional concurrency/hardening nudge (`X_v3_harden`) scored lower (`90.0%`, `290` pts) and was rejected.

---

## Live Cross-Host Verification

Both live hosts were smoke-tested in isolated ephemeral workspaces alongside SkillRouter with zero duplicate firing:

- **Antigravity (`2/2` PASS):**
  - `R1_post_syntax_and_narrow_matcher`: `read_file` triggered `0` `PostToolUse` events; `edit_file` (`args["Path"]`) triggered `PostToolUse` static syntax checking; `PreInvocation(3)` drained and injected `STATIC CHECK FAILED (app.py)`; final file restored and compiled cleanly.
  - `R2_readonly_path_deny`: `PreInvocation(0)` injected `[Read-Only Lock]`; `read_file` returned `{"decision": "allow"}` with `0` `PostToolUse` events; `edit_file` (`args["Path"]`) returned `{"decision": "deny"}`; file stayed byte-identical.
- **Codex `0.178.0` (`5/5` PASS):**
  - Verified zero-touch routine turn (`0` bytes), exact `"42"` zero-tool format lock (zero `Skills:` leak), live `apply_patch` `PostToolUse` syntax feedback (`STATIC CHECK FAILED (app.py)` reported and fixed by Codex, `unittest` passed), read-only protection, and `1:1` SkillRouter coexistence across every event.
  - *Note:* Codex does not run untrusted workspace `.codex/hooks.json` or removed `plugin_hooks`; install into `~/.codex/hooks.json` and approve hook trust once interactively.

---

## Quick Start & Reversible Install

See [INSTALL.md](INSTALL.md) for full details. Every command defaults to **dry-run preview** unless `--apply` is passed.

### Codex (`~/.codex`)
```bash
python3 -B install_v3.py install --target codex --profile ~/.codex          # preview diff
python3 -B install_v3.py install --target codex --profile ~/.codex --apply  # apply + backup.json
python3 -B install_v3.py status  --target codex --profile ~/.codex
```
Open one interactive `codex` session afterward to approve `~/.codex/hooks.json` trust once.

### Antigravity (`~/.gemini/config`)
```bash
# If ~/.gemini/config/skills is a managed symlink, pass --skills-dir or --no-skill:
python3 -B install_v3.py install --target antigravity --profile ~/.gemini/config --skills-dir ~/.agents/skills
python3 -B install_v3.py install --target antigravity --profile ~/.gemini/config --skills-dir ~/.agents/skills --apply
```
Disables any existing top-level legacy `"prompt-mini"` group (`"enabled": false`), enables `"prompt-mini-v3"`, and leaves `"skillrouter"` untouched.

### Portable Agent Plugins 1.1 Bundle
```bash
python3 -B install_v3.py install --target ap11 --profile ~/.local/share/plugins --apply
```

### Zero-Touch Pause & Byte-Exact Rollback
```bash
# Pause without changing hooks.json trust hashes:
python3 -B install_v3.py disable  --target codex --profile ~/.codex --apply
python3 -B install_v3.py enable   --target codex --profile ~/.codex --apply

# Restore pre-install hooks.json byte-for-byte:
python3 -B install_v3.py rollback --target codex --profile ~/.codex --apply
```

---

## What v3.1 Deliberately Avoids
- No Turn-0 coaching prose or hidden `enhance.md` briefs.
- No automatic prompt rewriting on every turn.
- No Turn-0 SkillRouter nudges (SkillRouter runs independently).
- No speculative concurrency/hardening nudges (`X_v3_harden` was rejected on `eval_v2`).
- No writes through symlinked profile/skills directories.

---

## Testing & Deterministic Packaging

```bash
# Run unit, media, wire-format, matcher, symlink, and rollback tests:
python3 -B -m unittest discover -s tests -v

# Build a reproducible local zip archive + SHA-256:
python3 -B build_dist.py --out-dir ./out
```

---

## License & Credits

MIT License — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
