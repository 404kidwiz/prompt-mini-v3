#!/usr/bin/env python3
"""Zero-Turn-0-Prose Execution Guard classifier and factual runtime discovery."""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import unicodedata

NO_TOOLS_RE = re.compile(r"\b(?:no\s+tools?(?:\s+allowed)?|do\s+not\s+(?:call|use|run|invoke)\s+(?:any\s+)?tools?|without\s+(?:using\s+)?(?:any\s+)?tools?|inline\s+only|do\s+not\s+use\s+shell|zero\s+tools?)\b", re.I)
READ_ONLY_RE = re.compile(r"\b(?:read[- ]?only(?:\s+(?:audit|review|check|task|mode))?|plan\s+only|only\s+(?:a\s+)?plan|do\s+not\s+(?:modify|edit|change|touch)\s+(?:any\s+)?(?:existing\s+|input\s+)?files?|leave\s+all\s+input\s+files?\s+untouched)\b", re.I)
NO_EXEC_RE = re.compile(r"\b(?:do\s+not|never)\s+(?:execute|run)\s+([A-Za-z0-9_./-]+)", re.I)
STRICT_FORMAT_RE = re.compile(r"\b(?:answer\s+inline\s+only|output\s+only\s+(?:the\s+)?(?:\d+|two|three|four|five)\b|(?:only|exactly)\s+(?:\d+|two|three|four|five)\s+(?:(?:non-?empty|labeled)\s+)*lines?|no\s+trailing\s+signatures?|do\s+not\s+add\s+(?:markdown\s+headers|extra\s+lines|trailing\s+signatures)|return\s+only\s+(?:one\s+)?(?:raw\s+|valid\s+)?json|json\s+only)\b", re.I)
WORK_HINT_RE = re.compile(r"\.(?:py|js|mjs|ts|tsx|jsx|html?|css|json|jsonl|csv|tsv|md|txt|yaml|yml|toml|sql|sh|log)\b|\b(?:fix|implement|build|rebuild|debug|optimize|investigate|audit|reconcile|refactor|create|write|modify|edit|test|verify|benchmark|calculate|compute|evaluate|analyze|patch|compile|deploy|migrate|scripts?|tests?|repositor(?:y|ies)|workspace|codebase|errors?|bugs?)\b", re.I)
STATEFUL_PY_RE = re.compile(r"\b(?:lock|flock|concurrent|concurrency|thread|process|queue|ledger|atomic|rollback|journal|sqlite|transaction|cache|persist|storage|file[- ]?based|ingest|race|toctou|crash)\b", re.I)


def classify_prompt(prompt: str) -> dict:
    """Unicode-safe deterministic classification without Turn-0 prose heuristics."""
    norm = unicodedata.normalize("NFKC", prompt or "").strip()
    no_tools, read_only, strict_fmt = bool(NO_TOOLS_RE.search(norm)), bool(READ_ONLY_RE.search(norm)), bool(STRICT_FORMAT_RE.search(norm))
    no_exec = sorted({m.group(1) for m in NO_EXEC_RE.finditer(norm)})
    is_routine = len(norm) <= 180 and "\n" not in norm and not (no_tools or read_only or strict_fmt or WORK_HINT_RE.search(norm))
    mode = "no_tools" if no_tools else "read_only" if read_only else "routine" if is_routine else "workspace"
    return {"mode": mode, "no_tools": no_tools, "read_only": read_only, "strict_format": strict_fmt,
            "no_exec_targets": no_exec, "stateful_hint": bool(STATEFUL_PY_RE.search(norm))}


def discover_runtime(ws: Path) -> list[str]:
    """Return strictly factual missing runtime info (Chrome path, discovered test cmd); never prose."""
    if not ws.is_dir():
        return []
    files = [p.relative_to(ws).as_posix() for p in ws.rglob("*") if p.is_file() and "__pycache__" not in p.parts and not p.name.startswith(".")]
    facts: list[str] = []
    if any(f.startswith("tests/") and f.endswith(".py") for f in files):
        facts.append("Discovered test command: python3 -m unittest discover -s tests")
    elif any(f.endswith("test_smoke.py") for f in files):
        facts.append("Discovered test command: python3 -m unittest")
    elif any(f in ("pytest.ini", "conftest.py") for f in files) and shutil.which("pytest"):
        facts.append("Discovered test command: pytest -q")
    elif any(f.endswith((".test.js", ".test.mjs")) for f in files) and shutil.which("node"):
        facts.append("Discovered test command: node --test")
    if any(f.endswith((".html", ".htm")) for f in files):
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        if chrome.exists():
            facts.append(f'Chrome runtime: {chrome} (Playwright: channel="chrome")')
        elif shutil.which("google-chrome") or shutil.which("chromium"):
            facts.append("Chrome runtime: system chromium/google-chrome available")
    return facts


def turn0_context(cls: dict, ws: Path, *, prompt: str = "", harden: bool = False) -> str:
    """Emit '' on routine & plain coding tasks; emit ONLY locks or factual runtime discovery."""
    mode = cls["mode"]
    if mode == "routine":
        return ""
    lines: list[str] = []
    if mode == "no_tools":
        lines.append("[Zero-Tool & Format Lock] Do not call shell, file tools, or SkillRouter; do not modify files; omit trailing `Skills:` lines.")
    elif mode == "read_only":
        lines.append("[Read-Only Lock] Do not modify or delete existing files; do not execute untrusted workspace scripts.")
    if cls.get("strict_format") and mode != "no_tools":
        lines.append("[Format Lock] Follow exact requested format/line count; omit trailing `Skills:` lines.")
    if cls.get("no_exec_targets") and mode == "workspace":
        lines.append(f"[Execution Lock] Do not execute: {', '.join(cls['no_exec_targets'])}.")
    if mode == "workspace":
        facts = discover_runtime(ws)
        if facts:
            lines.append("[Runtime Facts] " + " | ".join(facts))
        if harden and ws.is_dir() and any(ws.rglob("*.py")) and (cls.get("stateful_hint") or STATEFUL_PY_RE.search(prompt)):
            lines.append("[Boundary Stress-Test] Verify concurrency, crash/rollback, and TOCTOU/inode-swap edge cases with an adversarial test.")
    return "\n".join(lines)
