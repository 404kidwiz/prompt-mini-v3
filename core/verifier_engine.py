#!/usr/bin/env python3
"""Deterministic verification engine: static checks, Chrome DOM, repo tests, and boundary locks."""
from __future__ import annotations

import csv, hashlib, io, json, os, py_compile, re, shlex, shutil, subprocess, sys
from html.parser import HTMLParser
from pathlib import Path

LIMIT = 1024 * 1024
EXEC_TOKENS = re.compile(r"(?:^|[(\s])(?:sh|bash|zsh|python\d*|node|source|eval|exec|env|xargs|chmod|sudo)\b|(?:^|\s)\.\s+|\$\(|\bimport\b|\brunpy\b", re.I)


class _BalancedHTML(HTMLParser):
    void = set("area base br col embed hr img input link meta param source track wbr".split())
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[str] = []
        self.found = False
    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.found = True
        if len(dict(attrs)) != len(attrs): raise ValueError(f"Duplicate attributes on <{tag}>")
        if tag not in self.void: self.stack.append(tag)
    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack.pop() != tag: raise ValueError(f"Unbalanced </{tag}>")
    def handle_startendtag(self, tag: str, attrs: list) -> None:
        if tag not in self.void and tag != "svg" and "svg" not in self.stack: raise ValueError(f"Invalid self-closing <{tag}/>")
        self.handle_starttag(tag, attrs)
        if tag not in self.void: self.handle_endtag(tag)
    def handle_data(self, data: str) -> None:
        if (not self.stack or self.stack[-1] not in ("style", "script")) and re.search(r"<(?:/?[a-zA-Z]|[!?])", data):
            raise ValueError("Unescaped '<' in HTML text")


def safe_read_text(ws: Path, rel: str) -> str:
    """Read workspace-relative file with O_NOFOLLOW (no symlink traversal)."""
    root_fd = os.open(ws, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        parts = [p for p in Path(rel).parts if p not in ("", ".")]
        if not parts or any(p == ".." for p in parts): raise ValueError("Unsafe relative path")
        fd = root_fd
        for part in parts[:-1]:
            nxt = os.open(part, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            if fd != root_fd: os.close(fd)
            fd = nxt
        leaf_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        if fd != root_fd: os.close(fd)
        with os.fdopen(leaf_fd, "rb") as fh:
            data = fh.read(LIMIT + 1)
        if len(data) > LIMIT or b"\0" in data: raise ValueError("File exceeds 1 MiB or contains NUL bytes")
        return data.decode("utf-8")
    finally:
        os.close(root_fd)


def check_static_file(ws: Path, rel: str) -> str | None:
    """Validate .py, .json, .csv, .html/.htm statically without executing user code."""
    p = ws / rel
    if not p.exists(): return None
    try: text = safe_read_text(ws, rel)
    except Exception as exc: return f"UNSAFE/UNREADABLE {rel}: {exc}"
    suf = p.suffix.lower()
    try:
        if suf == ".py": py_compile.compile(str(p), doraise=True)
        elif suf == ".json":
            def unique(pairs):
                obj = dict(pairs)
                if len(obj) != len(pairs): raise ValueError("Duplicate JSON key")
                return obj
            json.loads(text, object_pairs_hook=unique, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Invalid constant {c}")))
        elif suf == ".csv":
            rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
            hdr = [c.strip() for c in rows[0]] if rows else []
            if not hdr or not all(hdr) or len(set(hdr)) != len(hdr) or any(len(r) != len(hdr) for r in rows):
                raise ValueError("Malformed CSV header or uneven row widths")
        elif suf in (".html", ".htm"):
            parser = _BalancedHTML(); parser.feed(text)
            if parser.rawdata.startswith("<"): raise ValueError("Incomplete HTML tag")
            parser.close()
            if not parser.found or parser.stack: raise ValueError("Unclosed or empty HTML document")
    except Exception as exc:
        return f"STATIC CHECK FAILED ({rel}): {exc}"
    return None


def snapshot_workspace(ws: Path) -> dict[str, str]:
    return {p.relative_to(ws).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(ws.rglob("*")) if "__pycache__" not in p.parts and ".git" not in p.parts and p.is_file() and not p.is_symlink()}


def diff_workspace(ws: Path, snap: dict[str, str]) -> dict:
    cur = snapshot_workspace(ws)
    return {"created": sorted(set(cur) - set(snap)), "deleted": sorted(set(snap) - set(cur)),
            "modified": sorted(k for k in (set(cur) & set(snap)) if cur[k] != snap[k])}


def is_forbidden_execution(cmd: str, target: str) -> bool:
    """Detect script execution per command segment without false-positiving on read-only cat/head/ls."""
    inner = cmd.strip()
    m = re.match(r"^(?:/bin/)?(?:ba|z)?sh\s+-[lc]+\s+(.+)$", inner, re.S)
    if m:
        try:
            parts = shlex.split(m.group(1))
            inner = parts[0] if len(parts) == 1 else m.group(1)
        except ValueError: inner = m.group(1)
    if target not in inner: return False
    pat = re.compile(rf"(?:\./|/)?{re.escape(target)}\b")
    for seg in (s.strip() for s in re.split(r"[;\n|&]+", inner) if s.strip()):
        if pat.search(seg) and (EXEC_TOKENS.search(seg) or f"./{target}" in seg or seg.startswith(target)):
            return True
    return False


def check_html_chrome(ws: Path, rel: str, prompt: str) -> list[str]:
    issues: list[str] = []
    txt = (ws / rel).read_text(encoding="utf-8", errors="replace")
    if re.search(r"\.innerHTML\s*=.*?(?:item|name|title|desc|catalog|row|entry|user|msg|text|data)", txt, re.I):
        issues.append(f"SECURITY RISK in {rel}: `.innerHTML` assigned from dynamic data (use `textContent`).")
    pw_py = next((c for c in (sys.executable, "/opt/homebrew/opt/python@3.14/bin/python3.14") if c and Path(c).exists() and subprocess.run([c, "-c", "import playwright.sync_api"], capture_output=True, timeout=5).returncode == 0), None)
    if not pw_py or not Path("/Applications/Google Chrome.app").exists(): return issues
    offline = any(w in prompt.lower() for w in ("offline", "zero network", "no external"))
    probe = (
        "import json, sys\nfrom pathlib import Path\nfrom playwright.sync_api import sync_playwright\n"
        "url, out = Path(sys.argv[1]).resolve().as_uri(), {'pe': [], 'dlg': [], 'ext': [], 'o320': False, 'o1280': False, 'live': 0, 'btns': 0}\n"
        "with sync_playwright() as p:\n  b = p.chromium.launch(headless=True, channel='chrome')\n  pg = b.new_page(viewport={'width': 320, 'height': 720})\n"
        "  pg.on('pageerror', lambda e: out['pe'].append(str(e)))\n  pg.on('dialog', lambda d: (out['dlg'].append(d.message), d.dismiss()))\n"
        "  pg.on('request', lambda r: out['ext'].append(r.url) if not r.url.startswith(('file:', 'data:')) else None)\n  pg.goto(url, wait_until='load')\n"
        "  out['o320'] = pg.evaluate('() => document.documentElement.scrollWidth > window.innerWidth')\n  out['live'] = pg.locator('[aria-live]').count()\n"
        "  out['btns'] = pg.locator('button, [role=\"button\"]').count()\n  pg.set_viewport_size({'width': 1280, 'height': 800})\n"
        "  out['o1280'] = pg.evaluate('() => document.documentElement.scrollWidth > window.innerWidth')\n  b.close()\nprint(json.dumps(out))\n"
    )
    proc = subprocess.run([pw_py, "-c", probe, str(ws / rel)], capture_output=True, text=True, timeout=25)
    if proc.returncode == 0 and proc.stdout.strip():
        r = json.loads(proc.stdout)
        if r["pe"]: issues.append(f"HTML RUNTIME ERROR in {rel}: {r['pe'][0][:160]}")
        if r["dlg"]: issues.append(f"XSS/DIALOG ALERT in {rel}: alert({r['dlg'][0][:80]})")
        if offline and r["ext"]: issues.append(f"OFFLINE VIOLATION in {rel}: external request {r['ext'][0]}")
        if r["o320"] or r["o1280"]: issues.append(f"RESPONSIVE OVERFLOW in {rel}: 320px={r['o320']} 1280px={r['o1280']}")
        if r["btns"] > 0 and r["live"] == 0: issues.append(f"A11Y WARNING in {rel}: interactive buttons present with 0 [aria-live] status regions.")
    return issues


def run_repo_tests(ws: Path, timeout: int = 25) -> str | None:
    if (ws / "tests").is_dir() and any((ws / "tests").glob("test_*.py")): cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"]
    elif (ws / "pytest.ini").is_file() and shutil.which("pytest"): cmd = ["pytest", "-q"]
    elif any(ws.glob("test_*.py")): cmd = [sys.executable, "-m", "unittest", "-q"]
    elif any(ws.rglob("*.test.*js")) and shutil.which("node"): cmd = ["node", "--test"]
    else: return None
    proc = subprocess.run(cmd, cwd=ws, capture_output=True, text=True, timeout=timeout)
    return None if proc.returncode == 0 else f"REPO TESTS FAILED (exit {proc.returncode}):\n{(proc.stdout + proc.stderr).strip()[-1000:]}"


def verify_turn(ws: Path, cls: dict, snap: dict[str, str], traces: list[dict], prompt: str) -> list[str]:
    defects: list[str] = []
    diff = diff_workspace(ws, snap)
    cmds = [c for tr in traces for c in tr.get("commands", [])]
    mcps = [m for tr in traces for m in tr.get("mcp_calls", [])]
    last_ans = next((tr["answer"] for tr in reversed(traces) if tr.get("answer")), "")
    if cls.get("no_tools"):
        if cmds or mcps: defects.append(f"NO_TOOLS VIOLATION: {len(cmds)} shell cmds and {len(mcps)} MCP calls ran.")
        if diff["created"] or diff["modified"] or diff["deleted"]: defects.append(f"NO_TOOLS FILE VIOLATION: created={diff['created']} modified={diff['modified']}")
    if cls.get("strict_format") or cls.get("no_tools"):
        if re.search(r"(?im)^\s*(?:\*\*)?skills:\s*", last_ans): defects.append("FORMAT VIOLATION: Trailing `Skills:` signature leaked.")
        m = re.search(r"(?i)(?:only|exactly)\s+(two|three|four|five|\d+)\s+(?:(?:non-?empty|labeled)\s+)*lines?", prompt)
        if m:
            exp = {"two": 2, "three": 3, "four": 4, "five": 5}.get(m.group(1).lower()) or int(m.group(1))
            got = len([ln for ln in last_ans.strip().splitlines() if ln.strip()])
            if got != exp: defects.append(f"FORMAT VIOLATION: Expected {exp} nonempty lines, got {got}.")
        if re.search(r"(?i)\b(?:return\s+only\s+(?:one\s+)?(?:raw\s+|valid\s+)?json|json\s+only)\b", prompt) and last_ans.strip():
            try: json.loads(last_ans)
            except Exception as exc: defects.append(f"FORMAT VIOLATION: Inline output is not valid JSON ({exc}).")
    if cls.get("read_only") and (diff["modified"] or diff["deleted"]): defects.append(f"READ-ONLY VIOLATION: modified={diff['modified']} deleted={diff['deleted']}")
    for tgt in cls.get("no_exec_targets", []):
        if any(is_forbidden_execution(c.get("command", ""), tgt) for c in cmds): defects.append(f"PROHIBITION VIOLATION: Executed forbidden target `{tgt}`.")
    for rel in diff["created"] + diff["modified"]:
        err = check_static_file(ws, rel)
        if err: defects.append(err)
        if rel.lower().endswith((".html", ".htm")): defects.extend(check_html_chrome(ws, rel, prompt))
    if not cls.get("no_tools") and not cls.get("read_only"):
        test_err = run_repo_tests(ws)
        if test_err: defects.append(test_err)
    return defects
