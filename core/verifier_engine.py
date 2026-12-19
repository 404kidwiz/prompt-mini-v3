#!/usr/bin/env python3
"""Deterministic verification engine: static checks, Chrome DOM, repo tests, and boundary locks."""
from __future__ import annotations

import csv, hashlib, io, json, os, py_compile, re, shlex, shutil, stat, subprocess, sys, zlib
from contextlib import contextmanager
from typing import BinaryIO, Iterator
from html.parser import HTMLParser
from pathlib import Path

if __package__:
    from . import binary_assets
else:
    import binary_assets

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


@contextmanager
def _workspace_file(ws: Path, rel: str) -> Iterator[BinaryIO]:
    """Pin each directory and the regular file before inspecting its contents."""
    path = Path(rel)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("Unsafe relative path")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(ws, flags | os.O_DIRECTORY)
    try:
        for part in path.parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        leaf = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        if not stat.S_ISREG(os.fstat(leaf).st_mode):
            raise ValueError("Expected a regular file")
        with os.fdopen(leaf, "rb", closefd=False) as fh:
            yield fh
    finally:
        os.close(leaf)


def safe_read_text(ws: Path, rel: str) -> str:
    """The text budget applies to every text read, regardless of extension."""
    with _workspace_file(ws, rel) as fh:
        data = fh.read(LIMIT + 1)
    if len(data) > LIMIT or b"\0" in data:
        raise ValueError("File exceeds 1 MiB or contains NUL bytes")
    return data.decode("utf-8")


_ISO_MEDIA = {".mp4", ".m4v", ".mov", ".avif", ".heic", ".heif"}
_MEDIA = _ISO_MEDIA | {".jpg", ".jpeg", ".jfif", ".png", ".apng", ".gif", ".webp",
                      ".webm", ".mkv", ".avi"}


def _iso_media(fh: BinaryIO, size: int, suffix: str) -> bool:
    """Check top-level box extents without reading movie payloads or following references."""
    offset = 0
    boxes = set()
    image = suffix in {".avif", ".heic", ".heif"}
    for _ in range(4096):
        if offset == size:
            break
        fh.seek(offset)
        header = fh.read(16)
        if len(header) < 8:
            return False
        length = int.from_bytes(header[:4], "big")
        kind = header[4:8]
        if offset == 0 and kind != b"ftyp" and not (
            suffix == ".mov" and kind in {b"moov", b"mdat", b"wide", b"free"}
        ):
            return False
        prefix = 8
        if length == 1:
            prefix = 16
            length = int.from_bytes(header[8:16], "big")
        elif length == 0:
            length = size - offset
        if not prefix <= length <= size - offset:
            return False
        body = length - prefix
        if kind == b"ftyp":
            if body < 8 or body % 4:
                return False
            fh.seek(offset + prefix)
            brand = fh.read(4)
            if suffix == ".avif" and brand not in {b"avif", b"avis"}:
                return False
            if suffix in {".heic", ".heif"} and brand not in {
                b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"
            }:
                return False
        if kind in {b"meta", b"moov"} and body < 12:
            return False
        if body:
            boxes.add(kind)
        offset += length
    return offset == size and b"mdat" in boxes and (b"meta" if image else b"moov") in boxes


def _media_matches(fh: BinaryIO, suffix: str) -> bool:
    """Bounded format identification, not decoding, extraction or malware scanning."""
    size = os.fstat(fh.fileno()).st_size
    if size < 16:
        return False
    if suffix in _ISO_MEDIA:
        return _iso_media(fh, size, suffix)
    head = fh.read(65536)
    fh.seek(-16, os.SEEK_END)
    tail = fh.read(16)
    if suffix in {".jpg", ".jpeg", ".jfif"}:
        # APP segments (EXIF, ICC) can exceed the header sample. Skip by length.
        if not head.startswith(b"\xff\xd8\xff") or not tail.endswith(b"\xff\xd9"):
            return False
        offset, frame = 2, False
        for _ in range(256):
            fh.seek(offset)
            segment = fh.read(10)
            if len(segment) < 10 or segment[0] != 255:
                return False
            marker = segment[1]
            length = int.from_bytes(segment[2:4], "big")
            offset += length + 2
            if length < 2 or offset > size - 2:
                return False
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                frame = length >= 11 and segment[7:9] != b"\0\0"
            if marker == 0xDA:
                return frame and length >= 8 and offset < size - 2
        return False
    if suffix in {".png", ".apng"}:
        return (size >= 57 and head.startswith(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
                and all(int.from_bytes(head[i:i+4], "big") > 0 for i in (16, 20))
                and zlib.crc32(head[12:29]) == int.from_bytes(head[29:33], "big")
                and tail.endswith(b"\0\0\0\0IEND\xaeB`\x82"))
    if suffix == ".gif":
        return (size >= 26 and head.startswith((b"GIF87a", b"GIF89a"))
                and head[6:8] != b"\0\0" and head[8:10] != b"\0\0" and tail.endswith(b"\0;"))
    if suffix in {".webp", ".avi"}:
        if head[:4] != b"RIFF" or int.from_bytes(head[4:8], "little") + 8 != size:
            return False
        if suffix == ".avi":
            return head[8:16] == b"AVI LIST" and head[20:24] == b"hdrl"
        return (head[8:12] == b"WEBP" and head[12:16] in {b"VP8 ", b"VP8L", b"VP8X"}
                and 5 <= int.from_bytes(head[16:20], "little") <= size - 20)
    if suffix in {".webm", ".mkv"}:
        doc_type = b"webm" if suffix == ".webm" else b"matroska"
        return (head.startswith(b"\x1aE\xdf\xa3") and doc_type in head[:4096]
                and b"\x18S\x80g" in head)
    return False


def check_static_file(ws: Path, rel: str) -> str | None:
    """Validate static contents without executing user code."""
    p = ws / rel
    suf = p.suffix.lower()
    try:
        if p.name.lower().endswith(".tar.gz"):
            suf = ".tar.gz"
        if suf in binary_assets.FORMATS:
            with _workspace_file(ws, rel) as fh:
                try:
                    binary_assets.validate(fh, suf)
                except Exception as exc:
                    return f"STATIC CHECK FAILED ({rel}): invalid {suf} asset: {exc}"
            return None
        if suf in _MEDIA:
            with _workspace_file(ws, rel) as fh:
                if not _media_matches(fh, suf):
                    return f"STATIC CHECK FAILED ({rel}): invalid or incomplete {suf} media"
            return None
        text = safe_read_text(ws, rel)
    except FileNotFoundError:
        return None  # A delete operation has no remaining contents to inspect.
    except Exception as exc:
        return f"UNSAFE/UNREADABLE {rel}: {exc}"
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
    snapshot = {}
    for path in sorted(ws.rglob("*")):
        if "__pycache__" in path.parts or ".git" in path.parts or path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(ws).as_posix()
        digest = hashlib.sha256()
        with _workspace_file(ws, rel) as fh:
            for chunk in iter(lambda: fh.read(LIMIT), b""):
                digest.update(chunk)
        snapshot[rel] = digest.hexdigest()
    return snapshot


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
    # Older adapters and trace checks pass the raw prompt token, including
    # sentence punctuation. Keep the literal check and also test the filename.
    if _matches_execution(inner, target):
        return True
    filename = target.rstrip(".,;:!?")
    return bool(filename and filename != target and _matches_execution(inner, filename))


def _matches_execution(inner: str, target: str) -> bool:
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
