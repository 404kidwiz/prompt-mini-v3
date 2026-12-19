#!/usr/bin/env python3
"""Deterministic local packager for Prompt Mini v3.1 Execution Guard (release-v3/).

Writes `prompt-mini-<version>-local.zip` and `prompt-mini-<version>-local.zip.sha256`
matching existing `dist/` conventions (fixed DOS timestamp, ZIP_STORED, Unix perms,
sorted entries, internal SHA256SUMS, atomic replacement).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import zipfile

REL_ROOT = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = REL_ROOT.parent / "dist"
FIXED_DT = (2026, 12, 18, 0, 0, 0)
MANIFEST_FILES = (
    "INSTALL.md",
    "README.md",
    "build_dist.py",
    "core/binary_assets.py",
    "core/gate.py",
    "core/hook_cli.py",
    "core/verifier_engine.py",
    "hooks.json",
    "install_v3.py",
    "manifests/antigravity-hooks.json",
    "manifests/codex-hooks.json",
    "plugin.json",
    "skills/prompt-mini-v3/SKILL.md",
    "tests/test_assets.py",
    "tests/test_release_v3.py",
)
EXEC_FILES = frozenset(
    {
        "build_dist.py",
        "core/hook_cli.py",
        "install_v3.py",
        "tests/test_release_v3.py",
    }
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing symlink destination: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pm-dist-", delete=False)
    try:
        with tmp:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        if path.is_symlink():
            raise RuntimeError(f"Refusing symlink destination: {path}")
        os.replace(tmp.name, path)
    except BaseException:
        Path(tmp.name).unlink(missing_ok=True)
        raise


def build(out_dir: Path, *, allow_overwrite: bool = False) -> dict:
    plugin = json.loads((REL_ROOT / "plugin.json").read_text(encoding="utf-8"))
    version = str(plugin["version"]).strip()
    if not version:
        raise RuntimeError("plugin.json missing version")

    stem = f"prompt-mini-{version}-local"
    zip_name = f"{stem}.zip"
    zip_path = out_dir / zip_name
    sha_path = out_dir / f"{zip_name}.sha256"

    if not allow_overwrite and (zip_path.exists() or sha_path.exists()):
        raise RuntimeError(f"Archive already exists (pass --overwrite to replace): {zip_path}")

    entries: list[tuple[str, bytes]] = []
    sum_lines: list[str] = []
    for rel in sorted(MANIFEST_FILES):
        src = REL_ROOT / rel
        if src.is_symlink() or not src.is_file():
            raise RuntimeError(f"Expected regular non-symlink file: {src}")
        data = src.read_bytes()
        entries.append((rel, data))
        sum_lines.append(f"{_sha256(data)}  {rel}")

    sums_bytes = ("\n".join(sum_lines) + "\n").encode("utf-8")
    all_entries = sorted([*entries, ("SHA256SUMS", sums_bytes)], key=lambda item: item[0])

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_STORED) as zf:
        for rel, data in all_entries:
            info = zipfile.ZipInfo(filename=f"{stem}/{rel}", date_time=FIXED_DT)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3  # Unix
            mode = 0o100755 if rel in EXEC_FILES else 0o100644
            info.external_attr = mode << 16
            zf.writestr(info, data)

    zip_bytes = buf.getvalue()
    digest = _sha256(zip_bytes)
    sha_bytes = f"{digest}  {zip_name}\n".encode("utf-8")

    _atomic_write(zip_path, zip_bytes)
    _atomic_write(sha_path, sha_bytes)
    return {
        "version": version,
        "zip_path": str(zip_path),
        "sha_path": str(sha_path),
        "sha256": digest,
        "size_bytes": len(zip_bytes),
        "entry_count": len(all_entries),
        "entries": [rel for rel, _ in all_entries],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory (default: dist/)")
    ap.add_argument("--overwrite", action="store_true", help="Allow overwriting an existing archive with the same version")
    args = ap.parse_args()
    res = build(args.out_dir.expanduser().absolute(), allow_overwrite=args.overwrite)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
