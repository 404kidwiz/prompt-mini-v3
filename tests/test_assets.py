"""In-memory structural fixtures. Do not require external fonts, tools or artwork."""

import gzip
import io
from pathlib import Path
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import binary_assets as assets
import verifier_engine as ve


def scene(modern):
    def block(tag, data):
        header = (
            struct.pack("<4sIQQII", tag, 0, 0, len(data), int(bool(data)), 0)
            if modern
            else struct.pack("<4sIQII", tag, len(data), 0, 0, int(bool(data)))
        )
        return header + data

    return (
        (b"BLENDER17-01v0501" if modern else b"BLENDER-v402")
        + block(b"GLOB", bytes(64))
        + block(b"DNA1", b"SDNANAME" + bytes(48))
        + block(b"ENDB", b"")
    )


def font(woff=False, otf=False):
    tables = {tag: bytes(20) for tag in (b"cmap", b"hhea", b"hmtx", b"maxp", b"name")}
    tables[b"head"] = bytes(12) + bytes.fromhex("5f0f3cf5") + bytes(40)
    if otf:
        tables[b"CFF "] = bytes(20)
    else:
        tables.update({b"loca": bytes(20), b"glyf": bytes(20)})
    flavor = b"OTTO" if otf else bytes.fromhex("00010000")
    n = len(tables)
    offset = 44 + 20 * n if woff else 12 + 16 * n
    directory = body = b""
    for tag, raw in sorted(tables.items()):
        if tag == b"head":
            adjustment = offset + 8
        packed = zlib.compress(raw) if woff else raw
        if woff:
            directory += struct.pack(
                ">4s4I", tag, offset, len(packed), len(raw), assets.checksum(raw)
            )
        else:
            directory += struct.pack(">4s3I", tag, assets.checksum(raw), offset, len(raw))
        body += packed + bytes(-len(packed) % 4)
        offset += (len(packed) + 3) & ~3
    if woff:
        expanded = 12 + 16 * n + sum(map(len, tables.values()))
        return (
            struct.pack(">4s4sIHHI", b"wOFF", flavor, offset, n, 0, expanded)
            + bytes(24)
            + directory
            + body
        )
    data = bytearray(flavor + struct.pack(">H", n) + bytes(6) + directory + body)
    struct.pack_into(">I", data, adjustment, (0xB1B0AFBA - assets.checksum(data)) & 0xFFFFFFFF)
    return data


def zipped(*names, link=False, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in names:
            item = zipfile.ZipInfo(name)
            if link:
                item.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(item, b"payload", compress_type=method)
    return buf.getvalue()


def tar(name="notes/readme.txt", kind=tarfile.REGTYPE):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        item = tarfile.TarInfo(name)
        item.type = kind
        item.size = 4
        archive.addfile(item, io.BytesIO(b"data"))
    return buf.getvalue()


class TestAssets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ws = Path(temp.name)

    def check(self, name, data):
        (self.ws / name).write_bytes(data)
        return ve.check_static_file(self.ws, name)

    def valid(self, name, data):
        self.assertIsNone(self.check(name, data))
        self.assertIsNotNone(self.check(name, data[:-7]))
        self.assertIsNotNone(self.check(name, b"plain text"))
        self.assertIsNotNone(self.check(name, b""))

    def test_blender(self):
        for modern in (True, False):
            raw = scene(modern)
            self.valid("room.BLEND", raw)
            self.valid("room.blend", gzip.compress(raw))
            for broken in [
                raw + b"junk",
                raw.replace(b"SDNA", b"XXXX"),
                raw.replace(b"GLOB", b"FAKE"),
                raw.replace(b"ENDB", b"DATA"),
                raw.replace(b"BLENDER", b"BADFILE"),
            ]:
                self.assertIsNotNone(self.check("bad.blend", broken))

    def test_zstandard(self):
        try:
            from compression import zstd
        except ImportError:
            try:
                from backports import zstd
            except ImportError:
                self.assertIn("Python 3.14", self.check("room.blend", bytes.fromhex("28b52ffd")))
                return
        raw = scene(True)
        self.valid("compressed.blend", zstd.compress(raw[:40]) + zstd.compress(raw[40:]))
        self.assertIsNotNone(self.check("fake.blend", zstd.compress(b"bad")))
        with patch.object(assets, "MAX_BYTES", len(raw) - 1):
            self.assertIsNotNone(self.check("large.blend", zstd.compress(raw)))

    def test_fonts(self):
        self.valid("type.ttf", font())
        self.valid("type.otf", font(otf=True))
        self.valid("type.woff", font(woff=True))
        for at in [0, 4, 12, 20, 24, -1]:
            data = font()
            data[at] ^= 1
            self.assertIsNotNone(self.check("bad.ttf", data))
        self.assertIsNotNone(self.check("bad.woff2", b"wOF2" + bytes(80)))
        self.assertIsNotNone(self.check("bad.ttf", font(otf=True)))

    def test_woff2_payload(self):
        tags = [0, 1, 2, 3, 4, 5, 202, 203]
        directory = b"".join(bytes((tag, 56 if tag == 1 else 20)) for tag in tags)

        def container(payload):
            return (
                struct.pack(
                    ">4s4sIHHII",
                    b"wOF2",
                    bytes.fromhex("00010000"),
                    48 + len(directory) + len(payload),
                    8,
                    0,
                    336,
                    len(payload),
                )
                + bytes(24)
                + directory
                + payload
            )

        self.assertIsNotNone(self.check("fake.woff2", container(b"garbage")))
        try:
            import brotli
        except ImportError:
            return
        if hasattr(brotli.Decompressor(), "can_accept_more_data"):
            data = bytes(32) + bytes.fromhex("5f0f3cf5") + bytes(160)
            stream = brotli.compress(data)
            self.valid("web.woff2", container(stream))
            with patch.object(assets, "CHUNK", len(stream)):
                self.assertIsNotNone(self.check("trailing.woff2", container(stream + b"extra")))
            self.assertIsNotNone(self.check("web.woff2", container(brotli.compress(bytes(196)))))
            self.assertIsNotNone(self.check("web.woff2", container(brotli.compress(bytes(161)))))

    def test_archives(self):
        self.valid("kit.zip", zipped("kit/one", "kit/two"))
        self.valid("kit.zip", zipped("one", method=zipfile.ZIP_STORED))
        self.valid("kit.tar", tar())
        self.valid("kit.tgz", gzip.compress(tar()))
        self.valid("kit.TAR.GZ", gzip.compress(tar()))
        self.assertIsNotNone(self.check("broken.tgz", gzip.compress(tar()[:1024])))
        self.assertIsNotNone(self.check("broken.tar", tar() + bytes(511) + b"x"))
        self.assertIsNotNone(self.check("broken.tar", tar().replace(b"readme", b"BADTXT")))
        self.assertIsNotNone(
            self.check("broken.zip", zipped("a", method=0).replace(b"payload", b"corrupt"))
        )

    def test_pax(self):
        for key in ("mtime", "path", "linkpath", "size"):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as archive:
                item = tarfile.TarInfo("notes")
                item.pax_headers = {key: "123.75" if key == "mtime" else "../unsafe"}
                archive.addfile(item)
            result = self.check("time.tar", buf.getvalue())
            self.assertEqual(result is None, key == "mtime", result)

    def test_unsafe_members(self):
        for path in ["../a", "/absolute", "C:/x", "a/../b", "a//b", "a\\b", "a./b", "x\nb"]:
            with self.subTest(path=path):
                self.assertIsNotNone(self.check("bad.zip", zipped(path)))
                self.assertIsNotNone(self.check("bad.tgz", gzip.compress(tar(path))))
        for pair in [("a", "A"), ("a", "a/b"), ("a/b", "a"), ("é", "e\u0301")]:
            self.assertIsNotNone(self.check("bad.zip", zipped(*pair)))
        self.assertIsNotNone(self.check("link.zip", zipped("a", link=True)))
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            self.assertIsNotNone(self.check("link.tar", tar("a", kind)))

    def test_zip_structure_and_limits(self):
        data = zipped("item")
        central = data.index(b"PK\x01\x02")
        for at in [6, 8, 14, 18, 26, 30, central + 8, central + 24, central + 42, -6]:
            changed = bytearray(data)
            changed[at] ^= 1
            self.assertIsNotNone(self.check("bad.zip", changed), at)
        with patch.object(assets, "MAX_MEMBERS", 1):
            self.assertIsNotNone(self.check("large.zip", zipped("x", "y")))
        with patch.object(assets, "MAX_BYTES", 2048):
            self.assertIsNotNone(self.check("large.tgz", gzip.compress(tar())))
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("x", bytes(50000))
            self.assertIsNotNone(self.check("large.zip", buf.getvalue()))

    def test_boundaries_and_hashes(self):
        data = zipped("a")
        self.assertIsNone(self.check("a.zip", data))
        before = ve.snapshot_workspace(self.ws)
        self.assertIsNone(self.check("a.zip", zipped("b")))
        for lock in ["read_only", "no_tools"]:
            self.assertTrue(
                any("VIOLATION" in m for m in ve.verify_turn(self.ws, {lock: True}, before, [], ""))
            )
        with self.assertRaises(ValueError):
            ve.safe_read_text(self.ws, "a.zip")
        self.assertIsNotNone(self.check("unknown.bin", data))
        self.assertIsNotNone(self.check("fake.zip.json", data))
        self.assertIsNotNone(self.check("fake.blend", data))
        (self.ws / "link.zip").symlink_to("a.zip")
        for rel in ["link.zip", "../a.zip", str(self.ws / "a.zip")]:
            self.assertIsNotNone(ve.check_static_file(self.ws, rel))
