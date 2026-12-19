"""Bounded structural checks on an already pinned regular file. Never extract or execute."""

from __future__ import annotations

import gzip
import os
import re
import stat
import struct
import unicodedata
import zlib
from contextlib import ExitStack
from typing import BinaryIO

MIB = 1 << 20
MAX_BYTES = 512 * MIB
MAX_MEMBERS = 10000
CHUNK = 65536
FONTS = {".ttf", ".otf", ".woff", ".woff2"}
FORMATS = FONTS | {".blend", ".zip", ".tar", ".tgz", ".tar.gz"}


def require(ok, message="invalid or incomplete binary asset"):
    if not ok:
        raise ValueError(message)


def exact(fh, n):
    require(0 <= n <= 4 * MIB)
    data = fh.read(n)
    require(len(data) == n, "truncated data")
    return data


def discard(fh, n):
    while n:
        chunk = min(n, CHUNK)
        exact(fh, chunk)
        n -= chunk


def blend(fh):
    """Legacy 32/64-bit BHead and Blender 5's 17-byte header and 32-byte BHead."""
    header = exact(fh, 12)
    if header == b"BLENDER17-01":
        version = exact(fh, 5)
        require(re.fullmatch(rb"[vV][0-9]{4}", version))
        endian = "<" if version[:1] == b"v" else ">"
        block = struct.Struct(endian + "4sIQQII")
        modern = True
    else:
        require(re.fullmatch(rb"BLENDER[_-][vV][0-9]{3}", header))
        endian = "<" if header[8:9] == b"v" else ">"
        block = struct.Struct(endian + ("4sIIii" if header[7:8] == b"_" else "4sIQii"))
        modern = False
    remaining = MAX_BYTES - (17 if modern else 12)
    dna = glob = False
    for _ in range(250000):
        fields = block.unpack(exact(fh, block.size))
        code, length = fields[0], fields[3 if modern else 1]
        remaining -= block.size + length
        require(
            remaining >= 0 and re.fullmatch(rb"[A-Z0-9_ ]{2,4}\x00{0,2}", code),
            "invalid Blender block or size limit",
        )
        if code == b"ENDB":
            require(glob and dna and not any(fields[1:]) and not fh.read(1), "invalid Blender end")
            return
        if code == b"GLOB":
            require(length >= 4)
            glob = True
        if code == b"DNA1":
            require(not dna and length >= 16 and exact(fh, 8) == b"SDNANAME")
            length -= 8
            dna = True
        discard(fh, length)
    raise ValueError("Blender block count limit")


def checksum(data):
    padded = data + bytes(-len(data) % 4)
    return sum(word[0] for word in struct.iter_unpack(">I", padded)) & 0xFFFFFFFF


def font(fh, size, suffix):
    require(0 < size <= 32 * MIB, "font size limit")
    magic = exact(fh, 4)
    wrapper = suffix in (".woff", ".woff2")
    if wrapper:
        require(magic == (b"wOFF" if suffix == ".woff" else b"wOF2"))
        flavor, total, count, reserved, expanded = struct.unpack(">4sIHHI", exact(fh, 16))
        require(total == size and not reserved and expanded <= 64 * MIB)
    else:
        flavor = magic
        count = struct.unpack(">H", exact(fh, 2))[0]
        exact(fh, 6)
    require(flavor in (b"\0\1\0\0", b"OTTO", b"true") and 1 <= count <= 256)
    require(suffix != ".ttf" or flavor != b"OTTO")
    if suffix == ".woff2":
        woff2(fh, size, count, expanded, flavor)
        return
    if wrapper:
        extra = struct.unpack(">HHIIIII", exact(fh, 24))
    tables = {}
    regions = []
    for _ in range(count):
        if wrapper:
            tag, offset, packed, length, check = struct.unpack(">4sIIII", exact(fh, 20))
        else:
            tag, check, offset, length = struct.unpack(">4sIII", exact(fh, 16))
            packed = length
        require(tag not in tables and 0 < packed <= length <= 32 * MIB and offset % 4 == 0)
        tables[tag] = (offset, packed, length, check)
        regions.append((offset, offset + packed))
    if wrapper:
        require(expanded == 12 + count * 16 + sum((v[2] + 3) & ~3 for v in tables.values()))
        regions.extend(optional_regions(*extra[2:]))
    end = fh.tell()
    for start, stop in sorted(regions):
        require(end <= start < stop <= size, "overlapping or out-of-range font tables")
        end = stop
    require(size - end <= 3)
    required_tables(tables, flavor)
    for tag, (offset, packed, length, check) in tables.items():
        fh.seek(offset)
        data = b"".join(exact(fh, min(CHUNK, packed - i)) for i in range(0, packed, CHUNK))
        if packed != length:
            decoder = zlib.decompressobj()
            data = decoder.decompress(data, length + 1)
            require(decoder.eof and not decoder.unused_data and len(data) == length)
        if tag == b"head":
            require(length >= 54 and data[12:16] == b"\x5f\x0f\x3c\xf5")
            data = data[:8] + bytes(4) + data[12:]
        require(checksum(data) == check, "font table checksum mismatch")
    if not wrapper:
        fh.seek(0)
        require(
            sum(checksum(exact(fh, min(CHUNK, size - i))) for i in range(0, size, CHUNK))
            & 0xFFFFFFFF
            == 0xB1B0AFBA,
            "font checksum mismatch",
        )


def required_tables(tags, flavor):
    require({b"head", b"maxp", b"cmap", b"name", b"hhea", b"hmtx"} <= set(tags))
    require(
        bool({b"CFF ", b"CFF2"} & set(tags))
        if flavor == b"OTTO"
        else {b"loca", b"glyf"} <= set(tags),
        "missing font outlines",
    )


def optional_regions(meta, mlen, original, private, plen):
    require(bool(meta) == bool(mlen) == bool(original) and bool(private) == bool(plen))
    return [(a, a + b) for a, b in ((meta, mlen), (private, plen)) if a]


def base128(fh):
    number = 0
    for i in range(5):
        value = exact(fh, 1)[0]
        require((i or value != 128) and number <= 0x1FFFFFF)
        number = number * 128 + (value & 127)
        if value < 128:
            return number
    raise ValueError("invalid WOFF2 length")


def woff2(fh, size, count, expanded, flavor):
    # Require the bounded streaming API. Never fall back to unbounded decompression.
    try:
        import brotli
    except ImportError:
        raise ValueError("WOFF2 requires the optional Brotli 1.2+ decoder")
    decoder = brotli.Decompressor()
    require(hasattr(decoder, "can_accept_more_data"), "WOFF2 requires Brotli 1.2+")
    compressed, _, _, *extra = struct.unpack(">IHHIIIII", exact(fh, 28))
    names = (
        b"cmap head hhea hmtx maxp name OS/2 post cvt_ fpgm glyf loca prep CFF_ VORG EBDT EBLC "
        b"gasp hdmx kern LTSH PCLT VDMX vhea vmtx BASE GDEF GPOS GSUB EBSC JSTF MATH CBDT CBLC "
        b"COLR CPAL SVG_ sbix acnt avar bdat bloc bsln cvar fdsc feat fmtx fvar gvar hsty just "
        b"lcar mort morx opbd prop trak Zapf Silf Glat Gloc Feat Sill"
    ).split()
    tags = set()
    total = 12 + 16 * count
    stream_size = 0
    head_magic = -1
    for _ in range(count):
        flags = exact(fh, 1)[0]
        idx, transform = flags & 63, flags >> 6
        tag = exact(fh, 4) if idx == 63 else names[idx].replace(b"_", b" ")
        require(tag not in tags)
        tags.add(tag)
        length = base128(fh)
        total += (length + 3) & ~3
        outlines = tag in (b"glyf", b"loca")
        require(transform in ((0, 3) if outlines else (0, 1) if tag == b"hmtx" else (0,)))
        if transform == (0 if outlines else 1):
            length = base128(fh)
            require(length <= 64 * MIB and (tag != b"loca" or length == 0))
        if tag == b"head":
            require(length >= 54)
            head_magic = stream_size + 12
        stream_size += length
    require(0 < stream_size <= 64 * MIB)
    required_tables(tags, flavor)
    require(total == expanded and compressed > 0)
    end = fh.tell() + compressed
    for start, stop in optional_regions(*extra):
        require(end <= start < stop <= size)
        end = stop
    require(0 <= size - end <= 3)
    magic = bytearray()
    decoded = 0
    while not decoder.is_finished():
        n = min(CHUNK, compressed) if decoder.can_accept_more_data() else 0
        out = decoder.process(exact(fh, n), output_buffer_limit=CHUNK)
        compressed -= n
        if decoded < head_magic + 4 and decoded + len(out) > head_magic:
            magic.extend(out[max(0, head_magic - decoded) : head_magic + 4 - decoded])
        decoded += len(out)
        stream_size -= len(out)
        require(stream_size >= 0 and (n or out or decoder.is_finished()))
    require(
        compressed == 0 and stream_size == 0 and magic == bytes.fromhex("5f0f3cf5"),
        "invalid WOFF2 stream",
    )


class Members:
    """Bound path work and reject aliases, directory/file conflicts and unsafe names."""

    def __init__(self):
        self.seen = set()
        self.files = set()
        self.parents = set()
        self.total = 0
        self.path_budget = 8 * MIB

    def add(self, name, directory, length):
        require(len(self.seen) < MAX_MEMBERS and 0 < len(name) <= 1024)
        require(not directory or length == 0)
        self.total += length
        require(0 <= length <= MAX_BYTES and self.total <= MAX_BYTES, "archive expansion limit")
        key = unicodedata.normalize("NFC", name.removesuffix("/") if directory else name).casefold()
        parts = key.split("/")
        require(
            len(parts) <= 64
            and not re.search(r"[\\:\x00-\x1f\x7f]", key)
            and all(p and not p.endswith((" ", ".")) for p in parts),
            "unsafe archive path",
        )
        require(
            not any(
                re.fullmatch(r"(con|prn|aux|nul|com[1-9]|lpt[1-9])", part.split(".")[0])
                for part in parts
            ),
            "reserved device path",
        )
        require(key not in self.seen and (directory or key not in self.parents), "duplicate member")
        self.seen.add(key)
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            require(parent not in self.files)
            if parent not in self.parents:
                self.path_budget -= len(parent)
                require(self.path_budget >= 0, "archive path budget")
                self.parents.add(parent)
        if not directory:
            self.files.add(key)


def zip_extra(raw):
    # Alternate path, link and ZIP64 overrides are outside this reader's scope.
    while raw:
        require(len(raw) >= 4)
        kind, n = struct.unpack_from("<HH", raw)
        require(
            kind in (0x5455, 0x7875, 0x5855, 0x000A, 0xCAFE) and n <= len(raw) - 4,
            "unsupported ZIP extra field",
        )
        raw = raw[4 + n :]


def zip_payload(fh, method, packed, length, crc):
    require(method in (0, 8) and (method or packed == length))
    decoder = zlib.decompressobj(-15) if method else None
    actual = count = 0
    while packed:
        data = exact(fh, min(CHUNK, packed))
        packed -= len(data)
        while data:
            out = decoder.decompress(data, CHUNK) if decoder else data
            count += len(out)
            require(count <= length and not (decoder and decoder.unused_data))
            actual = zlib.crc32(out, actual)
            data = decoder.unconsumed_tail if decoder else b""
    require(not decoder or decoder.eof, "incomplete ZIP stream")
    require(count == length and actual == crc, "ZIP size or CRC mismatch")


def check_zip(fh, size):
    # Read a bounded classic central directory. Check every local record separately.
    require(size >= 22)
    fh.seek(max(0, size - 65557))
    tail = fh.read(65557)
    pos = tail.rfind(b"PK\x05\x06")
    require(0 <= pos <= len(tail) - 22)
    disk, start, number, count, span, offset, comment = struct.unpack_from("<4H2IH", tail, pos + 4)
    require(
        disk == start == 0
        and number == count <= MAX_MEMBERS
        and span <= 8 * MIB
        and offset + span + 22 + comment == size
        and pos + 22 + comment == len(tail),
        "invalid or unsupported ZIP directory",
    )
    members = Members()
    records = []
    fh.seek(offset)
    for _ in range(count):
        h = struct.unpack("<4s6H3I5H2I", exact(fh, 46))
        sig, _, _, flags, method, _, _, crc, packed, length, n, x, c, volume, _, attrs, at = h
        require(
            sig == b"PK\x01\x02"
            and not volume
            and flags & ~0x80E == 0
            and n <= 1024
            and x <= 4096
            and fh.tell() + n + x + c <= offset + span,
            "unsupported ZIP member",
        )
        name = exact(fh, n)
        zip_extra(exact(fh, x))
        discard(fh, c)
        directory = name.endswith(b"/")
        require(
            stat.S_IFMT(attrs >> 16) in (0, stat.S_IFDIR if directory else stat.S_IFREG)
            and not attrs & 0x400,
            "special ZIP member",
        )
        members.add(name.decode("utf-8" if flags & 2048 else "cp437"), directory, length)
        records.append((at, name, flags, method, packed, length, crc))
    require(fh.tell() == offset + span)
    fh.seek(0)
    for at, name, flags, method, packed, length, crc in sorted(records):
        require(fh.tell() == at, "non-contiguous ZIP data")
        sig, _, f, m, _, _, check, packed2, length2, n, x = struct.unpack(
            "<4s5H3I2H", exact(fh, 30)
        )
        require(
            sig == b"PK\x03\x04"
            and f == flags
            and m == method
            and n == len(name)
            and x <= 4096
            and fh.tell() + n + x + packed <= offset
            and exact(fh, n) == name
        )
        zip_extra(exact(fh, x))
        expected = (crc, packed, length)
        require(
            (check, packed2, length2) == expected
            or (flags & 8 and not (check or packed2 or length2))
        )
        zip_payload(fh, method, packed, length, crc)
        if flags & 8:
            first = exact(fh, 4)
            if first == b"PK\x07\x08":
                first = exact(fh, 4)
            require(struct.unpack("<III", first + exact(fh, 8)) == expected)
    require(fh.tell() == offset)


def tar_field(data):
    value, _, rest = data.partition(b"\0")
    require(not rest.strip(b"\0"))
    return value.decode("utf-8")


def octal(data):
    value = data.strip(b" \0")
    require(re.fullmatch(rb"[0-7]+", value))
    return int(value, 8)


def pax_times(data):
    # Accept only timestamp records. Paths, link targets, sizes and sparse
    # extensions must never override the checked member headers.
    while data:
        n, sep, _ = data.partition(b" ")
        require(sep and re.fullmatch(rb"[1-9][0-9]{0,4}", n))
        length = int(n)
        require(
            length <= len(data)
            and re.fullmatch(
                rb"(?:mtime|atime|ctime)=-?[0-9]+(?:[.][0-9]+)?\n", data[len(n) + 1 : length]
            ),
            "unsupported PAX record",
        )
        data = data[length:]


def check_tar(fh):
    members = Members()
    remaining = MAX_BYTES
    pending = False
    for _ in range(MAX_MEMBERS + 1):
        header = exact(fh, 512)
        remaining -= 512
        if not any(header):
            require(not pending)
            require(not any(exact(fh, 512)), "incomplete tar end")
            remaining -= 512
            while remaining >= 0:
                data = fh.read(CHUNK)
                if not data:
                    require(remaining % 512 == 0)
                    return
                remaining -= len(data)
                require(not any(data), "trailing tar data")
            raise ValueError("tar size limit")
        require(
            header[257:263] in (b"ustar\0", b"ustar ")
            and octal(header[148:156]) == sum(header[:148]) + 256 + sum(header[156:]),
            "invalid tar header",
        )
        kind = header[156:157]
        require(
            kind in (b"0", b"\0", b"5", b"x") and not any(header[157:257]), "unsupported tar member"
        )
        name = tar_field(header[:100])
        if header[257:263] == b"ustar\0":
            prefix = tar_field(header[345:500])
            if prefix:
                name = prefix + "/" + name
        length = octal(header[124:136])
        pad = -length % 512
        remaining -= length + pad
        require(remaining >= 1024)
        require(name and (kind != b"5" or not length))
        if kind == b"x":
            Members().add(name.removeprefix("./").removeprefix("./"), False, length)
            require(not pending and 0 < length <= 16384)
            pax_times(exact(fh, length))
            pending = True
        else:
            pending = False
            name = name.removeprefix("./")
            if kind != b"5" or name not in ("", "."):
                members.add(name, kind == b"5", length)
            discard(fh, length)
        require(not any(exact(fh, pad)))
    raise ValueError("too many tar members")


def validate(fh: BinaryIO, suffix: str):
    size = os.fstat(fh.fileno()).st_size
    require(0 < size <= MAX_BYTES, "binary file exceeds verification budget or is empty")
    if suffix in FONTS:
        return font(fh, size, suffix)
    if suffix == ".zip":
        return check_zip(fh, size)
    magic = exact(fh, 4)
    fh.seek(0)
    with ExitStack() as stack:
        if suffix in (".tgz", ".tar.gz") or (suffix == ".blend" and magic[:2] == b"\x1f\x8b"):
            fh = stack.enter_context(gzip.GzipFile(fileobj=fh, mode="rb"))
        elif suffix == ".blend" and magic == b"\x28\xb5\x2f\xfd":
            try:
                from compression import zstd
            except ImportError:
                try:
                    from backports import zstd
                except ImportError:
                    raise ValueError(
                        "Zstandard Blender files require Python 3.14+ with compression.zstd or backports.zstd"
                    )
            options = {zstd.DecompressionParameter.window_log_max: 23}
            fh = stack.enter_context(zstd.ZstdFile(fh, "rb", options=options))
        if suffix == ".blend":
            blend(fh)
        else:
            check_tar(fh)
