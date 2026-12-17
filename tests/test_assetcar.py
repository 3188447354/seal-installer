"""Assets.car / CgBI 图标提取测试。

回归：导入 IPA 图标只在 Assets.car 里（或散装图标是 CgBI 私有
PNG）时页面灰字占位。合成 BOMStore/ISTC/KCBC 覆盖解析链，
真实 bvx2 流向量覆盖 LZFSE 解码。
"""

from __future__ import annotations

import base64
import hashlib
import json
import plistlib
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from seal_installer.apps import AppRegistry, inspect_upload
from seal_installer.assetcar import (
    convert_cgbi_png,
    extract_car_icon,
    lzfse_decompress,
)

# 真实 Assets.car 里一段 bvx2 LZFSE 流（180 图标第一带）。
Bvx2Fixture = (
    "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"
)


def png_chunk(kind: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload)) + kind + payload
        + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
    )


def make_cgbi(width=4, height=4, bgra=(10, 20, 30, 255)) -> bytes:
    raw = b"".join(
        b"\0" + bytes(bgra) * width for _ in range(height))
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    idat = compressor.compress(raw) + compressor.flush()
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"CgBI", b"P\0 \x06")
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )


def decode_png_rgba(png: bytes) -> tuple[int, int, bytes]:
    width, height = struct.unpack_from(">II", png, 16)
    idat = b""
    off = 8
    while off + 8 <= len(png):
        length, kind = struct.unpack_from(">I4s", png, off)
        if kind == b"IDAT":
            idat += png[off + 8:off + 8 + length]
        off += 12 + length
    raw = zlib.decompress(idat)
    stride = width * 4
    pixels = b"".join(
        raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
        for y in range(height)
    )
    return width, height, pixels


def make_car(width=60, bgra=(200, 100, 50, 255),
             icon_name=b"AppIcon", identifier=6849) -> bytes:
    """最小 BOMStore：facet 名/属性、KEYFORMAT、key、ISTC rendition。
    像素带用 bvx- 未压缩块，行带 16 字节对齐填充。"""
    stride = width * 4 + 16
    band = b"".join(
        bytes(bgra) * width + b"\xEE" * 16 for _ in range(width))
    stream = b"bvx-" + struct.pack("<I", len(band)) + band + b"bvx$"
    kcbc = b"KCBC" + struct.pack(
        "<4I", 0, 0, width, len(stream)) + stream
    mlec = b"MLEC" + struct.pack("<3I", 3, 4, 1) + kcbc
    header = bytearray(184)
    header[0:4] = b"ISTC"
    struct.pack_into("<I", header, 4, 1)
    struct.pack_into("<2I", header, 12, width, width)
    struct.pack_into("<I", header, 20, 100)
    header[24:28] = b"BGRA"
    header[40:40 + len(b"icon.png")] = b"icon.png"
    istc = bytes(header) + mlec
    key_format = [7, 13, 12, 15, 16, 9, 8, 17, 1, 2]
    tmfk = b"tmfk" + struct.pack(
        "<2I", 0, len(key_format)) + struct.pack(
        f"<{len(key_format)}I", *key_format)
    # appearance0, ?, scale2, idiom1, subtype0, size5, gamut0,
    # identifier, element85, part220
    key = struct.pack(
        "<10H", 0, 0, 2, 1, 0, 5, 0, identifier, 85, 220)
    facet_attrs = struct.pack("<IH", 0, 3) + struct.pack(
        "<6H", 1, 85, 2, 220, 17, identifier)
    blocks = [
        b"",
        icon_name,
        facet_attrs,
        tmfk,
        key,
        istc,
    ]
    # 布局：BOM 头 32 + 块数据（16 对齐）+ vars + index
    offsets = []
    pos = 512
    body = bytearray()
    for block in blocks:
        if not block:
            offsets.append((0, 0))
            continue
        pad = (16 - (pos % 16)) % 16
        body += b"\0" * pad
        pos += pad
        offsets.append((pos, len(block)))
        body += block
        pos += len(block)
    variables = struct.pack(">I", 1) + struct.pack(
        ">IB", 3, len(b"KEYFORMAT")) + b"KEYFORMAT"
    vars_offset = 512 + len(body)
    index_offset = vars_offset + len(variables)
    index = struct.pack(">I", len(blocks)) + b"".join(
        struct.pack(">2I", addr, length) for addr, length in offsets)
    head = b"BOMStore" + struct.pack(
        ">6I", 1, len(blocks), index_offset, len(index),
        vars_offset, len(variables))
    return head + b"\0" * (512 - len(head)) + bytes(body) \
        + variables + index


def make_ipa(path: Path, *, icon_files=None, car=None, cgbi=False):
    primary = {"CFBundleIconName": "AppIcon"}
    if icon_files:
        primary["CFBundleIconFiles"] = icon_files
    info = {
        "CFBundleIdentifier": "com.example.caricon",
        "CFBundleDisplayName": "CarIcon",
        "CFBundleName": "CarIcon",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "CFBundleExecutable": "CarIcon",
        "CFBundleIcons": {"CFBundlePrimaryIcon": primary},
    }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/CarIcon.app/Info.plist", plistlib.dumps(info))
        z.writestr(
            "Payload/CarIcon.app/CarIcon", b"\xcf\xfa\xed\xfe" + b"\0" * 64)
        if car is not None:
            z.writestr("Payload/CarIcon.app/Assets.car", car)
        if cgbi:
            z.writestr(
                "Payload/CarIcon.app/AppIcon60x60@2x.png", make_cgbi(120, 120))
    return path


class CgbiTest(unittest.TestCase):
    def test_convert_cgbi_swaps_channels(self):
        png = convert_cgbi_png(make_cgbi(4, 4, (10, 20, 30, 255)))
        self.assertIsNotNone(png)
        width, height, pixels = decode_png_rgba(png)
        self.assertEqual((width, height), (4, 4))
        self.assertEqual(pixels[:4], bytes((30, 20, 10, 255)))

    def test_convert_cgbi_rejects_garbage(self):
        self.assertIsNone(convert_cgbi_png(b"not png"))
        self.assertIsNone(convert_cgbi_png(b""))


class LzfseTest(unittest.TestCase):
    def test_bvx2_real_stream(self):
        stream = base64.b64decode(Bvx2Fixture)
        out = lzfse_decompress(stream, 0, len(stream))
        self.assertEqual(len(out), 44160)
        self.assertEqual(
            hashlib.sha256(out).hexdigest(),
            "a923f283affd34e6614b49ece417ea6841e26125d05ad171211331a361595e0e",
        )
        self.assertEqual(out[:4], bytes.fromhex("fef0e3ff"))


class AssetCarTest(unittest.TestCase):
    def test_extract_car_icon(self):
        png = extract_car_icon(make_car(), "AppIcon")
        self.assertIsNotNone(png)
        width, height, pixels = decode_png_rgba(png)
        self.assertEqual((width, height), (60, 60))
        # BGRA(200,100,50) -> RGBA(50,100,200)
        self.assertEqual(pixels[:4], bytes((50, 100, 200, 255)))

    def test_extract_car_icon_wrong_name_falls_back(self):
        # 图标名对不上 facet 时按 part=220 兜底仍能拿到
        self.assertIsNotNone(extract_car_icon(make_car(), "NoSuchIcon"))

    def test_extract_car_icon_garbage(self):
        self.assertIsNone(extract_car_icon(b"garbage", "AppIcon"))
        self.assertIsNone(extract_car_icon(b"", "AppIcon"))


class ImportIconTest(unittest.TestCase):
    def test_import_icon_only_in_assets_car(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = make_ipa(Path(tmp) / "car.ipa", car=make_car())
            info = inspect_upload(ipa)
            self.assertTrue(info.icon.startswith("data:image/png;base64,"))

    def test_import_cgbi_loose_icon(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = make_ipa(
                Path(tmp) / "cgbi.ipa",
                icon_files=["AppIcon60x60"], cgbi=True)
            info = inspect_upload(ipa)
            self.assertTrue(info.icon.startswith("data:image/png;base64,"))

    def test_already_imported_backfills_icon(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            ipa = make_ipa(Path(tmp) / "car.ipa", car=make_car())
            temp = Path(tmp) / "up.tmp"
            temp.write_bytes(ipa.read_bytes())
            record = registry.add_upload(temp, inspect_upload(ipa))
            self.assertTrue(record.icon)
            # 模拟旧版登记：图标为空，落盘后重开应自动补
            data = json.loads((Path(tmp) / "apps.json").read_text())
            data["apps"][0]["icon"] = ""
            (Path(tmp) / "apps.json").write_text(json.dumps(data))
            reopened = AppRegistry(Path(tmp))
            snap = reopened.snapshot()
            self.assertTrue(
                snap["pending"][0]["icon"].startswith(
                    "data:image/png;base64,"))
            # 补的图标已落盘
            data = json.loads((Path(tmp) / "apps.json").read_text())
            self.assertTrue(data["apps"][0]["icon"])


if __name__ == "__main__":
    unittest.main()
