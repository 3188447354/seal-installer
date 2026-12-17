"""Assets.car / CgBI 图标提取（纯 Python，无第三方依赖）。

很多 IPA 的图标只在 Assets.car 里（CFBundleIconName 指向
asset catalog），散装的 AppIcon*.png 则是 Apple 私有 CgBI PNG
（BGRA 预乘、raw deflate），浏览器都显示不了，页面只能灰字占位。
这里把两条路都接通：

- CgBI PNG 转标准 PNG（解 raw deflate、交换 B/R、反预乘）。
- Assets.car：解析 BOMStore 块表与 KEYFORMAT，按图标名找 facet
  identifier，挑 appearance=any 的 BGRA rendition，解 MLEC/KCBC
  分带里的 LZFSE（bvx2/bvx1/bvx-）像素，缩放后编码 PNG。

LZFSE 是 Apple 公开的压缩格式（BSD 许可参考实现）；这里按格式
规格独立实现解码器，只支持图标用到的块类型，全部输入都做
边界校验，解析失败返回 None，绝不抛到调用方。
"""

from __future__ import annotations

import struct
import zlib

MAX_CAR_BYTES = 128 * 1024 * 1024
MAX_ICON_PIXELS = 2048 * 2048
MAX_DECODED_BYTES = 64 * 1024 * 1024
_TARGET_SIZE = 180

# ---------------------------------------------------------------- PNG


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload))
        + kind
        + payload
        + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
    )


def encode_png_rgba(width: int, height: int, rgba: bytes) -> bytes:
    """RGBA8 像素编码为标准 PNG（每行 filter 0）。"""
    stride = width * 4
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw += rgba[y * stride:(y + 1) * stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + _png_chunk(b"IEND", b"")
    )


def _unpremultiply(channel: int, alpha: int) -> int:
    if alpha == 0:
        return 0
    if alpha == 255:
        return channel
    value = (channel * 255 + alpha // 2) // alpha
    return 255 if value > 255 else value


def _bgra_to_rgba(bgra: bytes) -> bytes:
    out = bytearray(len(bgra))
    for i in range(0, len(bgra) - 3, 4):
        b, g, r, a = bgra[i], bgra[i + 1], bgra[i + 2], bgra[i + 3]
        out[i] = _unpremultiply(r, a)
        out[i + 1] = _unpremultiply(g, a)
        out[i + 2] = _unpremultiply(b, a)
        out[i + 3] = a
    return bytes(out)


def _downscale_bgra(
    width: int, height: int, bgra: bytes, target: int
) -> tuple[int, int, bytes]:
    """预乘 BGRA 盒式平均缩到最长边 target（不放大）。"""
    longest = max(width, height)
    if longest <= target:
        return width, height, bgra
    new_w = max(1, round(width * target / longest))
    new_h = max(1, round(height * target / longest))
    out = bytearray(new_w * new_h * 4)
    for ny in range(new_h):
        y0 = ny * height // new_h
        y1 = max(y0 + 1, (ny + 1) * height // new_h)
        for nx in range(new_w):
            x0 = nx * width // new_w
            x1 = max(x0 + 1, (nx + 1) * width // new_w)
            sb = sg = sr = sa = 0
            for y in range(y0, y1):
                row = y * width * 4
                for x in range(x0, x1):
                    i = row + x * 4
                    sb += bgra[i]
                    sg += bgra[i + 1]
                    sr += bgra[i + 2]
                    sa += bgra[i + 3]
            count = (x1 - x0) * (y1 - y0)
            o = (ny * new_w + nx) * 4
            out[o] = sb // count
            out[o + 1] = sg // count
            out[o + 2] = sr // count
            out[o + 3] = sa // count
    return new_w, new_h, bytes(out)


def _bgra_png(width: int, height: int, bgra: bytes) -> bytes | None:
    if width <= 0 or height <= 0 or len(bgra) < width * height * 4:
        return None
    for target in (_TARGET_SIZE, 120, 90):
        w, h, scaled = _downscale_bgra(width, height, bgra, target)
        png = encode_png_rgba(w, h, _bgra_to_rgba(scaled))
        if len(png) <= 280 * 1024:
            return png
    return png


# ------------------------------------------------------------- CgBI PNG


def _unfilter_rows(raw: bytes, width: int, height: int, bpp: int) -> bytes | None:
    stride = width * bpp
    if len(raw) < height * (stride + 1):
        return None
    out = bytearray(height * stride)
    prev = bytes(stride)
    pos = 0
    for y in range(height):
        kind = raw[pos]
        pos += 1
        line = bytearray(raw[pos:pos + stride])
        pos += stride
        if kind == 0:
            pass
        elif kind == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif kind == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif kind == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif kind == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 0xFF
        else:
            return None
        out[y * stride:(y + 1) * stride] = line
        prev = bytes(line)
    return bytes(out)


def convert_cgbi_png(data: bytes) -> bytes | None:
    """Apple CgBI PNG 转标准 PNG；不是 CgBI/解析失败返回 None。"""
    try:
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return None
        ihdr = None
        idats: list[bytes] = []
        has_idot = False
        has_cgbi = False
        off = 8
        while off + 8 <= len(data):
            length, kind = struct.unpack(">I4s", data[off:off + 8])
            payload = data[off + 8:off + 8 + length]
            if len(payload) != length:
                return None
            if kind == b"CgBI":
                has_cgbi = True
            elif kind == b"IHDR":
                ihdr = payload
            elif kind == b"iDOT":
                has_idot = True
            elif kind == b"IDAT":
                idats.append(payload)
            elif kind == b"IEND":
                break
            off += 12 + length
        if not has_cgbi or ihdr is None or not idats:
            return None
        width, height, depth, color = struct.unpack(">IIBB", ihdr[:10])
        if depth != 8 or color not in (2, 6):
            return None
        if width <= 0 or height <= 0 or width * height > MAX_ICON_PIXELS:
            return None
        bpp = 4 if color == 6 else 3
        expected = height * (1 + width * bpp)
        raw = None
        attempts = []
        if has_idot and len(idats) > 1:
            attempts.append(("per-chunk", idats))
        attempts.append(("joined", [b"".join(idats)]))
        if len(idats) > 1 and not has_idot:
            attempts.append(("per-chunk", idats))
        for _name, chunks in attempts:
            try:
                parts = [
                    zlib.decompressobj(-15).decompress(chunk)
                    for chunk in chunks
                ]
            except zlib.error:
                continue
            joined = b"".join(parts)
            if len(joined) >= expected:
                raw = joined[:expected]
                break
        if raw is None:
            return None
        pixels = _unfilter_rows(raw, width, height, bpp)
        if pixels is None:
            return None
        if bpp == 3:
            bgra = bytearray(width * height * 4)
            for i in range(width * height):
                bgra[i * 4:i * 4 + 3] = pixels[i * 3:i * 3 + 3]
                bgra[i * 4 + 3] = 255
            pixels = bytes(bgra)
        return _bgra_png(width, height, pixels)
    except Exception:
        return None


# ---------------------------------------------------------------- LZFSE
# L/M/D 符号的 base 值与 extra bits（格式常量）。
_L_EXTRA = [0] * 16 + [2, 3, 5, 8]
_L_BASE = list(range(16)) + [16, 20, 28, 60]
_M_EXTRA = [0] * 16 + [3, 5, 8, 11]
_M_BASE = list(range(16)) + [16, 24, 56, 312]
_D_EXTRA = [0, 0, 0, 0] + [b for b in range(1, 16) for _ in range(4)]
_D_BASE = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76,
    92, 108, 124, 156, 188, 220, 252, 316, 380, 444, 508, 636, 764,
    892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092, 5116,
    6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572,
    28668, 32764, 40956, 49148, 57340, 65532, 81916, 98300, 114684,
    131068, 163836, 196604, 229372,
]
_FREQ_NBITS = [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14] * 2
_FREQ_VALUE = [
    0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1,
    0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1,
]


class _LzfseError(Exception):
    pass


def _clz32(value: int) -> int:
    return 32 - value.bit_length()


def _fse_table(nstates: int, freq: list[int], extra=None, base=None):
    if sum(freq) != nstates:
        raise _LzfseError("freq sum")
    table = []
    n_clz = _clz32(nstates)
    for symbol, f in enumerate(freq):
        if f == 0:
            continue
        if f < 0 or f > nstates:
            raise _LzfseError("freq")
        k = _clz32(f) - n_clz
        j0 = ((2 * nstates) >> k) - f
        for j in range(f):
            if j < j0:
                bits, delta = k, ((f + j) << k) - nstates
            else:
                bits, delta = k - 1, (j - j0) << (k - 1)
            if extra is None:
                table.append((bits, symbol, delta))
            else:
                table.append((bits, extra[symbol], delta, base[symbol]))
    if len(table) != nstates:
        raise _LzfseError("table size")
    return table


class _InStream:
    """FSE 后向位流：从 payload 尾部往前读，位序 MSB 先行。"""

    __slots__ = ("buf", "start", "pos", "accum", "nbits")

    def __init__(self, buf: bytes, start: int, end: int, nbits: int):
        if end <= start or not (-7 <= nbits <= 0):
            raise _LzfseError("stream init")
        self.buf = buf
        self.start = start
        take = min(8, end - start)
        self.pos = end - take
        # 末字节在最高位；payload 不足 8 字节时低位补零
        self.accum = int.from_bytes(
            buf[end - take:end], "little") << (8 * (8 - take))
        self.nbits = nbits + 64
        if self.accum >> self.nbits:
            raise _LzfseError("stream padding")

    def flush(self) -> None:
        add = (63 - self.nbits) & ~7
        if add <= 0:
            return
        nbytes = add // 8
        new_pos = self.pos - nbytes
        if new_pos < self.start:
            chunk = self.buf[self.start:self.pos]
            incoming = int.from_bytes(chunk, "little") if chunk else 0
            # 不足 add 位时靠高位对齐，低位是 payload 之前的零填充
            incoming <<= add - 8 * len(chunk)
            self.accum = (self.accum << add) | incoming
            self.pos = self.start
        else:
            incoming = int.from_bytes(
                self.buf[new_pos:self.pos], "little")
            self.accum = (self.accum << add) | (
                incoming & ((1 << add) - 1))
            self.pos = new_pos
        self.nbits += add

    def pull(self, n: int) -> int:
        if n == 0:
            return 0
        self.nbits -= n
        if self.nbits < 0:
            raise _LzfseError("stream underflow")
        result = self.accum >> self.nbits
        if self.nbits:
            self.accum &= (1 << self.nbits) - 1
        else:
            self.accum = 0
        return result


def _lzfse_block(
    buf: bytes, off: int, out: bytearray, prev_d: int
) -> tuple[int, int]:
    """解一个 LZFSE 块，输出追加到 out（匹配可引用此前全部输出）。
    返回 (下一块偏移, prev_d)。"""
    magic = buf[off:off + 4]
    if magic == b"bvx$":
        return off + 4, prev_d
    if magic == b"bvx-":
        if off + 8 > len(buf):
            raise _LzfseError("raw header")
        n = struct.unpack_from("<I", buf, off + 4)[0]
        if n > MAX_DECODED_BYTES or off + 8 + n > len(buf):
            raise _LzfseError("raw size")
        out += buf[off + 8:off + 8 + n]
        return off + 8 + n, prev_d
    if magic == b"bvx1":
        if off + 770 > len(buf):
            raise _LzfseError("v1 header")
        (n_raw, _n_payload, n_literals, n_matches, n_lit_payload,
         n_lmd_payload, literal_bits) = struct.unpack_from(
            "<7I", buf, off + 4)
        literal_bits = struct.unpack_from("<i", buf, off + 28)[0]
        lit_states = list(struct.unpack_from("<4H", buf, off + 32))
        lmd_bits = struct.unpack_from("<i", buf, off + 40)[0]
        l_state, m_state, d_state = struct.unpack_from(
            "<3H", buf, off + 44)
        freq = list(struct.unpack_from("<360H", buf, off + 50))
        header_size = 770
    elif magic == b"bvx2":
        if off + 32 > len(buf):
            raise _LzfseError("v2 header")
        n_raw = struct.unpack_from("<I", buf, off + 4)[0]
        v0, v1, v2 = struct.unpack_from("<3Q", buf, off + 8)

        def field(v: int, shift: int, bits: int) -> int:
            return (v >> shift) & ((1 << bits) - 1)

        n_literals = field(v0, 0, 20)
        n_lit_payload = field(v0, 20, 20)
        n_matches = field(v0, 40, 20)
        literal_bits = field(v0, 60, 3) - 7
        lit_states = [field(v1, i * 10, 10) for i in range(4)]
        n_lmd_payload = field(v1, 40, 20)
        lmd_bits = field(v1, 60, 3) - 7
        header_size = field(v2, 0, 32)
        l_state = field(v2, 32, 10)
        m_state = field(v2, 42, 10)
        d_state = field(v2, 52, 10)
        if header_size < 32 or off + header_size > len(buf):
            raise _LzfseError("v2 header size")
        freq = []
        p = off + 32
        src_end = off + header_size
        accum = 0
        accum_nbits = 0
        for _ in range(360):
            while p < src_end and accum_nbits + 8 <= 32:
                accum |= buf[p] << accum_nbits
                accum_nbits += 8
                p += 1
            idx = accum & 31
            nbits = _FREQ_NBITS[idx]
            value = _FREQ_VALUE[idx]
            if value == -1:
                if nbits == 8:
                    value = 8 + ((accum >> 4) & 0xF)
                else:
                    value = 24 + ((accum >> 4) & 0x3FF)
            if nbits > accum_nbits:
                raise _LzfseError("freq stream")
            freq.append(value)
            accum >>= nbits
            accum_nbits -= nbits
    else:
        raise _LzfseError("block magic")

    if n_raw > MAX_DECODED_BYTES:
        raise _LzfseError("raw too large")
    if n_literals > 4 * 10010 + 4 or n_matches > 10010 + 4:
        raise _LzfseError("counts")
    lit_start = off + header_size
    lit_end = lit_start + n_lit_payload
    lmd_end = lit_end + n_lmd_payload
    if lmd_end > len(buf):
        raise _LzfseError("payload bounds")
    if not (0 <= l_state < 64 and 0 <= m_state < 64
            and 0 <= d_state < 256):
        raise _LzfseError("lmd state")
    if any(not (0 <= s < 1024) for s in lit_states):
        raise _LzfseError("literal state")

    l_dec = _fse_table(64, freq[:20], _L_EXTRA, _L_BASE)
    m_dec = _fse_table(64, freq[20:40], _M_EXTRA, _M_BASE)
    d_dec = _fse_table(256, freq[40:104], _D_EXTRA, _D_BASE)
    lit_dec = _fse_table(1024, freq[104:])

    literals = bytearray(n_literals)
    if n_literals:
        stream = _InStream(buf, lit_start, lit_end, literal_bits)
        states = lit_states
        i = 0
        while i < n_literals:
            stream.flush()
            for j in range(4):
                if i >= n_literals:
                    break
                bits, symbol, delta = lit_dec[states[j]]
                states[j] = stream.pull(bits) + delta
                if not (0 <= states[j] < 1024):
                    raise _LzfseError("literal state step")
                literals[i] = symbol
                i += 1

    start_len = len(out)
    lit_pos = 0
    if n_matches:
        stream = _InStream(buf, lit_end, lmd_end, lmd_bits)
        pull = stream.pull
        for _ in range(n_matches):
            stream.flush()
            bits, vbits, delta, base = l_dec[l_state]
            l_state = pull(bits) + delta
            length_l = base + pull(vbits)
            bits, vbits, delta, base = m_dec[m_state]
            m_state = pull(bits) + delta
            length_m = base + pull(vbits)
            bits, vbits, delta, base = d_dec[d_state]
            d_state = pull(bits) + delta
            dist = base + pull(vbits)
            if not (0 <= l_state < 64 and 0 <= m_state < 64
                    and 0 <= d_state < 256):
                raise _LzfseError("lmd state step")
            if length_l:
                if lit_pos + length_l > n_literals:
                    raise _LzfseError("literal overrun")
                out += literals[lit_pos:lit_pos + length_l]
                lit_pos += length_l
            if dist == 0:
                dist = prev_d
            else:
                prev_d = dist
            if length_m:
                if dist == 0 or dist > len(out):
                    raise _LzfseError("match distance")
                start = len(out) - dist
                if dist >= length_m:
                    out += out[start:start + length_m]
                else:
                    pattern = bytes(out[start:])
                    repeats = (length_m + dist - 1) // dist
                    out += (pattern * repeats)[:length_m]
            if len(out) - start_len > n_raw:
                raise _LzfseError("output overrun")
    if len(out) - start_len != n_raw:
        raise _LzfseError("output size")
    return lmd_end, prev_d


def lzfse_decompress(buf: bytes, start: int, end: int) -> bytes:
    """解 [start,end) 的 LZFSE 流（到 bvx$ 或 end 为止）。"""
    out = bytearray()
    prev_d = 0
    off = start
    while off < end:
        if buf[off:off + 4] == b"bvx$":
            off += 4
            break
        off, prev_d = _lzfse_block(buf, off, out, prev_d)
        if len(out) > MAX_DECODED_BYTES:
            raise _LzfseError("decoded too large")
    return bytes(out)


# ------------------------------------------------------------ Assets.car


def _bom_blocks(data: bytes) -> tuple[list[tuple[int, int]], dict[str, int]]:
    if len(data) < 32 or data[:8] != b"BOMStore":
        raise ValueError("not BOMStore")
    _ver, _nblocks, ioff, _ilen, voff, vlen = struct.unpack_from(
        ">6I", data, 8)
    if ioff + 4 > len(data) or voff + vlen > len(data):
        raise ValueError("bom bounds")
    count = struct.unpack_from(">I", data, ioff)[0]
    if count > 1_000_000 or ioff + 4 + count * 8 > len(data):
        raise ValueError("bom index")
    blocks = []
    for i in range(count):
        addr, length = struct.unpack_from(">2I", data, ioff + 4 + i * 8)
        if length and addr + length > len(data):
            raise ValueError("bom block bounds")
        blocks.append((addr, length))
    variables: dict[str, int] = {}
    if vlen >= 4:
        nvars = struct.unpack_from(">I", data, voff)[0]
        pos = voff + 4
        for _ in range(min(nvars, 64)):
            if pos + 5 > voff + vlen:
                break
            index = struct.unpack_from(">I", data, pos)[0]
            name_len = data[pos + 4]
            name = data[pos + 5:pos + 5 + name_len]
            if len(name) != name_len:
                break
            variables[name.decode("ascii", "replace")] = index
            pos += 5 + name_len
    return blocks, variables


def _key_format(
    data: bytes, blocks: list[tuple[int, int]], variables: dict[str, int]
) -> list[int]:
    index = variables.get("KEYFORMAT")
    if index is not None and index < len(blocks):
        addr, length = blocks[index]
        chunk = data[addr:addr + length]
        if len(chunk) >= 12 and chunk[:4] == b"tmfk":
            count = struct.unpack_from("<I", chunk, 8)[0]
            if 0 < count <= 32 and 12 + count * 4 <= len(chunk):
                return list(struct.unpack_from(f"<{count}I", chunk, 12))
    # 常见顺序兜底：appearance, ?, scale, idiom, subtype, size,
    # gamut, identifier, element, part
    return [7, 13, 12, 15, 16, 9, 8, 17, 1, 2]


def _facet_identifier(
    data: bytes, blocks: list[tuple[int, int]], icon_name: str
) -> int | None:
    """facet 名块后跟属性块：u32 0, u16 count, (attr,value) 对。"""
    if not icon_name:
        return None
    wanted = icon_name.encode("utf-8", "replace")
    for i, (addr, length) in enumerate(blocks[:-1]):
        if length < len(wanted) or length > len(wanted) + 8:
            continue
        chunk = data[addr:addr + length]
        if chunk.split(b"\0")[0] != wanted:
            continue
        naddr, nlength = blocks[i + 1]
        if nlength < 6 or nlength > 256:
            continue
        attrs = data[naddr:naddr + nlength]
        count = struct.unpack_from("<H", attrs, 4)[0]
        if count > 32 or 6 + count * 4 > nlength:
            continue
        for j in range(count):
            attr, value = struct.unpack_from("<2H", attrs, 6 + j * 4)
            if attr == 17:
                return value
    return None


def _rendition_pixels(block: bytes, width: int, height: int) -> bytes | None:
    """ISTC rendition 的 MLEC/KCBC 分带像素（BGRA 原始字节）。"""
    # TLV 区之后是 MLEC；链接型 rendition（KLNI）没有像素。
    mlec = block.find(b"MLEC", 184, min(len(block), 8192))
    if mlec < 0 or mlec + 16 > len(block):
        return None
    count = struct.unpack_from("<I", block, mlec + 12)[0]
    if count == 0 or count > 64:
        return None
    pos = mlec + 16
    pixels = bytearray()
    rows_total = 0
    for _ in range(count):
        if pos + 20 > len(block) or block[pos:pos + 4] != b"KCBC":
            return None
        _z1, _z2, rows, clen = struct.unpack_from("<4I", block, pos + 4)
        start = pos + 20
        end = start + clen
        if rows == 0 or rows > height or end > len(block):
            return None
        try:
            band = lzfse_decompress(block, start, end)
        except Exception:
            return None
        # 行可能带对齐填充（rowBytes > width*4），逐行裁掉
        if len(band) % rows or len(band) // rows < width * 4:
            return None
        stride = len(band) // rows
        if stride == width * 4:
            pixels += band
        else:
            for row in range(rows):
                pixels += band[row * stride:row * stride + width * 4]
        rows_total += rows
        pos = end
    if rows_total != height or len(pixels) != width * height * 4:
        return None
    return bytes(pixels)


# rendition 像素格式 -> 通道顺序（统一转 BGRA 预乘）
_FORMAT_ORDER = {
    b"BGRA": (0, 1, 2, 3),
    b"WBGR": (0, 1, 2, 3),  # 宽色域 BGRA 变体，通道序相同
    b"RGBA": (2, 1, 0, 3),
    b"ARGB": (3, 2, 1, 0),
    b"ABGR": (1, 2, 3, 0),
}


def extract_car_icon(data: bytes, icon_name: str = "") -> bytes | None:
    """从 Assets.car 提取主图标 PNG；失败返回 None。"""
    try:
        if not data or len(data) > MAX_CAR_BYTES:
            return None
        blocks, variables = _bom_blocks(data)
        key_format = _key_format(data, blocks, variables)
        identifier = _facet_identifier(data, blocks, icon_name)

        candidates = []
        for i, (addr, length) in enumerate(blocks):
            if length < 300 or data[addr:addr + 4] != b"ISTC":
                continue
            if i == 0:
                continue
            kaddr, klen = blocks[i - 1]
            if klen != 2 * len(key_format):
                continue
            values = struct.unpack_from(
                f"<{len(key_format)}H", data, kaddr)
            attrs = dict(zip(key_format, values))
            width, height = struct.unpack_from("<2I", data, addr + 12)
            pixel_format = data[addr + 24:addr + 28]
            if width != height or not (29 <= width <= 2048):
                continue
            if pixel_format not in _FORMAT_ORDER:
                continue
            if attrs.get(7, 0) != 0:
                continue  # dark/tinted 变体不要
            part = attrs.get(2, 0)
            ident = attrs.get(17)
            if identifier is not None:
                if ident != identifier:
                    continue
            elif part != 220:
                continue
            # 链接型 rendition 没有 MLEC，直接跳过免得白解
            if data.find(b"MLEC", addr + 184,
                         min(addr + length, addr + 8192)) < 0:
                continue
            idiom = attrs.get(15, 0)
            gamut = attrs.get(8, 0)
            # 尺寸偏好：120~256 最小者（够清晰且解码快），
            # 其次更大者最小，再其次小于 120 最大者。
            if 120 <= width <= 256:
                size_rank = (0, width)
            elif width > 256:
                size_rank = (1, width)
            else:
                size_rank = (2, -width)
            rank = (
                0 if part == 220 else 1,
                0 if idiom == 1 else (1 if idiom == 0 else 2),
                gamut,
                size_rank,
            )
            candidates.append((rank, addr, length, width, pixel_format))
        candidates.sort(key=lambda item: item[0])
        for _rank, addr, length, width, pixel_format in candidates[:4]:
            pixels = _rendition_pixels(
                data[addr:addr + length], width, width)
            if pixels is None:
                continue
            order = _FORMAT_ORDER[pixel_format]
            if order != (0, 1, 2, 3):
                converted = bytearray(len(pixels))
                for i in range(0, len(pixels) - 3, 4):
                    for dst_ch, src_ch in enumerate(order):
                        converted[i + dst_ch] = pixels[i + src_ch]
                pixels = bytes(converted)
            png = _bgra_png(width, width, pixels)
            if png:
                return png
        if icon_name and identifier is not None:
            # 指定图标的 rendition 解不出（格式不支持等）：
            # 按 part=220 兜底找任意主图标，好过灰字占位。
            return extract_car_icon(data, "")
        return None
    except Exception:
        return None
