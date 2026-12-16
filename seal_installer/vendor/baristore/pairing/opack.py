"""OPACK, Apple's compact binary encoding, for the dictionaries of pair-setup
M5/M6. Python values: bool, int, float, str, bytes, list, dict.

Decoding keeps a back-reference table: every out-of-line scalar (sized
integer, real, string, data) is interned the first time it appears, and tags
0xA0..0xC4 point back into it (a device sends one when its `name` equals its
`model`). Inline integers and collections are never interned (as idevice,
MIT, documents)."""

import struct


def _len(out, n, inline, ladder):
    if n <= 0x20:
        out.append(inline + n)
    elif n <= 0xFF:
        out += bytes((ladder[0], n))
    elif n <= 0xFFFF:
        out += bytes((ladder[1],)) + n.to_bytes(2, "little")
    elif n <= 0xFFFFFFFF:
        out += bytes((ladder[2],)) + n.to_bytes(4, "little")
    else:
        out += bytes((ladder[3],)) + n.to_bytes(8, "little")


def _enc(v, out):
    if v is True:
        out.append(0x01)
    elif v is False:
        out.append(0x02)
    elif isinstance(v, int):
        if v <= 0x27:
            out.append(v + 8)
        elif v <= 0xFF:
            out += bytes((0x30, v))
        elif v <= 0xFFFF:
            out += bytes((0x31,)) + v.to_bytes(2, "little")
        elif v <= 0xFFFFFFFF:
            out += bytes((0x32,)) + v.to_bytes(4, "little")
        else:
            out += bytes((0x33,)) + v.to_bytes(8, "little")
    elif isinstance(v, float):
        out += bytes((0x36,)) + struct.pack("<d", v)
    elif isinstance(v, str):
        raw = v.encode()
        _len(out, len(raw), 0x40, (0x61, 0x62, 0x63, 0x64))
        out += raw
    elif isinstance(v, (bytes, bytearray)):
        _len(out, len(v), 0x70, (0x91, 0x92, 0x93, 0x94))
        out += v
    elif isinstance(v, list):
        out.append(0xD0 + len(v) if len(v) < 15 else 0xDF)
        for item in v:
            _enc(item, out)
        if len(v) >= 15:
            out.append(0x03)
    elif isinstance(v, dict):
        out.append(0xE0 + len(v) if len(v) < 15 else 0xEF)
        for key, item in v.items():
            _enc(key, out)
            _enc(item, out)
        if len(v) >= 15:
            out.append(0x03)
    else:
        out.append(0x04)


def encode(value):
    out = bytearray()
    _enc(value, out)
    return bytes(out)


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.objects = []

    def take(self, n):
        end = self.pos + n
        if end > len(self.data):
            raise ValueError("truncated OPACK")
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def uint(self, size):
        return int.from_bytes(self.take(size), "little")

    def remember(self, kind, value):
        if (kind, value) not in self.objects:
            self.objects.append((kind, value))
        return value

    def sized_len(self, tag, inline):
        u8_tag = inline + 0x21
        if tag < u8_tag:
            return tag - inline
        size = {0: 1, 1: 2, 2: 4, 3: 8}.get(tag - u8_tag)
        if size is None:
            raise ValueError("bad OPACK length tag 0x%02x" % tag)
        return self.uint(size)

    def lookup(self, index):
        if index >= len(self.objects):
            raise ValueError("OPACK back-reference %d out of range (%d seen)" % (index, len(self.objects)))
        return self.objects[index][1]

    def peek(self):
        if self.pos >= len(self.data):
            raise ValueError("unterminated OPACK collection")
        return self.data[self.pos]

    def value(self):
        tag = self.take(1)[0]
        if tag == 0x01:
            return True
        if tag == 0x02:
            return False
        if 0x08 <= tag <= 0x2F:
            return tag - 8
        if 0x30 <= tag <= 0x33:
            return self.remember("int", self.uint(1 << (tag - 0x30)))
        if tag == 0x35:
            return self.remember("real", struct.unpack("<f", self.take(4))[0])
        if tag == 0x36:
            return self.remember("real", struct.unpack("<d", self.take(8))[0])
        if 0x40 <= tag <= 0x64:
            n = self.sized_len(tag, 0x40)
            return self.remember("str", bytes(self.take(n)).decode())
        if 0x70 <= tag <= 0x94:
            n = self.sized_len(tag, 0x70)
            return self.remember("data", bytes(self.take(n)))
        if 0xA0 <= tag <= 0xC0:
            return self.lookup(tag - 0xA0)
        if 0xC1 <= tag <= 0xC4:
            return self.lookup(self.uint(1 << (tag - 0xC1)))
        if 0xD0 <= tag <= 0xDF:
            items = []
            if tag == 0xDF:
                while self.peek() != 0x03:
                    items.append(self.value())
                self.pos += 1
            else:
                for _ in range(tag - 0xD0):
                    items.append(self.value())
            return items
        if 0xE0 <= tag <= 0xEF:
            out = {}

            def entry():
                key = self.value()
                out[key if isinstance(key, str) else repr(key)] = self.value()

            if tag == 0xEF:
                while self.peek() != 0x03:
                    entry()
                self.pos += 1
            else:
                for _ in range(tag - 0xE0):
                    entry()
            return out
        raise ValueError("unsupported OPACK tag 0x%02x" % tag)


def decode(data):
    reader = _Reader(bytes(data))
    value = reader.value()
    if reader.pos != len(reader.data):
        raise ValueError("trailing bytes after OPACK value")
    return value
