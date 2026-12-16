"""Just enough DER for CSRs, certificates, PKCS#12 and CMS: an encoder and a
reader that walks TLVs."""

import calendar
import time as _time


def length(n):
    if n < 0x80:
        return bytes((n,))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(raw),)) + raw


def tlv(tag, content):
    content = bytes(content)
    return bytes((tag,)) + length(len(content)) + content


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def set_of(*parts):
    return tlv(0x31, b"".join(parts))


def int_bytes(big_endian):
    v = bytes(big_endian).lstrip(b"\0")
    if not v or v[0] & 0x80:
        v = b"\0" + v
    return tlv(0x02, v)


def integer(n):
    return int_bytes(n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big"))


def oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray((parts[0] * 40 + parts[1],))
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


def null():
    return b"\x05\x00"


def utf8(s):
    return tlv(0x0C, s.encode())


def printable(s):
    return tlv(0x13, s.encode())


def octets(b):
    return tlv(0x04, b)


def bits(b):
    return tlv(0x03, b"\0" + bytes(b))


def ctx(n, content):
    """[n] EXPLICIT / constructed context tag."""
    return tlv(0xA0 | n, content)


def utc_time(unix):
    return tlv(0x17, _time.strftime("%y%m%d%H%M%SZ", _time.gmtime(unix)).encode())


class Tlv:
    __slots__ = ("tag", "raw", "content")

    def __init__(self, tag, raw, content):
        self.tag, self.raw, self.content = tag, raw, content


def read(data):
    """(Tlv, rest). Raises ValueError on bad DER."""
    data = memoryview(data) if not isinstance(data, memoryview) else data
    if len(data) < 2:
        raise ValueError("truncated DER")
    tag = data[0]
    if data[1] & 0x80 == 0:
        n, header = data[1], 2
    else:
        k = data[1] & 0x7F
        if k == 0 or k > 4 or len(data) < 2 + k:
            raise ValueError("bad DER length")
        n, header = int.from_bytes(bytes(data[2:2 + k]), "big"), 2 + k
    end = header + n
    if end > len(data):
        raise ValueError("truncated DER")
    return Tlv(tag, bytes(data[:end]), bytes(data[header:end])), data[end:]


def children(content):
    out = []
    rest = memoryview(content)
    while len(rest):
        t, rest = read(rest)
        out.append(t)
    return out


def time(t):
    """UTCTime or GeneralizedTime as unix seconds, or None."""
    try:
        text = t.content.decode()
        if not text.endswith("Z"):
            return None
        text = text[:-1]
        if t.tag == 0x17:
            y = int(text[:2])
            year, rest = (2000 + y if y < 50 else 1900 + y), text[2:]
        elif t.tag == 0x18:
            year, rest = int(text[:4]), text[4:]
        else:
            return None
        mo, d, h, mi, s = (int(rest[i:i + 2]) for i in range(0, 10, 2))
        return calendar.timegm((year, mo, d, h, mi, s, 0, 0, 0))
    except (ValueError, UnicodeDecodeError):
        return None


class CertInfo:
    """The parts of an X.509 certificate signing needs: full encodings of
    serial (INTEGER), issuer and subject (Names) and SubjectPublicKeyInfo,
    and notBefore/notAfter as unix seconds (0 when unreadable)."""

    def __init__(self, serial, issuer, subject, spki, not_before, not_after):
        self.serial, self.issuer, self.subject, self.spki = serial, issuer, subject, spki
        self.not_before, self.not_after = not_before, not_after


def cert_info(der):
    cert, _ = read(der)
    parts = children(cert.content)
    if len(parts) < 3:
        raise ValueError("not a certificate")
    tbs = children(parts[0].content)
    off = 1 if tbs and tbs[0].tag == 0xA0 else 0
    if len(tbs) < off + 6:
        raise ValueError("short certificate")
    validity = children(tbs[off + 3].content)
    at = lambda i: (time(validity[i]) or 0) if len(validity) > i else 0
    return CertInfo(tbs[off].raw, tbs[off + 2].raw, tbs[off + 4].raw, tbs[off + 5].raw, at(0), at(1))


def name_value(name, dotted):
    """The first value of `dotted` inside a Name (2.5.4.3 = CN), as text."""
    want = oid(dotted)
    try:
        n, _ = read(name)
        for rdn in children(n.content):
            for atv in children(rdn.content):
                kv = children(atv.content)
                if len(kv) == 2 and kv[0].raw == want:
                    return kv[1].content.decode("utf-8", "replace")
    except ValueError:
        pass
    return None
