"""Mach-O code signatures, written the way the device-verified Seal
signers did (and Apple's codesign does): an embedded SuperBlob with a
CodeDirectory v0x20400 (SHA-256, 16 KiB pages), the designated requirement,
XML + DER entitlements, and a detached CMS SignedData carrying Apple's
1.2.840.113635.100.9.1/.2 cdhash attributes."""

import hashlib
import plistlib
import struct
import time

from .. import crypto, der

PAGE_SHIFT = 14
PAGE = 1 << PAGE_SHIFT

LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_UUID = 0x1B
MH_EXECUTE = 2
CPU_ARCH_ABI64 = 0x01000000     # a fat slice's cputype: 64-bit code (arm64, x86_64)

CSMAGIC_REQUIREMENT = 0xFADE0C00
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

SLOT_CODEDIRECTORY = 0
SLOT_INFO = 1
SLOT_REQUIREMENTS = 2
SLOT_RESOURCES = 3
SLOT_ENTITLEMENTS = 5
SLOT_DER_ENTITLEMENTS = 7
SLOT_SIGNATURE = 0x10000

MOST_COMMANDS = 4 << 20     # the most of a Mach-O's load commands Seal reads

# The JIT requests an app makes of a debugger, as the little-endian words of
# their instructions: `brk #0xf00d` (StikDebug's universal.js) and `brk
# #0x69` (legacy.js). Found in an app's code when it is signed, they say how
# to answer its JIT when StikDebug's lists do not name it (device/jit.py).
JIT_REQUESTS = ((b"\xa0\x01\x3e\xd4", "universal"), (b"\x20\x0d\x20\xd4", "legacy"))

THIN = b"\xcf\xfa\xed\xfe"
MACHO_MAGICS = (THIN, b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe",
                b"\xca\xfe\xba\xbf")


class SignError(Exception):
    pass


class Identity:
    """What signs: the leaf certificate (DER), its chain, the key, the team."""

    def __init__(self, leaf, chain, key, team, common_name):
        self.leaf, self.chain, self.key, self.team, self.common_name = leaf, chain, key, team, common_name


class Target:
    """Per-binary inputs: identifier, entitlements (dict or None), the
    Info.plist and CodeResources bytes it seals (or None); `requests`, a set
    the kinds of JIT request found in its code are added to (or None)."""

    def __init__(self, identifier, entitlements=None, info_plist=None, code_resources=None, requests=None):
        self.identifier, self.entitlements = identifier, entitlements
        self.info_plist, self.code_resources, self.requests = info_plist, code_resources, requests


def jit_requests(page, found):
    """Adds to `found` the kinds of JIT request (JIT_REQUESTS) whose
    instruction is in `page`, a piece of code that starts at a 4-byte
    boundary."""
    for word, kind in JIT_REQUESTS:
        at = -1 if kind in found else page.find(word)
        while at >= 0 and at & 3:
            at = page.find(word, at + 1)
        if at >= 0:
            found.add(kind)


def is_thin(data):
    """A thin little-endian 64-bit Mach-O: signed as its bytes stream past
    (`sign_thin`); other kinds are signed in memory."""
    return data[:4] == THIN


def is_macho(data):
    return data[:4] in MACHO_MAGICS


def _le32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def _le64(d, o):
    return struct.unpack_from("<Q", d, o)[0]


class _Segment:
    def __init__(self, vmsize, fileoff, filesize, cmd_offset):
        self.vmsize, self.fileoff, self.filesize, self.cmd_offset = vmsize, fileoff, filesize, cmd_offset


class Thin:
    """A thin Mach-O's header: its first bytes (`read_head`) and its size."""

    def __init__(self, head, length):
        if len(head) < 32:
            raise SignError("truncated Mach-O")
        if is_32bit(head):
            raise SignError("this IPA contains a 32-bit binary; iOS 27 cannot run it")
        if head[:4] != THIN:
            raise SignError("not a little-endian 64-bit Mach-O")
        self.head, self.len = head, length
        self.filetype, self.ncmds, self.sizeofcmds = _le32(head, 12), _le32(head, 16), _le32(head, 20)
        end = 32 + self.sizeofcmds
        if end > len(head):
            raise SignError("Mach-O load commands run past the file")
        text = linkedit = None
        last, first_section, self.signature, self.uuid = 0, None, None, None
        off = 32
        for _ in range(self.ncmds):
            if off + 8 > end:
                raise SignError("truncated load command")
            cmd, size = _le32(head, off), _le32(head, off + 4)
            if size < 8 or off + size > end:
                raise SignError("bad load command size")
            if cmd == LC_SEGMENT_64:
                name = bytes(head[off + 8:off + 24])
                seg = _Segment(_le64(head, off + 32), _le64(head, off + 40), _le64(head, off + 48), off)
                if seg.filesize > 0:
                    last = max(last, seg.fileoff)
                for i in range(_le32(head, off + 64)):
                    s = off + 72 + i * 80
                    if s + 80 > off + size:
                        break
                    o = _le32(head, s + 48)
                    if o:
                        first_section = o if first_section is None else min(first_section, o)
                if name.startswith(b"__TEXT\0"):
                    text = seg
                elif name.startswith(b"__LINKEDIT\0"):
                    linkedit = seg
            elif cmd == LC_CODE_SIGNATURE and size >= 16:
                self.signature = (off, _le32(head, off + 8), _le32(head, off + 12))
            elif cmd == LC_UUID and size >= 24:
                self.uuid = bytes(head[off + 8:off + 24]).hex().upper()
            off += size
        if text is None:
            raise SignError("no __TEXT segment")
        if linkedit is None:
            raise SignError("no __LINKEDIT segment")
        self.text, self.linkedit, self.last_fileoff, self.first_section = text, linkedit, last, first_section

    def code_end(self):
        if self.linkedit.fileoff != self.last_fileoff:
            raise SignError("__LINKEDIT is not the last segment; this binary cannot be re-signed safely")
        linkedit_end = self.linkedit.fileoff + self.linkedit.filesize
        if linkedit_end > self.len:
            raise SignError("the binary ends inside __LINKEDIT")
        if self.signature:
            _, dataoff, datasize = self.signature
            if not self.linkedit.fileoff <= dataoff <= self.len or datasize < 0 \
                    or dataoff + datasize > self.len:
                raise SignError("the existing signature runs past the binary")
            # Real IPAs (WeChat among them) carry bytes after the old
            # signature: page padding inside __LINKEDIT, a fat slice
            # padded to its alignment, or appended junk. Re-signing
            # replaces everything from the old signature on, so the
            # code ends where the old signature starts; trailing bytes
            # are dropped instead of refusing the whole app.
            return dataoff
        # Same for unsigned binaries with trailing padding/junk after
        # __LINKEDIT: the new signature goes at the segment end.
        return linkedit_end

    def patched(self, dataoff, datasize):
        """The head with the load commands announcing a signature of
        `datasize` bytes at `dataoff`."""
        d = bytearray(self.head)
        if self.signature:
            off = self.signature[0]
            struct.pack_into("<II", d, off + 8, dataoff, datasize)
        else:
            at = 32 + self.sizeofcmds
            if self.first_section is None or self.first_section < at + 16 or len(d) < at + 16:
                raise SignError("no room for a signature load command")
            struct.pack_into("<II", d, 16, self.ncmds + 1, self.sizeofcmds + 16)
            struct.pack_into("<IIII", d, at, LC_CODE_SIGNATURE, 16, dataoff, datasize)
        size = (dataoff - self.linkedit.fileoff) + datasize
        vmsize = max(self.linkedit.vmsize, (size + 16383) & ~16383)
        c = self.linkedit.cmd_offset
        struct.pack_into("<Q", d, c + 32, vmsize)
        struct.pack_into("<Q", d, c + 48, size)
        return bytes(d)


def macho_uuid(data):
    """The UUID of a thin Mach-O (its first bytes are enough)."""
    try:
        return Thin(data, len(data)).uuid
    except SignError:
        return None


def read_exact(f, n):
    """Up to `n` bytes, fewer only at the end."""
    parts, got = [], 0
    while got < n:
        piece = f.read(n - got)
        if not piece:
            break
        parts.append(piece)
        got += len(piece)
    return b"".join(parts)


def read_head(f, length, first=b""):
    """A thin Mach-O's first bytes, from `f` (at its start, after `first`;
    `length` bytes in all): a page at least, and its load commands with room
    for one more."""
    head = bytes(first)
    want = min(length, PAGE)
    if len(head) < want:
        head += read_exact(f, want - len(head))
    if len(head) >= 24:
        commands = min(32 + _le32(head, 20) + 16, length, MOST_COMMANDS)
        if len(head) < commands:
            head += read_exact(f, commands - len(head))
    return head


def _blob(magic, payload):
    return struct.pack(">II", magic, len(payload) + 8) + payload


def _padded(raw):
    out = struct.pack(">I", len(raw)) + raw
    return out + b"\0" * (-len(out) % 4)


def requirements(identifier, common_name):
    """identifier "X" and anchor apple generic and certificate
    leaf[subject.CN] = "CN" and certificate 1[field.1.2.840.113635.100.6.2.1]
    exists"""
    wwdr = bytes((0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x02, 0x01))
    w = lambda *v: struct.pack(">%dI" % len(v), *v)
    e = (w(1) + w(6, 2) + _padded(identifier.encode()) + w(6, 15) + w(6, 11, 0) + _padded(b"subject.CN") + w(1)
         + _padded(common_name.encode()) + w(14, 1) + _padded(wwdr) + w(0))
    inner = _blob(CSMAGIC_REQUIREMENT, e)
    return w(CSMAGIC_REQUIREMENTS, 20 + len(inner), 1, 3, 20) + inner


def plist_xml(value):
    """XML plist, keys sorted (recursively), as codesign writes plists."""
    return plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=True)


def _der_value(v):
    if isinstance(v, bool):
        return der.tlv(0x01, b"\xff" if v else b"\0")
    if isinstance(v, str):
        return der.utf8(v)
    if isinstance(v, int):
        if v < 0:
            raise SignError("negative entitlement integer")
        return der.integer(v)
    if isinstance(v, (bytes, bytearray)):
        return der.octets(v)
    if isinstance(v, list):
        return der.tlv(0x30, b"".join(_der_value(i) for i in v))
    if isinstance(v, dict):
        return der.tlv(0xB0, _der_entries(v))
    raise SignError("entitlement value %r cannot be encoded" % (v,))


def _der_entries(d):
    return b"".join(der.seq(der.utf8(k), _der_value(d[k])) for k in sorted(d))


def der_entitlements(d):
    return der.tlv(0x70, der.integer(1) + der.tlv(0xB0, _der_entries(d)))


def code_directory(identifier, team, code_limit, specials, pages, exec_base, exec_limit, exec_flags):
    ident = identifier.encode() + b"\0"
    team_bytes = team.encode() + b"\0" if team else b""
    highest = max(specials) if specials else 0
    header = 0x58
    team_offset = header + len(ident) if team else 0
    hash_offset = header + len(ident) + len(team_bytes) + highest * 32
    total = hash_offset + len(pages) * 32
    d = struct.pack(">9I", CSMAGIC_CODEDIRECTORY, total, 0x20400, 0, hash_offset, header, highest, len(pages),
                    code_limit)
    d += bytes((32, 2, 0, PAGE_SHIFT)) + struct.pack(">4I", 0, 0, team_offset, 0)
    d += struct.pack(">4Q", 0, exec_base, exec_limit, exec_flags)
    d += ident + team_bytes
    d += b"".join(specials.get(slot, b"\0" * 32) for slot in range(highest, 0, -1))
    return d + b"".join(pages)


def superblob(blobs):
    blobs = sorted(blobs, key=lambda b: b[0])
    index_size = 12 + 8 * len(blobs)
    index, body = b"", b""
    for slot, payload in blobs:
        index += struct.pack(">II", slot, index_size + len(body))
        body += payload
    return struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, index_size + len(body), len(blobs)) + index + body


def _attribute(oid, *values):
    return der.seq(der.oid(oid), der.set_of(*values))


def _algorithm(oid):
    return der.seq(der.oid(oid), der.null())


def cms(cd, identity, sign=True):
    """Detached CMS SignedData over the CodeDirectory. `sign` False: the same
    structure with a blank signature, to learn its size without the RSA
    operation (an RSA signature is as long as the key, the time a
    fixed-width UTCTime: the size never depends on what is signed)."""
    digest = hashlib.sha256(cd).digest()
    info = der.cert_info(identity.leaf)
    issuer_and_serial = der.seq(info.issuer, info.serial)
    cdhashes = plist_xml({"cdhashes": [digest[:20]]})
    attributes = sorted([
        _attribute("1.2.840.113549.1.9.3", der.oid("1.2.840.113549.1.7.1")),
        _attribute("1.2.840.113549.1.9.5", der.utc_time(int(time.time()))),
        _attribute("1.2.840.113549.1.9.4", der.octets(digest)),
        _attribute("1.2.840.113635.100.9.2", der.seq(der.oid("2.16.840.1.101.3.4.2.1"), der.octets(digest))),
        _attribute("1.2.840.113635.100.9.1", der.octets(cdhashes)),
    ])
    signed = der.set_of(*attributes)
    signature = crypto.rsa_sign_sha256(identity.key, signed) if sign else b"\0" * ((identity.key.key_size + 7) // 8)
    signer = der.seq(der.integer(1), issuer_and_serial, _algorithm("2.16.840.1.101.3.4.2.1"),
                     der.ctx(0, b"".join(attributes)), _algorithm("1.2.840.113549.1.1.1"), der.octets(signature))
    certs = sorted([identity.leaf] + list(identity.chain))
    signed_data = der.seq(der.integer(1), der.set_of(_algorithm("2.16.840.1.101.3.4.2.1")),
                          der.seq(der.oid("1.2.840.113549.1.7.1")), der.ctx(0, b"".join(certs)), der.set_of(signer))
    return der.seq(der.oid("1.2.840.113549.1.7.2"), der.ctx(0, signed_data))


def sign_thin(f, length, target, identity, out, first=b""):
    """Signs one architecture in one pass, as its `length` bytes come from
    `f` (`first` already read from it), writing the signed file to `out` as
    it goes; returns the signature (its SuperBlob). The signature's size is
    known before any page is hashed (the CMS has the same size whatever it
    signs), so the header that announces it is written first, every page
    hashed once on its way out, and one RSA signature made. Only the header
    and the page hashes are kept: a big binary is never whole in memory."""
    head = read_head(f, length, first)
    mach = Thin(head, length)
    code_end = mach.code_end()
    dataoff = (code_end + 15) & ~15
    sha = lambda b: hashlib.sha256(b).digest()
    req = requirements(target.identifier, identity.common_name)
    specials = {SLOT_REQUIREMENTS: sha(req)}
    if target.info_plist is not None:
        specials[SLOT_INFO] = sha(target.info_plist)
    if target.code_resources is not None:
        specials[SLOT_RESOURCES] = sha(target.code_resources)
    blobs = [(SLOT_REQUIREMENTS, req)]
    flags = 0
    ent = target.entitlements
    if ent is not None:
        xml = _blob(CSMAGIC_ENTITLEMENTS, plist_xml(ent))
        der_ent = _blob(CSMAGIC_DER_ENTITLEMENTS, der_entitlements(ent))
        specials[SLOT_ENTITLEMENTS], specials[SLOT_DER_ENTITLEMENTS] = sha(xml), sha(der_ent)
        blobs += [(SLOT_ENTITLEMENTS, xml), (SLOT_DER_ENTITLEMENTS, der_ent)]
    if mach.filetype == MH_EXECUTE:
        flags = 1
        if ent is not None:
            if ent.get("com.apple.private.amfi.can-load-cdhash") is True:
                flags |= 0x100
            if ent.get("com.apple.private.amfi.can-execute-cdhash") is True:
                flags |= 0x200
    exec_base, exec_limit = mach.text.fileoff, mach.text.fileoff + mach.text.filesize
    if dataoff > 0xFFFFFFFF:
        raise SignError("the binary is too big to sign")
    team = identity.team

    def directory(pages):
        return code_directory(target.identifier, team, dataoff, specials, pages, exec_base, exec_limit, flags)

    pages = (dataoff + PAGE - 1) // PAGE
    blank = directory([b"\0" * 32] * pages)
    wrapper_len = 8 + len(cms(blank, identity, False))
    size = (12 + 8 * (len(blobs) + 2) + len(blank) + wrapper_len + sum(len(b) for _, b in blobs) + 15) & ~15
    patched = mach.patched(dataoff, size)
    # The signed file up to its signature, a page at a time: the patched
    # head, the original's bytes after it up to `code_end`, zeros.
    head = memoryview(patched)[:min(len(patched), code_end)]
    body = max(0, code_end - len(patched))
    hashes = []
    for i in range(pages):
        want = min(dataoff - i * PAGE, PAGE)
        n = min(want, len(head))
        page = bytes(head[:n])
        head = head[n:]
        if n < want and body > 0:
            more = min(want - n, body)
            got = read_exact(f, more)
            if len(got) != more:
                raise SignError("the binary ends early")
            page += got
            body -= more
        if len(page) < want:
            page += b"\0" * (want - len(page))
        if target.requests is not None and exec_base < (i + 1) * PAGE and i * PAGE < exec_limit:
            jit_requests(page, target.requests)
        hashes.append(sha(page))
        out.write(page)
    cd = directory(hashes)
    blobs.append((SLOT_SIGNATURE, _blob(CSMAGIC_BLOBWRAPPER, cms(cd, identity, True))))
    blobs.append((SLOT_CODEDIRECTORY, cd))
    sb = superblob(blobs)
    sb += b"\0" * (-len(sb) % 16)
    if len(sb) != size:
        raise SignError("the signature of %s came out at %d bytes, not %d" % (target.identifier, len(sb), size))
    out.write(sb)
    return sb


class _Bytes:
    def __init__(self, data):
        self.data, self.at = memoryview(data), 0

    def read(self, n):
        piece = self.data[self.at:self.at + n]
        self.at += len(piece)
        return bytes(piece)


class _Collect:
    def __init__(self):
        self.parts = []

    def write(self, b):
        self.parts.append(b)


def _sign_in_memory(data, target, identity):
    out = _Collect()
    sign_thin(_Bytes(data), len(data), target, identity, out)
    return b"".join(out.parts)


def entitlements_in(signature):
    """The entitlements plist (bytes) in a code signature's SuperBlob, or
    None."""
    try:
        magic, _, count = struct.unpack_from(">III", signature, 0)
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            return None
        for i in range(min(count, 64)):
            slot, off = struct.unpack_from(">II", signature, 12 + i * 8)
            if slot == SLOT_ENTITLEMENTS:
                magic, length = struct.unpack_from(">II", signature, off)
                return signature[off + 8:off + length] if magic == CSMAGIC_ENTITLEMENTS else None
    except struct.error:
        pass
    return None


def fat_slices(head):
    """The slices a fat Mach-O's header lists, (cputype, cpusubtype, offset,
    size, align) each; raises SignError for a header that cannot be."""
    count = struct.unpack_from(">I", head, 4)[0] if len(head) >= 8 else 0
    if not 0 < count <= 16 or len(head) < 8 + count * 20:
        raise SignError("bad fat header")
    return [struct.unpack_from(">5I", head, 8 + i * 20) for i in range(count)]


def is_32bit(data):
    """A thin 32-bit Mach-O (armv7, armv7s, arm64_32, i386)."""
    return data[:4] in (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce")


def sign_macho(data, target, identity):
    """Signs a thin or fat (32-bit header) Mach-O in memory. A fat one's
    32-bit slices are left out, as `lipo -remove` would: iOS has run no
    32-bit code since iOS 11, and old tweak libraries carry an armv7 slice
    beside their arm64 one (issue #31: WeChat's libsubstrate.dylib was
    refused as "a 32-bit binary")."""
    if len(data) < 4:
        raise SignError("empty binary")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic == 0xCAFEBABF:
        raise SignError("64-bit fat binaries are not supported")
    if magic != 0xCAFEBABE:
        return _sign_in_memory(data, target, identity)
    slices = []
    for cpu, sub, off, size, align in fat_slices(data):
        if off + size > len(data):
            raise SignError("fat slice runs past the file")
        if not is_32bit(data[off:off + 4]):
            slices.append((cpu, sub, max(align, 4), _sign_in_memory(data[off:off + size], target, identity)))
    if not slices:
        raise SignError("this IPA contains a 32-bit binary; iOS 27 cannot run it")
    count = len(slices)
    pos = 8 + count * 20
    placed = []
    for _, _, align, d in slices:
        boundary = 1 << align
        pos = (pos + boundary - 1) & ~(boundary - 1)
        placed.append(pos)
        pos += len(d)
    out = bytearray(struct.pack(">II", 0xCAFEBABE, count))
    for (cpu, sub, align, d), at in zip(slices, placed):
        out += struct.pack(">5I", cpu, sub, at, len(d), align)
    for (_, _, _, d), at in zip(slices, placed):
        out += b"\0" * (at - len(out))
        out += d
    return bytes(out)
