"""The signed IPA's zip writer: unchanged entries copied over compressed as
they were (Python's zipfile cannot copy an entry without inflating and
compressing it again), new ones deflated at level 1 as they are written,
Unix modes and symlinks kept, ZIP64 when the archive needs it."""

import struct
import time
import zlib

_LOCAL = 0x04034B50
_CENTRAL = 0x02014B50
_END = 0x06054B50
_END64 = 0x06064B50
_LOCATOR64 = 0x07064B50
_MAX32 = 0xFFFFFFFF


def _dos_time(t):
    year, month, day, hour, minute, second = t[:6]
    year = max(year, 1980)
    return ((hour << 11) | (minute << 5) | (second // 2)), (((year - 1980) << 9) | (month << 5) | day)


class _Record:
    def __init__(self, name, flags, method, dostime, dosdate, crc, csize, usize, offset, external, version):
        self.name, self.flags, self.method = name, flags, method
        self.dostime, self.dosdate, self.crc = dostime, dosdate, crc
        self.csize, self.usize, self.offset, self.external, self.version = csize, usize, offset, external, version


class _NewEntry:
    """A new entry being written: deflated (level 1) as it comes."""

    def __init__(self, writer, record, header_at):
        self.w, self.rec, self.header_at = writer, record, header_at
        self.deflate = zlib.compressobj(1, zlib.DEFLATED, -15)
        self.crc, self.usize, self.csize = 0, 0, 0

    def write(self, data):
        self.crc = zlib.crc32(data, self.crc)
        self.usize += len(data)
        out = self.deflate.compress(data)
        if out:
            self.csize += len(out)
            self.w.f.write(out)

    def close(self):
        out = self.deflate.flush()
        self.csize += len(out)
        self.w.f.write(out)
        if self.usize >= _MAX32 or self.csize >= _MAX32:
            raise ValueError("%s is too big for one zip entry" % self.rec.name.decode("utf-8", "replace"))
        end = self.w.f.tell()
        self.w.f.seek(self.header_at + 14)
        self.w.f.write(struct.pack("<III", self.crc, self.csize, self.usize))
        self.w.f.seek(end)
        self.rec.crc, self.rec.csize, self.rec.usize = self.crc, self.csize, self.usize
        self.w.records.append(self.rec)
        self.w.open_entry = None


class ZipWriter:
    def __init__(self, path):
        self.f = open(path, "wb", buffering=1 << 20)
        self.records = []
        self.open_entry = None

    def _local(self, rec, extra=b""):
        rec.offset = self.f.tell()
        self.f.write(struct.pack("<IHHHHHIIIHH", _LOCAL, rec.version, rec.flags, rec.method, rec.dostime,
                                 rec.dosdate, rec.crc, min(rec.csize, _MAX32), min(rec.usize, _MAX32), len(rec.name),
                                 len(extra)) + rec.name + extra)

    @staticmethod
    def _name(name):
        raw = name.encode("utf-8")
        return raw, 0x800 if not name.isascii() else 0

    def start(self, name, mode):
        """A new entry: write its bytes, then close() it."""
        raw, flags = self._name(name)
        dostime, dosdate = _dos_time(time.localtime())
        rec = _Record(raw, flags, 8, dostime, dosdate, 0, 0, 0, 0, (0o100000 | (mode & 0o7777)) << 16, 20)
        self._local(rec)
        self.open_entry = _NewEntry(self, rec, rec.offset)
        return self.open_entry

    def add(self, name, data, mode):
        e = self.start(name, mode)
        e.write(data)
        e.close()

    def symlink(self, name, target):
        raw, flags = self._name(name)
        data = target.encode("utf-8")
        dostime, dosdate = _dos_time(time.localtime())
        rec = _Record(raw, flags, 0, dostime, dosdate, zlib.crc32(data), len(data), len(data), 0,
                      0o120777 << 16, 20)
        self._local(rec)
        self.f.write(data)
        self.records.append(rec)

    def copy_raw(self, source, info):
        """Copies `info`'s entry from `source` (the original archive's file,
        opened for reading) without inflating it."""
        if info.flag_bits & 1:
            raise ValueError("%s is encrypted" % info.filename)
        source.seek(info.header_offset)
        head = source.read(30)
        if len(head) != 30 or struct.unpack_from("<I", head)[0] != _LOCAL:
            raise ValueError("bad local header for %s" % info.filename)
        name_len, extra_len = struct.unpack_from("<HH", head, 26)
        source.seek(info.header_offset + 30 + name_len + extra_len)
        raw, flags = self._name(info.filename)
        dostime, dosdate = _dos_time(info.date_time)
        big = info.compress_size >= _MAX32 or info.file_size >= _MAX32
        rec = _Record(raw, flags | (info.flag_bits & 0x6), info.compress_type, dostime, dosdate, info.CRC,
                      info.compress_size, info.file_size, 0, info.external_attr, 45 if big else 20)
        extra = struct.pack("<HHQQ", 1, 16, info.file_size, info.compress_size) if big else b""
        self._local(rec, extra)
        left = info.compress_size
        while left:
            piece = source.read(min(left, 1 << 20))
            if not piece:
                raise ValueError("%s ends early in the archive" % info.filename)
            self.f.write(piece)
            left -= len(piece)
        self.records.append(rec)

    def finish(self):
        """Writes the central directory; the archive's size."""
        start = self.f.tell()
        for r in self.records:
            fields = []
            usize, csize, offset = r.usize, r.csize, r.offset
            if usize >= _MAX32:
                fields.append(usize)
                usize = _MAX32
            if csize >= _MAX32:
                fields.append(csize)
                csize = _MAX32
            if offset >= _MAX32:
                fields.append(offset)
                offset = _MAX32
            extra = struct.pack("<HH%dQ" % len(fields), 1, 8 * len(fields), *fields) if fields else b""
            version = 45 if fields else r.version
            self.f.write(struct.pack("<IHHHHHHIIIHHHHHII", _CENTRAL, 0x0300 | version, version, r.flags, r.method,
                                     r.dostime, r.dosdate, r.crc, csize, usize, len(r.name), len(extra), 0, 0, 0,
                                     r.external, offset) + r.name + extra)
        end = self.f.tell()
        count, size = len(self.records), end - start
        if count >= 0xFFFF or size >= _MAX32 or start >= _MAX32:
            self.f.write(struct.pack("<IQHHIIQQQQ", _END64, 44, 0x032D, 45, 0, 0, count, count, size, start))
            self.f.write(struct.pack("<IIQI", _LOCATOR64, 0, end, 1))
            self.f.write(struct.pack("<IHHHHIIH", _END, 0, 0, 0xFFFF, 0xFFFF, _MAX32, _MAX32, 0))
        else:
            self.f.write(struct.pack("<IHHHHIIH", _END, 0, 0, count, count, size, start, 0))
        total = self.f.tell()
        self.f.close()
        return total

    def abort(self):
        try:
            self.f.close()
        except OSError:
            pass
