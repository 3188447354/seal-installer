"""RemoteXPC: XPC objects inside a minimal HTTP/2 client (no HPACK: every
HEADERS frame is empty). Used for RemoteServiceDiscovery, which hands out the
port of every service inside the tunnel, and for CoreDevice's services.

Handshake as jkcoxson/idevice performs it with iOS 17-27: SETTINGS (max
streams 100, window 1 MiB), WINDOW_UPDATE 983041, open stream 1, root message
{} (flags 0x1), open stream 3, reply init (0x400001), root 0x201, then the
"Handshake" dictionary with one fixed host UUID (iOS 27.2+ tears down a
tunnel's services when a second connection presents a different one).
Message id is always 1.

Large payloads (cryptexd's disk image) go as XPC file transfers: the message
names them (type 0x1A000, transfer id + size), then each is pushed on its own
stream (5, 7, …) after a preamble (flags 0x100001), honouring the peer's
HTTP/2 flow-control windows (as idevice's xpc/http2 do).

Values: None, bool, int (a non-negative one is sent as uint64, what cryptexd
and CoreDevice expect; I64 forces int64), float, bytes, str, uuid.UUID, list,
dict, Date and FileTransfer."""

import struct
import uuid

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 3, 4, 6, 7, 8
FLAG_ACK, END_HEADERS, END_STREAM = 1, 4, 1
DEFAULT_WINDOW = 65535
ROOT, REPLY = 1, 3
MAX_FRAME = 16384
WRAPPER_MAGIC = 0x29B00B92
PAYLOAD_MAGIC = 0x42133742


class XpcError(Exception):
    pass


class I64(int):
    """An int sent as int64 (plain non-negative ints go as uint64)."""


class U64(int):
    """An int that came as uint64."""


class Date(int):
    pass


class FileTransfer:
    """A payload pushed on its own stream after the message (cryptexd)."""

    def __init__(self, id, size):
        self.id, self.size = id, size

    def __eq__(self, other):
        return isinstance(other, FileTransfer) and (self.id, self.size) == (other.id, other.size)


def _pad(out):
    out += b"\0" * (-len(out) % 4)


def _encode(v, out):
    tag = lambda t: out.extend(struct.pack("<I", t))
    if v is None:
        tag(0x1000)
    elif isinstance(v, bool):
        tag(0x2000)
        out.extend(bytes((int(v), 0, 0, 0)))
    elif isinstance(v, Date):
        tag(0x7000)
        out.extend(struct.pack("<Q", v))
    elif isinstance(v, I64) or (isinstance(v, int) and v < 0):
        tag(0x3000)
        out.extend(struct.pack("<q", v))
    elif isinstance(v, int):
        tag(0x4000)
        out.extend(struct.pack("<Q", v))
    elif isinstance(v, float):
        tag(0x5000)
        out.extend(struct.pack("<d", v))
    elif isinstance(v, (bytes, bytearray)):
        tag(0x8000)
        out.extend(struct.pack("<I", len(v)) + bytes(v))
        _pad(out)
    elif isinstance(v, str):
        raw = v.encode()
        tag(0x9000)
        out.extend(struct.pack("<I", len(raw) + 1) + raw + b"\0")
        _pad(out)
    elif isinstance(v, uuid.UUID):
        tag(0xA000)
        out.extend(v.bytes)
    elif isinstance(v, FileTransfer):
        tag(0x1A000)
        out.extend(struct.pack("<Q", v.id))
        _encode({"s": v.size}, out)
    elif isinstance(v, (list, tuple)):
        tag(0xE000)
        body = bytearray(struct.pack("<I", len(v)))
        for item in v:
            _encode(item, body)
        out.extend(struct.pack("<I", len(body)) + body)
    elif isinstance(v, dict):
        tag(0xF000)
        body = bytearray(struct.pack("<I", len(v)))
        for k, item in v.items():
            body.extend(k.encode() + b"\0")
            _pad(body)
            _encode(item, body)
        out.extend(struct.pack("<I", len(body)) + body)
    else:
        raise XpcError("cannot encode %r as XPC" % (v,))


def encode_payload(v):
    out = bytearray(struct.pack("<II", PAYLOAD_MAGIC, 5))
    _encode(v, out)
    return bytes(out)


class _Reader:
    def __init__(self, data, at):
        self.data, self.at = data, at

    def take(self, n):
        if self.at + n > len(self.data):
            raise XpcError("truncated XPC object")
        s = self.data[self.at:self.at + n]
        self.at += n
        return s

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def pad(self):
        self.at = (self.at + 3) & ~3

    def value(self, depth=0):
        if depth > 32:
            raise XpcError("XPC nested too deeply")
        kind = self.u32()
        if kind == 0x1000:
            return None
        if kind == 0x2000:
            return self.take(4)[0] != 0
        if kind == 0x3000:
            return I64(struct.unpack("<q", self.take(8))[0])
        if kind == 0x4000:
            return U64(self.u64())
        if kind == 0x5000:
            return struct.unpack("<d", self.take(8))[0]
        if kind == 0x7000:
            return Date(self.u64())
        if kind in (0x8000, 0x9000):
            raw = self.take(self.u32())
            self.pad()
            if kind == 0x8000:
                return bytes(raw)
            return raw.split(b"\0", 1)[0].decode("utf-8", "replace")
        if kind == 0xA000:
            return uuid.UUID(bytes=bytes(self.take(16)))
        if kind == 0x1A000:
            id = self.u64()
            d = self.value(depth + 1)
            return FileTransfer(id, d.get("s", 0) if isinstance(d, dict) else 0)
        if kind == 0xE000:
            self.u32()
            return [self.value(depth + 1) for _ in range(self.u32())]
        if kind == 0xF000:
            self.u32()
            out = {}
            for _ in range(self.u32()):
                end = self.data.find(b"\0", self.at)
                if end < 0:
                    raise XpcError("unterminated XPC key")
                key = self.data[self.at:end].decode("utf-8", "replace")
                self.at = end + 1
                self.pad()
                out[key] = self.value(depth + 1)
            return out
        raise XpcError("unknown XPC type 0x%X" % kind)


def decode_payload(data):
    if len(data) < 8 or struct.unpack_from("<I", data)[0] != PAYLOAD_MAGIC:
        raise XpcError("bad XPC payload header")
    return _Reader(bytes(data), 8).value()


def to_plain(v):
    """A plist-like value (UUIDs as text, nulls as "")."""
    if v is None:
        return ""
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, FileTransfer):
        return v.size
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return int(v)
    if isinstance(v, list):
        return [to_plain(i) for i in v]
    if isinstance(v, dict):
        return {k: to_plain(i) for k, i in v.items()}
    return v


def wrapper(flags, body=None, id=1):
    payload = encode_payload(body) if body is not None else b""
    return struct.pack("<IIQQ", WRAPPER_MAGIC, flags, len(payload), id) + payload


class RemoteXpc:
    def __init__(self, conn):
        self.conn = conn
        self.root, self.reply = bytearray(), bytearray()
        # What the peer lets us send: on the connection, per stream, and the
        # window a new stream starts with.
        self.conn_window = DEFAULT_WINDOW
        self.stream_windows = {}
        self.initial_window = DEFAULT_WINDOW
        self.next_file_stream = 5

    def _frame(self, kind, flags, stream, payload=b""):
        self.conn.write_all(struct.pack(">I", len(payload))[1:] + bytes((kind, flags)) + struct.pack(">I", stream)
                            + payload)

    def _data(self, stream, payload, end=False):
        """DATA frames within the peer's windows (reading frames until it
        grants more), the last one with END_STREAM when `end`."""
        if not payload:
            self._frame(DATA, END_STREAM if end else 0, stream)
            return
        view = memoryview(payload)
        chunks = range(0, len(payload), MAX_FRAME)
        for i, at in enumerate(chunks):
            chunk = bytes(view[at:at + MAX_FRAME])
            need = len(chunk)
            while self.conn_window < need or self.stream_windows.setdefault(stream, self.initial_window) < need:
                self._read_frame()
            self.conn_window -= need
            self.stream_windows[stream] -= need
            self._frame(DATA, END_STREAM if end and i + 1 == len(chunks) else 0, stream, chunk)

    def send_file(self, transfer_id, data):
        """Pushes one file transfer the last message announced."""
        stream = self.next_file_stream
        self.next_file_stream += 2
        self._frame(HEADERS, END_HEADERS, stream)
        self._data(stream, wrapper(0x00100001, None, transfer_id))
        self._data(stream, data)
        self._data(stream, b"", True)

    @classmethod
    def connect(cls, conn):
        x = cls(conn)
        conn.write_all(PREFACE)
        x._frame(SETTINGS, 0, 0, struct.pack(">HIHI", 3, 100, 4, 1048576))
        x._frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", 983041))
        x._frame(HEADERS, END_HEADERS, ROOT)
        x._data(ROOT, wrapper(0x1, {}))
        x._frame(HEADERS, END_HEADERS, REPLY)
        x._data(REPLY, wrapper(0x00400001))
        x._data(ROOT, wrapper(0x201))
        return x

    def send(self, value, wanting_reply=False):
        self._data(ROOT, wrapper(0x101 | (0x10000 if wanting_reply else 0), value))

    def send_device_handshake(self, host_uuid):
        self.send({"MessageType": "Handshake", "MessagingProtocolVersion": 7, "UUID": uuid.UUID(bytes=host_uuid),
                   "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006, "SensitivePropertiesVisible": True},
                   "Services": {}})

    def recv(self):
        """The next non-empty message from either channel."""
        while True:
            for buf in (self.root, self.reply):
                while len(buf) >= 24:
                    if struct.unpack_from("<I", buf)[0] != WRAPPER_MAGIC:
                        raise XpcError("bad XPC wrapper magic")
                    size = struct.unpack_from("<Q", buf, 8)[0]
                    if len(buf) < 24 + size:
                        break
                    body = bytes(buf[24:24 + size])
                    del buf[:24 + size]
                    if size:
                        value = decode_payload(body)
                        if value != {}:
                            return value
            self._read_frame()

    def _read_frame(self):
        header = self.conn.read_exact(9)
        n = int.from_bytes(header[:3], "big")
        kind, flags = header[3], header[4]
        stream = struct.unpack_from(">I", header, 5)[0] & 0x7FFFFFFF
        payload = self.conn.read_exact(n) if n else b""
        if kind == SETTINGS and not flags & FLAG_ACK:
            for at in range(0, len(payload) - 5, 6):
                key, value = struct.unpack_from(">HI", payload, at)
                if key == 4:
                    delta = value - self.initial_window
                    self.initial_window = value
                    for s in self.stream_windows:
                        self.stream_windows[s] += delta
            self._frame(SETTINGS, FLAG_ACK, 0)
        elif kind == WINDOW_UPDATE and len(payload) == 4:
            inc = struct.unpack(">I", payload)[0] & 0x7FFFFFFF
            if stream == 0:
                self.conn_window += inc
            else:
                self.stream_windows[stream] = self.stream_windows.get(stream, self.initial_window) + inc
        elif kind == PING and not flags & FLAG_ACK:
            self._frame(PING, FLAG_ACK, 0, payload)
        elif kind == DATA:
            if payload:
                inc = struct.pack(">I", len(payload))
                self._frame(WINDOW_UPDATE, 0, 0, inc)
                self._frame(WINDOW_UPDATE, 0, stream, inc)
            if stream == ROOT:
                self.root += payload
            elif stream == REPLY:
                self.reply += payload
        elif kind == RST_STREAM and stream < 5:
            # A finished file-transfer stream (5, 7, …) is reset by the device: normal.
            raise XpcError("the device reset XPC stream %d" % stream)
        elif kind == GOAWAY:
            raise XpcError("the device closed RemoteXPC: %s" % payload[8:].decode("utf-8", "replace"))


def rsd_handshake(conn, host_uuid):
    """RSD: ({service name: port}, device properties)."""
    x = RemoteXpc.connect(conn)
    x.send_device_handshake(host_uuid)
    peer = x.recv()
    if not isinstance(peer, dict):
        raise XpcError("RSD answer is not a dictionary")
    listed = peer.get("Services")
    if not isinstance(listed, dict):
        raise XpcError("RSD answer has no Services")
    services = {}
    for name, entry in listed.items():
        port = entry.get("Port") if isinstance(entry, dict) else None
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if 0 < port < 65536:
            services[name] = port
    props = peer.get("Properties")
    return services, to_plain(props) if isinstance(props, dict) else {}
