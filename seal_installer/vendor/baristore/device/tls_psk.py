"""TLS 1.2 with a pre-shared key (RFC 4279), the two suites iOS offers on the
RemotePairing tunnel: TLS_PSK_WITH_AES_256_CBC_SHA384 (0x00AF, preferred)
and TLS_PSK_WITH_AES_128_CBC_SHA (0x008C). Empty PSK identity; the PSK is the
X25519 secret from pair-verify. Client side only. The halves can be used
from two threads at once (the tunnel reads and writes side by side)."""

import hashlib
import hmac
import os
import struct

from .. import crypto

VERSION = b"\x03\x03"
CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_DATA = 20, 21, 22, 23
MAX_PLAINTEXT = 16384

# id: (AES key bytes, MAC hash, PRF hash)
SUITES = {0x00AF: (32, "sha384", "sha384"), 0x008C: (16, "sha1", "sha256")}

ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          47: "illegal_parameter", 51: "decrypt_error", 70: "protocol_version", 80: "internal_error",
          115: "unknown_psk_identity"}


class TlsError(Exception):
    pass


def _p_hash(hash_name, secret, seed, n):
    out, a = b"", hmac.new(secret, seed, hash_name).digest()
    while len(out) < n:
        out += hmac.new(secret, a + seed, hash_name).digest()
        a = hmac.new(secret, a, hash_name).digest()
    return out[:n]


def psk_premaster(psk):
    n = struct.pack(">H", len(psk))
    return n + b"\0" * len(psk) + n + psk


def record(kind, body):
    return bytes((kind,)) + VERSION + struct.pack(">H", len(body)) + body


def handshake_msg(kind, body):
    return bytes((kind,)) + struct.pack(">I", len(body))[1:] + body


def alert_text(payload):
    return "TLS %s (%s)" % (ALERTS.get(payload[1] if len(payload) > 1 else -1, "alert"), list(payload))


class Keys:
    def __init__(self, suite, mac_key, key):
        self.key_len, self.mac_hash, self.prf_hash = SUITES[suite]
        self.mac_len = hashlib.new(self.mac_hash).digest_size
        self.mac_key, self.key, self.seq = mac_key, key, 0

    def _mac(self, kind, plain):
        h = hmac.new(self.mac_key, struct.pack(">QB", self.seq, kind) + VERSION + struct.pack(">H", len(plain)),
                     self.mac_hash)
        h.update(plain)
        return h.digest()

    def seal(self, kind, data):
        """`data` as records of `kind` (MAC-then-encrypt, a random IV each)."""
        out = []
        view = memoryview(data)
        for at in range(0, len(data), MAX_PLAINTEXT):
            plain = bytes(view[at:at + MAX_PLAINTEXT])
            mac = self._mac(kind, plain)
            self.seq += 1
            padded = (len(plain) + len(mac)) // 16 * 16 + 16
            pad = padded - len(plain) - len(mac)
            iv = os.urandom(16)
            sealed = crypto.aes_cbc(self.key, iv, plain + mac + bytes((pad - 1,)) * pad, True)
            out.append(bytes((kind,)) + VERSION + struct.pack(">H", 16 + padded) + iv + sealed)
        return b"".join(out)

    def open(self, kind, body):
        if len(body) < 32 or len(body) % 16:
            raise TlsError("malformed TLS record")
        data = crypto.aes_cbc(self.key, body[:16], body[16:], False)
        pad = data[-1] + 1
        if pad + self.mac_len > len(data) or data[-pad:] != bytes((pad - 1,)) * pad:
            raise TlsError("bad TLS padding")
        n = len(data) - pad - self.mac_len
        plain = data[:n]
        if not hmac.compare_digest(data[n:n + self.mac_len], self._mac(kind, plain)):
            raise TlsError("TLS record MAC mismatch")
        self.seq += 1
        return plain


class _Records:
    """Records from a socket, read through its buffered file."""

    def __init__(self, sock):
        self.f = sock.makefile("rb", buffering=1 << 18)

    def read(self):
        try:
            head = self.f.read(5)
            if len(head) < 5:
                raise TlsError("the connection closed")
            n = struct.unpack_from(">H", head, 3)[0]
            body = self.f.read(n)
            if len(body) < n:
                raise TlsError("the connection closed")
            return head[0], body
        except OSError as e:
            raise TlsError(str(e)) from e


class TlsReader:
    """The read half: application data in, as it arrives."""

    def __init__(self, records, keys):
        self.records, self.keys = records, keys

    def read(self):
        """The next non-empty application-data payload. Raises TlsError."""
        while True:
            kind, body = self.records.read()
            if kind == CT_ALERT:
                raise TlsError(alert_text(body))
            if kind in (CT_DATA, CT_HANDSHAKE):
                plain = self.keys.open(kind, body)
                if kind == CT_DATA and plain:
                    return plain


class TlsWriter:
    """The write half: application data out."""

    def __init__(self, sock, keys):
        self.sock, self.keys = sock, keys

    def write(self, data):
        try:
            self.sock.sendall(self.keys.seal(CT_DATA, data))
        except OSError as e:
            raise TlsError(str(e)) from e


def connect(sock, psk):
    """Runs the handshake on `sock`: (TlsReader, TlsWriter). Raises TlsError."""
    records = _Records(sock)
    client_random = os.urandom(32)
    hello = handshake_msg(1, VERSION + client_random + b"\0" + b"\x00\x04\x00\xaf\x00\x8c" + b"\x01\x00")
    transcript = bytearray(hello)
    try:
        sock.sendall(record(CT_HANDSHAKE, hello))
    except OSError as e:
        raise TlsError(str(e)) from e
    server_random = suite = None
    pending = bytearray()
    done = False
    while not done:
        kind, body = records.read()
        if kind == CT_ALERT:
            raise TlsError(alert_text(body))
        if kind != CT_HANDSHAKE:
            raise TlsError("unexpected TLS record %d during handshake" % kind)
        transcript += body
        pending += body
        while len(pending) >= 4:
            n = int.from_bytes(pending[1:4], "big")
            if len(pending) < 4 + n:
                break
            msg = bytes(pending[:4 + n])
            del pending[:4 + n]
            if msg[0] == 2:
                if len(msg) < 39:
                    raise TlsError("short ServerHello")
                server_random = msg[6:38]
                at = 39 + msg[38]
                if len(msg) < at + 2:
                    raise TlsError("short ServerHello")
                suite = int.from_bytes(msg[at:at + 2], "big")
                if suite not in SUITES:
                    raise TlsError("server chose suite 0x%04X" % suite)
            elif msg[0] == 14:
                done = True
    if server_random is None or suite is None:
        raise TlsError("no ServerHello")
    key_len, mac_hash, prf_hash = SUITES[suite]
    prf = lambda secret, label, seed, n: _p_hash(prf_hash, secret, label + seed, n)
    master = prf(psk_premaster(psk), b"master secret", client_random + server_random, 48)
    m = hashlib.new(mac_hash).digest_size
    block = prf(master, b"key expansion", server_random + client_random, 2 * m + 2 * key_len)
    client = Keys(suite, block[:m], block[2 * m:2 * m + key_len])
    server = Keys(suite, block[m:2 * m], block[2 * m + key_len:2 * m + 2 * key_len])
    key_exchange = handshake_msg(16, b"\0\0")
    transcript += key_exchange
    out = record(CT_HANDSHAKE, key_exchange) + record(CT_CCS, b"\x01")
    finished = handshake_msg(20, prf(master, b"client finished", hashlib.new(prf_hash, transcript).digest(), 12))
    out += client.seal(CT_HANDSHAKE, finished)
    transcript += finished
    try:
        sock.sendall(out)
    except OSError as e:
        raise TlsError(str(e)) from e
    while True:
        kind, body = records.read()
        if kind == CT_ALERT:
            raise TlsError(alert_text(body))
        if kind == CT_CCS:
            continue
        if kind != CT_HANDSHAKE:
            raise TlsError("unexpected TLS record %d before Finished" % kind)
        plain = server.open(kind, body)
        if plain[:1] != b"\x14":
            continue
        expected = prf(master, b"server finished", hashlib.new(prf_hash, transcript).digest(), 12)
        if len(plain) < 16 or not hmac.compare_digest(plain[4:16], expected):
            raise TlsError("server Finished does not verify (wrong key?)")
        break
    return TlsReader(records, server), TlsWriter(sock, client)
