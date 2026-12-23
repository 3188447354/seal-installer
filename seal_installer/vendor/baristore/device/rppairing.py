"""RemotePairing client: pair-verify with our saved record, then ask the
device for a TCP tunnel listener. Message shapes and key derivation follow
jkcoxson/idevice (wire version 19, one sequence counter for plain and
encrypted messages, the X25519 secret as TLS-PSK)."""

import base64
import json
import socket

from .. import crypto
from ..pairing import tlv8

WIRE_VERSION = 19


class NotPaired(Exception):
    """The device no longer knows this host: pair again."""

    def __str__(self):
        return "this device no longer accepts Seal's pairing; pair again"


class VerifyError(Exception):
    pass


class Refused(VerifyError):
    """Nothing listens on the RemotePairing service's port any more."""


def frame(envelope):
    body = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()
    return b"RPPairing" + len(body).to_bytes(2, "big") + body


def handshake():
    """The handshake a host opens with."""
    return {"request": {"_0": {"handshake": {"_0": {
        "hostOptions": {"attemptPairVerify": True}, "wireProtocolVersion": WIRE_VERSION}}}}}


def answers_handshake(reply):
    """Whether `reply` is the device's answer to the handshake (not a host's
    request: our own, come back). The response wrapper's shape varies by
    iOS version (`response._1.handshake`, older builds answer flatter), so
    any plain payload carrying a response/handshake counts; a host request
    carries `request` instead and never counts."""
    plain = _at(reply, "message", "plain", "_0")
    if not isinstance(plain, dict) or "request" in plain:
        return False
    return isinstance(plain.get("response"), dict) or "handshake" in plain


def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise VerifyError("the device closed the connection")
        buf += chunk
    return bytes(buf)


def _at(value, *path):
    for p in path:
        if not isinstance(value, dict):
            return None
        value = value.get(p)
    return value


class Control:
    def __init__(self, sock):
        self.sock = sock
        self.sequence = 0
        self.encrypted_sequence = 0
        self.client = self.server = None
        self.psk = b""
        self.peer_info = None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _send_raw(self, message):
        envelope = {"message": message, "originatedBy": "host", "sequenceNumber": self.sequence}
        self.sequence += 1
        try:
            self.sock.sendall(frame(envelope))
        except OSError as e:
            raise VerifyError(str(e)) from e

    def _send_plain(self, value):
        self._send_raw({"plain": {"_0": value}})

    def _recv(self):
        try:
            head = read_exact(self.sock, 11)
            if head[:9] != b"RPPairing":
                raise VerifyError("the device did not answer with RPPairing framing")
            return json.loads(read_exact(self.sock, int.from_bytes(head[9:], "big")))
        except (OSError, ValueError) as e:
            raise VerifyError(str(e)) from e

    def _pairing_data(self, data, new_session):
        self._send_plain({"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(data).decode(), "kind": "verifyManualPairing", "startNewSession": new_session}}}}})

    def _recv_pairing_data(self):
        reply = self._recv()
        data = _at(reply, "message", "plain", "_0", "event", "_0", "pairingData", "_0", "data")
        if not isinstance(data, str):
            raise VerifyError("no pair-verify data in %s" % json.dumps(reply)[:300])
        try:
            return tlv8.decode(base64.b64decode(data))
        except Exception as e:
            raise VerifyError(str(e)) from e

    @classmethod
    def open(cls, host, port, record):
        """Raises NotPaired, Refused (nothing listens there) or VerifyError."""
        try:
            sock = socket.create_connection((host, port), timeout=8)
        except socket.timeout:
            raise VerifyError("%s:%d did not answer (is the loopback VPN connected?)" % (host, port))
        except ConnectionRefusedError:
            raise Refused("%s:%d refused" % (host, port))
        except OSError as e:
            raise VerifyError("%s:%d: %s (is the loopback VPN connected?)" % (host, port, e.strerror or e))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # 握手应答很快；占着端口的别的服务沉默时别等满 30 秒，
        # 快速失败好让上层去找真正的配对服务端口。
        sock.settimeout(10)
        c = cls(sock)
        try:
            c._send_plain(handshake())
            reply = c._recv()
            sock.settimeout(30)
            c.peer_info = _at(reply, "message", "plain", "_0", "response", "_1", "handshake", "_0", "peerDeviceInfo")
            c._verify(record)
        except BaseException:
            c.close()
            raise
        return c

    def _verify(self, record):
        private, public = crypto.x25519_pair()
        self._pairing_data(tlv8.encode([(tlv8.STATE, b"\x01"), (tlv8.PUBLIC_KEY, public)]), True)
        m2 = self._recv_pairing_data()
        if tlv8.ERROR in m2:
            raise NotPaired()
        device = m2.get(tlv8.PUBLIC_KEY)
        if not device or len(device) != 32:
            raise VerifyError("pair-verify M2 without a 32-byte key")
        self.psk = crypto.x25519_shared(private, device)
        key = crypto.hkdf_sha512(self.psk, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        identifier = record.host.identifier.encode()
        signature = record.host.sign(public + identifier + device)
        inner = tlv8.encode([(tlv8.IDENTIFIER, identifier), (tlv8.SIGNATURE, signature)])
        sealed = crypto.chacha_seal(key, b"\0\0\0\0PV-Msg03", inner)
        self._pairing_data(tlv8.encode([(tlv8.STATE, b"\x03"), (tlv8.ENCRYPTED_DATA, sealed)]), False)
        m4 = self._recv_pairing_data()
        if tlv8.ERROR in m4:
            try:
                self._send_plain({"event": {"_0": {"pairVerifyFailed": {}}}})
            except VerifyError:
                pass
            raise NotPaired()
        # HKDF without a salt: a zero-filled one of the hash's length.
        self.client = crypto.hkdf_sha512(self.psk, b"\0" * 64, b"ClientEncrypt-main")
        self.server = crypto.hkdf_sha512(self.psk, b"\0" * 64, b"ServerEncrypt-main")

    def _encrypted(self, request):
        if self.client is None:
            raise VerifyError("not verified")
        nonce = self.encrypted_sequence.to_bytes(8, "little") + b"\0" * 4
        sealed = crypto.chacha_seal(self.client, nonce, json.dumps(request, separators=(",", ":"),
                                                                   sort_keys=True).encode())
        self._send_raw({"streamEncrypted": {"_0": base64.b64encode(sealed).decode()}})
        reply = self._recv()
        data = _at(reply, "message", "streamEncrypted", "_0")
        if not isinstance(data, str):
            raise VerifyError("no encrypted reply: %s" % json.dumps(reply)[:300])
        try:
            opened = crypto.chacha_open(self.server, nonce, base64.b64decode(data))
        except ValueError:
            raise VerifyError("cannot decrypt the device's reply")
        self.encrypted_sequence += 1
        value = json.loads(opened)
        answer = _at(value, "response", "_1")
        if answer is None:
            raise VerifyError("the device refused the request: %s" % json.dumps(value)[:300])
        return answer

    def create_tcp_listener(self):
        reply = self._encrypted({"request": {"_0": {"createListener": {
            "key": base64.b64encode(self.psk).decode(), "transportProtocolType": "tcp"}}}})
        port = _at(reply, "createListener", "port")
        try:
            port = int(port)
            if 0 < port < 65536:
                return port
        except (TypeError, ValueError):
            pass
        raise VerifyError("no tunnel port in %s" % json.dumps(reply)[:300])
