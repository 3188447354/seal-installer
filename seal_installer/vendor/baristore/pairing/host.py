"""The pairable host: the side Settings › Privacy & Security › Developer Mode
› "Pair with …" dials. The device drives the conversation; we answer the
handshake and play the accessory (server) role of pair-setup M1-M6, as
src/pairing/host.rs does.

Wire: each frame is b"RPPairing" + u16 BE length + a JSON envelope
{"message": {"plain": {"_0": value}}, "originatedBy": "device",
"sequenceNumber": n}. Pair-setup data travels as base64 TLV8 in
event._0.pairingData._0.data."""

import base64
import json
import os

from .. import crypto, srp
from . import opack, tlv8
from .identity import MODEL, WIRE_VERSION, Peer


class PairError(Exception):
    pass


class WrongCode(PairError):
    pass


class Rejected(PairError):
    pass


class Protocol(PairError):
    pass


class VerifyAsked(PairError):
    pass


def _read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise PairError("the device closed the connection")
        buf += chunk
    return bytes(buf)


class PairableHost:
    def __init__(self, sock, identity, name, log=lambda line: None):
        self.sock = sock
        self.identity = identity
        self.name = name
        self.log = log
        self.sequence = 0

    # -- frames ---------------------------------------------------------------

    def send(self, value):
        envelope = {"message": {"plain": {"_0": value}}, "originatedBy": "device",
                    "sequenceNumber": self.sequence}
        self.sequence += 1
        body = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()
        if len(body) > 0xFFFF:
            raise Protocol("frame too large")
        self.sock.sendall(b"RPPairing" + len(body).to_bytes(2, "big") + body)

    def recv(self):
        magic = _read_exact(self.sock, 9)
        if magic != b"RPPairing":
            raise Protocol("not an RPPairing frame (first bytes %s)" % magic.hex())
        body = _read_exact(self.sock, int.from_bytes(_read_exact(self.sock, 2), "big"))
        try:
            envelope = json.loads(body)
            return envelope["message"]["plain"]["_0"]
        except Exception:
            raise Protocol("frame without message.plain._0")

    def handshake(self):
        request = self.recv()
        try:
            handshake = request["request"]["_0"]["handshake"]["_0"]
        except (KeyError, TypeError):
            raise Protocol("expected a handshake request")
        self.log("handshake: wire %s options %s" % (handshake.get("wireProtocolVersion"),
                                                    json.dumps(handshake.get("hostOptions"))))
        if (handshake.get("hostOptions") or {}).get("attemptPairVerify") is True:
            raise VerifyAsked("the device asked to pair-verify: it holds a pairing with this host's identity "
                              "already, so it will not pair again")
        self.send({"response": {"forRequestIdentifier": 0, "_1": {"handshake": {"_0": {
            "wireProtocolVersion": WIRE_VERSION,
            "minimumSupportedWireProtocolVersion": 8,
            "deviceOptions": {
                "allowsPairSetup": True, "allowsPinlessPairing": False,
                "allowsIncomingTunnelConnections": False,
                "allowsUpgradeOfLockdownPairings": False, "allowsSharingSensitiveInfo": False},
            "peerDeviceInfo": {
                "udid": "", "deviceKVSIncludesSensitiveInfo": False,
                "identifier": self.identity.identifier, "name": self.name, "model": MODEL},
        }}}}})

    def send_tlv(self, entries):
        data = base64.b64encode(tlv8.encode(entries)).decode()
        self.send({"event": {"_0": {"pairingData": {"_0": {
            "data": data, "startNewSession": False, "kind": "setupManualPairing"}}}}})

    def recv_tlv(self, state):
        message = self.recv()
        event = (message.get("event") or {}).get("_0") if isinstance(message, dict) else None
        if isinstance(event, dict):
            data = ((event.get("pairingData") or {}).get("_0") or {}).get("data")
            if isinstance(data, str):
                try:
                    tlv = tlv8.decode(base64.b64decode(data))
                except Exception:
                    raise Protocol("pairing data is not base64 TLV8")
                if tlv8.ERROR in tlv:
                    raise Rejected("TLV error %s" % tlv[tlv8.ERROR].hex())
                if tlv.get(tlv8.STATE) != bytes((state,)):
                    raise Protocol("expected pair-setup M%d" % state)
                self.log("M%d received" % state)
                return tlv
            if "pairingRejectedWithError" in event:
                raise Rejected(json.dumps(event))
        raise Protocol("expected pair-setup M%d, got %s" % (state, json.dumps(message)[:200]))

    # -- the conversation -----------------------------------------------------

    def accept(self, issue):
        """Runs it all. `issue()` makes the setup code once the device starts
        pair-setup (M1), which is when Settings asks for it. Returns a Peer."""
        self.handshake()
        self.recv_tlv(1)
        return self.pair_setup(issue())

    def pair_setup(self, code):
        salt = os.urandom(16)
        x = srp.x_with_user(srp.PAIR_SETUP, salt, b"Pair-Setup", code.encode())
        server = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", salt, x)
        self.send_tlv([(tlv8.STATE, b"\x02"), (tlv8.SALT, salt), (tlv8.PUBLIC_KEY, server.public())])

        m3 = self.recv_tlv(3)
        if tlv8.PUBLIC_KEY not in m3 or tlv8.PROOF not in m3:
            raise Protocol("M3 without a public key or proof")
        session = server.process(m3[tlv8.PUBLIC_KEY])
        if not srp.same(m3[tlv8.PROOF], session.client_proof):
            self.send_tlv([(tlv8.STATE, b"\x04"), (tlv8.ERROR, b"\x02")])
            raise WrongCode("the code entered on the device did not match")
        self.send_tlv([(tlv8.STATE, b"\x04"), (tlv8.PROOF, session.server_proof)])

        key = crypto.hkdf_sha512(session.key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        m5 = self.recv_tlv(5)
        if tlv8.ENCRYPTED_DATA not in m5:
            raise Protocol("M5 without encrypted data")
        try:
            plain = crypto.chacha_open(key, b"\0\0\0\0PS-Msg05", m5[tlv8.ENCRYPTED_DATA])
        except ValueError:
            raise Protocol("cannot decrypt M5")
        device = tlv8.decode(plain)
        try:
            info = opack.decode(device[tlv8.INFO]) if tlv8.INFO in device else {}
        except ValueError as e:
            self.log("M5 info is not OPACK: %s" % e)
            info = {}
        if not isinstance(info, dict):
            info = {}

        def text(k):
            v = info.get(k)
            return v if isinstance(v, str) else ""

        irk = info.get("altIRK")
        peer = Peer(udid=text("remotepairing_udid"), identifier=text("accountID"), name=text("name"),
                    model=text("model"), alt_irk=irk if isinstance(irk, bytes) else b"",
                    public_key=device.get(tlv8.PUBLIC_KEY, b""))

        accessory_x = crypto.hkdf_sha512(session.key, b"Pair-Setup-Accessory-Sign-Salt",
                                         b"Pair-Setup-Accessory-Sign-Info")
        public = self.identity.public_key()
        signature = self.identity.sign(accessory_x + self.identity.identifier.encode() + public)
        ours = opack.encode({
            "altIRK": self.identity.alt_irk, "btAddr": "11:22:33:44:55:66",
            "mac": bytes((0x11, 0x22, 0x33, 0x44, 0x55, 0x66)),
            "remotepairing_serial_number": "AAAAAAAAAAAA",
            "accountID": self.identity.identifier, "remotepairing_udid": "",
            "model": MODEL, "name": self.name})
        m6_plain = tlv8.encode([(tlv8.IDENTIFIER, self.identity.identifier.encode()),
                                (tlv8.PUBLIC_KEY, public), (tlv8.SIGNATURE, signature), (tlv8.INFO, ours)])
        sealed = crypto.chacha_seal(key, b"\0\0\0\0PS-Msg06", m6_plain)
        self.send_tlv([(tlv8.ENCRYPTED_DATA, sealed), (tlv8.STATE, b"\x06")])
        self.log("M6 sent: paired")
        return peer
