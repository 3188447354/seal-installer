"""One live connection to this device: control channel + TLS-PSK CDTunnel +
our TCP stack + RSD service map. A loopback VPN hands what is sent to
10.7.0.1 back to the device: its own RemotePairing service (port 49152, or
another dynamic port). LocalDevVPN did (no longer in the App Store,
2026-12-10); proxy apps do with a rule for 10.7.0.1: an IP rewrite that
reflects every packet (Clash, Surge, Loon, Shadowrocket, Quantumult X) or a
`loopback-address` that reflects TCP alone (sing-box and mihomo: Karing,
Clash Mi).

Admission is Wi-Fi plus the loopback tunnel, both required: on mobile
data alone the loopback VPN carries the connection but the device's
services refuse it, so signing/refreshing need Wi-Fi and that is said
at once, before any port is knocked on."""

import errno
import json
import os
import queue
import selectors
import socket
import struct
import threading
import time
import uuid

from .. import state
from ..log import line as log
from ..pairing import mdns, netinfo
from . import rppairing, tls_psk, xpc
from .tcp import Reassembler, Stack, TcpError

LOOPBACK = "10.7.0.1"
# How long a task waits for the loopback VPN to hand back what it sends (route).
VPN_WAIT = 5
PAIRING_PORT = 49152

NO_WIFI = "Not on Wi-Fi. Join Wi-Fi and try again."
NO_WIFI_JIT = "Not on Wi-Fi. Join Wi-Fi or turn on Airplane Mode, then try again."
OFF_WIFI = "Off Wi-Fi the device did not accept the connection. Join Wi-Fi and try again."
NO_VPN = "The loopback VPN is not connected. Connect it and try again."
NO_ROUTE = "No connection to the device. Join Wi-Fi and connect the loopback VPN."
NO_ANSWER = "The device stopped answering. Turn the loopback VPN off and on, then try again."
NOT_FOUND = "The device's pairing service does not answer. Restart the device, then try again."
MOVED = "The device's pairing service moved. Try again."
SEARCHING = "Looking for the device's pairing service (%d%%)."


class OpenError(Exception):
    pass


class NoRoute(OpenError):
    """Wi-Fi or the loopback VPN is missing: the message says which."""


class Searching(OpenError):
    """The dynamic ports are being searched: the message says how far."""


class NotPaired(OpenError):
    def __str__(self):
        return "this device no longer accepts Seal's pairing; pair again"


def host_uuid():
    """The host UUID every RemoteXPC handshake presents (fixed per install)."""
    try:
        return uuid.UUID(state.read_text("host-uuid").strip()).bytes
    except ValueError:
        u = uuid.uuid4()
        try:
            state.write_private(state.path("host-uuid"), str(u))
        except OSError:
            pass
        return u.bytes


def override_endpoint():
    """SEAL_INSTALLER_DEVICE=host:port points at a mock device in tests."""
    v = os.environ.get("SEAL_INSTALLER_DEVICE", "") if state.dev_mode() else ""
    host, _, port = v.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else None


def _bind_random(s):
    """Binds `s` to a free dynamic port (not lockdown's 62078) and gives it."""
    for _ in range(8):
        port = 49152 + int.from_bytes(os.urandom(2), "big") % 16383
        if port == 62078:
            continue
        try:
            s.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
    raise OSError("no free port")


def udp_echo(host, data, wait):
    """Whether a datagram from a port P to host:P comes back to the socket
    that sent it: LocalDevVPN hands every IPv4 packet for 10.7.0.1 back to
    the device with source and destination address swapped, ports unchanged
    (its PacketTunnelProvider, read 2026-11-28), as a proxy's IP rewrite
    `reflect` does; without one nothing comes back."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        port = _bind_random(s)
        # Connected, so that only what comes from host:port is received.
        s.connect((host, port))
        s.send(data)
        end = time.monotonic() + wait
        got = b""
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return False
            s.settimeout(left)
            try:
                got += s.recv(256)
            except socket.timeout:
                return False
            except ConnectionRefusedError:
                return False
            if data in got:
                return True
    finally:
        s.close()


def tcp_echo(host, data, wait):
    """Whether a TCP connection to host:P reaches this device's own listener
    on P and carries `data` there. sing-box's and mihomo's `loopback-address`
    (Karing, Clash Mi) hands back TCP alone: their stack swaps the addresses
    of a TCP packet for it, ports unchanged, and lets every other packet go
    on (sing-tun's TCPForwarder, read 2026-12-10), so udp_echo sees nothing
    there (1.4.0-alpha.4 said "not connected" behind Karing's loopback)."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client = conn = None
    try:
        port = _bind_random(server)
        server.listen(1)
        end = time.monotonic() + wait
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(wait)
        try:
            client.connect((host, port))
            client.sendall(data)
        except OSError:
            return False
        server.settimeout(max(0.05, end - time.monotonic()))
        try:
            conn, _ = server.accept()
        except socket.timeout:
            return False
        got = b""
        while data not in got:
            left = end - time.monotonic()
            if left <= 0:
                return False
            conn.settimeout(left)
            try:
                more = conn.recv(256)
            except socket.timeout:
                return False
            if not more:
                return False
            got += more
        return True
    finally:
        for s in (conn, client, server):
            if s is not None:
                s.close()


def looped(wait):
    """Whether a loopback VPN hands back what is sent to 10.7.0.1, asked both
    ways at once: a datagram (every packet reflected) and a TCP connection
    (TCP alone)."""
    word = ("Seal %s" % os.urandom(8).hex()).encode()
    got = {}

    def ask(way, echo):
        try:
            got[way] = echo(LOOPBACK, word, wait)
        except OSError as e:
            log("device: %s to %s: %s" % (way, LOOPBACK, e))
            got[way] = False

    tcp = threading.Thread(target=ask, args=("TCP", tcp_echo), daemon=True, name="loopback-tcp")
    tcp.start()
    ask("UDP", udp_echo)
    if got["UDP"]:
        return True
    tcp.join(wait + 1)
    return got.get("TCP", False)


def route(airplane=False):
    """None when Wi-Fi and a loopback VPN are there, else which one is
    missing (NO_WIFI, NO_VPN). Wi-Fi is asked first and at once:
    signing/refreshing require Wi-Fi plus the loopback tunnel, and
    cellular alone never passes. With `airplane` (JIT), Airplane Mode
    will do as well: no Wi-Fi address and no mobile data either."""
    if override_endpoint():
        return None
    if netinfo.wifi_joined() is False and not (airplane and netinfo.cellular_up() is False):
        log("device: not on Wi-Fi (no en interface has an IPv4 address)%s" % (", and mobile data is on" if airplane else ""))
        return NO_WIFI_JIT if airplane else NO_WIFI
    # Asked again for VPN_WAIT seconds: back in the foreground the first try
    # can go nowhere while the VPN comes back (the owner's log, 1.1.0), and a
    # Shortcut's Set VPN asks for the connection and goes on at once.
    end = time.monotonic() + VPN_WAIT
    while not looped(0.6):
        if time.monotonic() >= end:
            log("device: nothing came back from %s in %d s" % (LOOPBACK, VPN_WAIT))
            return NO_VPN
        time.sleep(0.3)
    return None


ANSWERED, CLOSED, SILENT = "answered", "closed", "silent"


def knock(host, port, answer):
    """Does `port` answer an RPPairing handshake as the device's RemotePairing
    service does? ANSWERED; CLOSED (refused, or something else took it: look
    elsewhere); SILENT (nothing came back: the loopback VPN is not carrying
    it). A loopback VPN hands a packet for 10.7.0.1:P back to this device's own port
    P, so a socket whose own port is P (or two of ours, each on the other's)
    connects to itself and reads its own handshake: not an answer (1.3.2
    took one for the service, saved its port and never connected again: a
    user's log, port 49943)."""
    try:
        s = socket.create_connection((host, port), timeout=3)
    except (ConnectionRefusedError, ConnectionResetError):
        return CLOSED
    except OSError:
        return SILENT
    try:
        if s.getsockname()[1] == port:
            return CLOSED
        s.sendall(rppairing.frame({"message": {"plain": {"_0": rppairing.handshake()}}, "originatedBy": "host",
                                   "sequenceNumber": 0}))
        s.settimeout(answer)
        head = rppairing.read_exact(s, 11)
        if head[:9] != b"RPPairing":
            return CLOSED
        reply = json.loads(rppairing.read_exact(s, int.from_bytes(head[9:], "big")))
        if not rppairing.answers_handshake(reply):
            return CLOSED
        # 干净收尾：告诉 remotepairingd 这次 pair-verify 放弃了。
        # 直接掐断在低版本上会让守护进程把会话挂住，紧接着的正式
        # 连接被拒/无响应（idevice 验证失败时也发 pairVerifyFailed）。
        try:
            s.sendall(rppairing.frame(
                {"message": {"plain": {"_0": {"event": {"_0": {
                    "pairVerifyFailed": {}}}}}},
                 "originatedBy": "host", "sequenceNumber": 1}))
        except OSError:
            pass
        return ANSWERED
    except (OSError, ValueError, rppairing.VerifyError):
        return CLOSED
    finally:
        s.close()


def _saved_port():
    try:
        p = int(state.read_text("device-port").strip())
        return p if p != PAIRING_PORT and 0 < p < 65536 else None
    except ValueError:
        return None


def _save_port(port):
    try:
        state.write_private(state.path("device-port"), str(port))
    except OSError:
        pass


def _forget_port():
    try:
        os.remove(state.path("device-port"))
    except OSError:
        pass


SERVICE = "_remotepairing._tcp.local"


def advertised_ports(wait=1.0):
    """The ports this device's mDNSResponder gives for its RemotePairing
    service (`_remotepairing._tcp`, which StikDebug browses for): a question
    sent as a legacy unicast one (from a port other than 5353, answered to
    it) to this device's own Wi-Fi address, the way the pairing announcement
    reaches mDNSResponder (docs/pairing.md § 4). [] when nothing answers."""
    wifi = netinfo.discover()["wifi"]
    if not wifi:
        return []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ports, instances = [], set()
    try:
        s.bind(("0.0.0.0", 0))

        def ask(name, kind):
            s.sendto(mdns.header(0, flags=0, questions=1) + mdns.name(name) + struct.pack(">HH", kind, 1),
                     (wifi["addr"], mdns.PORT))

        ask(SERVICE, mdns.PTR)
        end, asked = time.monotonic() + wait, False
        while True:
            left = end - time.monotonic()
            if left <= 0:
                if asked or not instances:
                    break
                # PTR answers without their SRV: ask for each instance's.
                for i in instances:
                    ask(i, mdns.SRV)
                end, asked = time.monotonic() + wait, True
                continue
            s.settimeout(left)
            try:
                packet = s.recv(9000)
            except socket.timeout:
                continue
            try:
                _, _, records = mdns.parse(packet)
            except (struct.error, IndexError, UnicodeDecodeError):
                continue
            for _, owner, kind, _, _, rdata, target in records:
                owner = owner.lower()
                if kind == mdns.PTR and owner == SERVICE and target:
                    instances.add(target.lower())
                elif kind == mdns.SRV and owner.endswith("." + SERVICE) and len(rdata) >= 6:
                    port = struct.unpack(">H", rdata[4:6])[0]
                    if port and port not in ports:
                        ports.append(port)
            if ports:
                break
    except OSError as e:
        log("device: mDNS question: %s" % e)
    finally:
        s.close()
    return ports


class _Search:
    """Where the RemotePairing service answers, looked for once for everyone
    who asks meanwhile (the page's checks and a task used to search side by
    side: one's knocks crossed the other's)."""

    def __init__(self):
        self.done = threading.Event()
        self.pct = None             # how far the search of the dynamic ports is
        self.result = self.error = None

    def run(self):
        try:
            self.result = self._find()
        except OpenError as e:
            self.error = e
        except Exception as e:
            self.error = OpenError("looking for the pairing service: %s" % e)
        finally:
            self.done.set()

    def _find(self):
        tried, saved = [], _saved_port()
        for port in [p for p in (saved, PAIRING_PORT) if p]:
            k = knock(LOOPBACK, port, 5)
            if k == ANSWERED:
                if port == PAIRING_PORT and saved:
                    _forget_port()
                return LOOPBACK, port
            if k == SILENT:
                raise NoRoute(NO_ROUTE)
            log("device: port %d refused" % port)
            tried.append(port)
        if netinfo.wifi_joined() is False:
            # Off Wi-Fi the ports are not searched: signing/refreshing
            # require Wi-Fi plus the loopback tunnel.
            log("device: not on Wi-Fi; the device refused on %s" % ", ".join(map(str, tried)))
            raise NoRoute(OFF_WIFI)
        for port in advertised_ports():
            if port not in tried and knock(LOOPBACK, port, 5) == ANSWERED:
                log("device: the pairing service answers on %d (mDNS)" % port)
                _save_port(port)
                return LOOPBACK, port
            tried.append(port)
        log("device: %d is not the pairing service; searching the other dynamic ports" % PAIRING_PORT)
        started = time.monotonic()
        ports = [p for p in range(PAIRING_PORT + 1, 65536) if p != 62078 and p not in tried]
        self.pct = 0
        found = _sweep(ports, self._progress)
        log("device: searched %d ports in %.0f s" % (len(ports), time.monotonic() - started))
        if found is None:
            raise OpenError(NOT_FOUND)
        log("device: the pairing service answers on %d" % found)
        _save_port(found)
        return LOOPBACK, found

    def _progress(self, pct):
        self.pct = pct


_search = None
_search_lock = threading.Lock()


def endpoint(progress=lambda pct: None, wait=True):
    """Where the RemotePairing service answers. Usually 49152, but iOS takes
    the first free dynamic port at boot: then mDNSResponder is asked, then
    every other dynamic port is tried (_sweep), and the port found is
    remembered; restarting the device gives it 49152 again. In Airplane Mode
    only the saved port and 49152 are tried (`_Search._find`). `progress(pct)`
    while the ports are searched; with `wait` False, Searching is raised
    rather than waiting for that search."""
    e = override_endpoint()
    if e:
        return e
    global _search
    with _search_lock:
        s = _search
        if s is None or s.done.is_set():
            s = _search = _Search()
            threading.Thread(target=s.run, daemon=True, name="device-search").start()
    shown = None
    while not s.done.wait(0.25):
        if s.pct is not None:
            if not wait:
                raise Searching(SEARCHING % s.pct)
            if s.pct != shown:
                shown = s.pct
                progress(s.pct)
    if s.error is not None:
        raise s.error
    return s.result


def searching():
    """How far the search of the dynamic ports is (0–100), or None when none
    runs."""
    s = _search
    return s.pct if s is not None and not s.done.is_set() else None


def _sweep(ports, progress, window=64, rate=250, wait=2.0):
    """The first of `ports` (on 10.7.0.1) that answers as the RemotePairing
    service, or None. Connections are opened without waiting for each,
    `window` at a time and at most `rate` a second (iOS answers at most a few
    hundred connections to closed ports a second); one that accepts is asked
    the handshake (knock). Those that got no answer in `wait` seconds are
    tried again at the end, slower. Raises NoRoute when no port answered at
    all. 1.3.2 waited for 32 at a time, gave up after 90 s and so never saw
    most of them (a user's log: the search ended with "Join Wi-Fi and connect
    LocalDevVPN" though both were on)."""
    total, answered = len(ports), [False]

    def accepted(batch, window, rate, offset):
        silent = []
        for port in _connects(batch, window, rate, wait, silent, answered,
                              lambda n: progress(min(99, (offset + n) * 100 // max(total, 1)))):
            if knock(LOOPBACK, port, 3) == ANSWERED:
                return port, silent
        return None, silent

    found, silent = accepted(ports, window, rate, 0)
    if found is None and silent:
        log("device: %d ports did not answer; trying them again" % len(silent))
        found, silent = accepted(silent, 16, 50, total - len(silent))
    if found is None and not answered[0]:
        raise NoRoute(NO_ROUTE)
    return found


def _connects(ports, window, rate, wait, silent, answered, done):
    """Yields the ports that accept a connection; `silent` gets those that
    did not answer, `answered[0]` turns True when any did."""
    sel = selectors.DefaultSelector()
    pending = {}
    left = iter(ports)
    started, finished, more = 0, 0, True
    begun = time.monotonic()
    try:
        while more or pending:
            now = time.monotonic()
            while more and len(pending) < window and started < (now - begun) * rate + window:
                port = next(left, None)
                if port is None:
                    more = False
                    break
                started += 1
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                err = s.connect_ex((LOOPBACK, port))
                if err not in (0, errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
                    s.close()
                    finished += 1
                    answered[0] = answered[0] or err == errno.ECONNREFUSED
                    continue
                sel.register(s, selectors.EVENT_WRITE)
                pending[s] = (port, now + wait)
            ready = sel.select(0.05) if pending else []
            for key, _ in ready:
                s = key.fileobj
                port, _ = pending.pop(s)
                sel.unregister(s)
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                try:
                    itself = err == 0 and s.getsockname()[1] == port
                except OSError:
                    itself = True
                s.close()
                finished += 1
                answered[0] = answered[0] or err in (0, errno.ECONNREFUSED)
                if err == 0 and not itself:
                    yield port
            now = time.monotonic()
            for s, (port, deadline) in list(pending.items()):
                if now >= deadline:
                    pending.pop(s)
                    sel.unregister(s)
                    s.close()
                    finished += 1
                    silent.append(port)
            done(finished)
    finally:
        for s in pending:
            sel.unregister(s)
            s.close()
        sel.close()


class Tunnel:
    """Pair-verify, createListener, TLS-PSK, CDTunnel, and our TCP stack on
    it. `where`: the RemotePairing service's (host, port), as `endpoint`
    found it."""

    def __init__(self, record, where):
        host, pairing_port = where
        try:
            self.control = rppairing.Control.open(host, pairing_port, record)
        except rppairing.NotPaired:
            raise NotPaired()
        except rppairing.Refused as e:
            # It answered a moment ago (endpoint): the next time it is looked for again.
            log("device: %s" % e)
            _forget_port()
            raise OpenError(MOVED)
        except rppairing.VerifyError as e:
            if "loopback VPN" in str(e):
                log("device: %s" % e)
                raise NoRoute(NO_ROUTE)
            raise OpenError("pair-verify: %s" % e)
        log("device: pair-verify ok")
        try:
            port = self.control.create_tcp_listener()
        except rppairing.VerifyError as e:
            self.control.close()
            raise OpenError("tunnel listener: %s" % e)
        try:
            self.sock = socket.create_connection((host, port), timeout=15)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock.settimeout(None)
            reader, writer = tls_psk.connect(self.sock, self.control.psk)
        except (OSError, tls_psk.TlsError) as e:
            self.control.close()
            raise OpenError("tunnel port %d: %s" % (port, e))
        log("device: TLS-PSK tunnel up on port %d" % port)
        try:
            request = json.dumps({"mtu": 16000, "type": "clientHandshakeRequest"}, separators=(",", ":")).encode()
            writer.write(b"CDTunnel" + len(request).to_bytes(2, "big") + request)
            got = b""
            while True:
                got += reader.read()
                if len(got) >= 10:
                    if got[:8] != b"CDTunnel":
                        raise OpenError("CDTunnel answer without its magic")
                    n = int.from_bytes(got[8:10], "big")
                    if len(got) >= 10 + n:
                        info, rest = json.loads(got[10:10 + n]), got[10 + n:]
                        break
        except (tls_psk.TlsError, ValueError) as e:
            self.close()
            raise OpenError("CDTunnel: %s" % e)

        def addr(v):
            try:
                return socket.inet_pton(socket.AF_INET6, str(v).split("/")[0])
            except (OSError, ValueError):
                return None

        client = addr((info.get("clientParameters") or {}).get("address"))
        server = addr(info.get("serverAddress"))
        try:
            rsd_port = int(info.get("serverRSDPort"))
        except (TypeError, ValueError):
            rsd_port = None
        if not client or not server or not rsd_port:
            self.close()
            raise OpenError("incomplete CDTunnel answer: %s" % json.dumps(info)[:300])
        mtu = (info.get("clientParameters") or {}).get("mtu") or 1280
        log("device: tunnel %s -> %s, RSD port %d, MTU %d" % (socket.inet_ntop(socket.AF_INET6, client),
                                                              socket.inet_ntop(socket.AF_INET6, server),
                                                              rsd_port, mtu))
        self.rsd_port = rsd_port
        self.outgoing = queue.Queue()
        self.stack = Stack(client, server, int(mtu), self.outgoing.put)
        self.closed = False
        threading.Thread(target=self._read, args=(reader, rest), daemon=True, name="tunnel-in").start()
        threading.Thread(target=self._write, args=(writer,), daemon=True, name="tunnel-out").start()

    def _read(self, reader, rest):
        assembler = Reassembler()
        for p in assembler.push(rest):
            self.stack.deliver(p)
        while True:
            try:
                data = reader.read()
            except tls_psk.TlsError as e:
                if not self.closed:
                    log("device: tunnel closed: %s" % e)
                self.stack.link_down("the tunnel closed: %s" % e)
                self.outgoing.put(None)
                return
            for p in assembler.push(data):
                self.stack.deliver(p)

    def _write(self, writer):
        while True:
            first = self.outgoing.get()
            if first is None:
                return
            batch = [first]
            size = len(first)
            while size < 256 * 1024:
                try:
                    p = self.outgoing.get_nowait()
                except queue.Empty:
                    break
                if p is None:
                    self.outgoing.put(None)
                    break
                batch.append(p)
                size += len(p)
            try:
                writer.write(b"".join(batch))
            except tls_psk.TlsError:
                return

    def close(self):
        self.closed = True
        for c in (getattr(self, "sock", None), getattr(self, "control", None)):
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass


class Session:
    def __init__(self, record, where):
        self.tunnel = Tunnel(record, where)
        try:
            rsd = self.tunnel.stack.connect(self.tunnel.rsd_port)
            try:
                self.services, self.properties = xpc.rsd_handshake(rsd, host_uuid())
            finally:
                rsd.close()
        except (TcpError, xpc.XpcError, TimeoutError) as e:
            self.close()
            raise OpenError("RSD: %s" % e)
        udid = self.properties.get("UniqueDeviceID")
        self.udid = udid if isinstance(udid, str) and udid else record.peer.udid
        log("device: RSD lists %d services" % len(self.services))

    def close(self):
        self.tunnel.close()

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise OpenError("the device does not offer %s (Developer Mode off?)" % names[0])

    def connect(self, names):
        try:
            return self.tunnel.stack.connect(self.port(names))
        except TcpError as e:
            raise OpenError(str(e)) from e


def open_session(record, progress=lambda pct: None):
    """A verified Session with this device.

    Direct first, the way StikDebug/AltLoad connect: pair-verify straight
    against the saved port, then 49152, with no knock probe in between.
    The knock-then-reconnect dance is what iOS 27 tolerated; on 17.4–26
    remotepairingd can still be holding the knocked session when the real
    connection arrives, and the import then fails though the pairing file
    is fine. Only when the direct ports refuse or answer as something
    else is the service searched for (mDNS, then the dynamic sweep).
    NotPaired is the device's own verdict and never falls through to a
    search: no port makes an unknown host known."""
    override = override_endpoint()
    if override:
        return Session(record, override)
    last = None
    for port in dict.fromkeys(p for p in (_saved_port(), PAIRING_PORT) if p):
        try:
            return Session(record, (LOOPBACK, port))
        except NotPaired:
            raise
        except OpenError as e:
            # NoRoute here may just be a silent wrong service on the
            # port; the search re-diagnoses (its knock raises NoRoute
            # at once when the VPN truly is not carrying traffic).
            log("device: direct connect to %d failed (%s); searching" % (port, e))
            last = e
    where = endpoint(progress, True)
    try:
        return Session(record, where)
    except OpenError:
        if last is not None and where[1] in (PAIRING_PORT, _saved_port()):
            raise last
        raise
