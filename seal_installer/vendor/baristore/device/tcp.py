"""A small userspace TCP over IPv6, enough for outbound connections through
the CDTunnel (a byte stream of raw IPv6 packets inside TLS). One lock guards
every connection; the link reader and writer run on threads of their own, and
a ticker retransmits.

Scope: active open, in-order delivery with an out-of-order queue, our window
fixed at 64 KiB (window scale option with shift 0), the peer's window scaled
as its SYN-ACK says (RFC 7323), at most 1 MiB in flight, MSS from the tunnel
MTU (at most 8192 - 60, as idevice's jktcp sets it) and the SYN-ACK,
timer-based retransmission of the oldest unacknowledged segment with
exponential back-off."""

import os
import random
import struct
import threading
import time

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
OUR_WINDOW = 65535
SEND_BUFFER = 1 << 20
SEND_WINDOW = 1 << 20       # bytes in flight at most, whatever the peer's window says
DEFAULT_MSS = 1220          # before the SYN-ACK names one: IPv6's minimum MTU minus headers
TICK = 0.05


class TcpError(Exception):
    pass


def _lt(a, b):
    return ((a - b) & 0xFFFFFFFF) >= 0x80000000


def _le(a, b):
    return a == b or _lt(a, b)


def checksum(data):
    """RFC 1071 over `data` (an odd length padded with a zero): the sum of
    16-bit words with end-around carry is the big number they make, modulo
    0xFFFF (2^16 ≡ 1), a positive multiple counting as 0xFFFF."""
    if len(data) % 2:
        data += b"\0"
    total = int.from_bytes(data, "big")
    s = total % 0xFFFF
    if s == 0 and total:
        s = 0xFFFF
    return ~s & 0xFFFF


def tcp_option(options, kind):
    at = 0
    while at < len(options):
        k = options[at]
        if k == 0:
            return None
        if k == 1:
            at += 1
            continue
        if at + 1 >= len(options):
            return None
        n = options[at + 1]
        if n < 2 or at + n > len(options):
            return None
        if k == kind:
            return options[at + 2:at + n]
        at += n
    return None


class _SendBuf:
    """Bytes written but not yet acknowledged; acknowledged bytes are dropped
    by moving a start offset, compacted only past half the buffer."""

    def __init__(self):
        self.buf, self.start = bytearray(), 0

    def __len__(self):
        return len(self.buf) - self.start

    def range(self, a, b):
        return bytes(self.buf[self.start + a:self.start + b])

    def push(self, data):
        self.buf += data

    def consume(self, n):
        self.start += min(n, len(self))
        if self.start == len(self.buf):
            self.buf.clear()
            self.start = 0
        elif self.start > 256 * 1024 and self.start * 2 > len(self.buf):
            del self.buf[:self.start]
            self.start = 0


class _Conn:
    def __init__(self, stack, local_port, remote_port, iss):
        self.local_port, self.remote_port = local_port, remote_port
        self.established, self.iss = False, iss
        self.snd_una, self.snd_nxt, self.rcv_nxt = iss, (iss + 1) & 0xFFFFFFFF, 0
        self.peer_window, self.peer_shift, self.mss = 65535, 0, DEFAULT_MSS
        self.out = _SendBuf()
        self.ooo = {}
        now = time.monotonic()
        self.rto, self.retransmit_at, self.syn_deadline = 0.4, now + 1, now + 10
        self.fin_sent = self.fin_received = False
        self.closing = None
        self.incoming = bytearray()
        self.eof = False
        self.error = None
        self.changed = threading.Condition(stack.lock)

    def in_flight(self):
        return min((self.snd_nxt - self.snd_una) & 0xFFFFFFFF, len(self.out))


class TcpConn:
    """One TCP connection through the tunnel (thread-safe for one reader and
    one writer)."""

    def __init__(self, stack, conn):
        self.stack, self.c = stack, conn

    def write_all(self, data, timeout=120):
        """Queues `data`; waits while 1 MiB or more is not yet acknowledged."""
        s, c = self.stack, self.c
        with s.lock:
            if c.error:
                raise TcpError(c.error)
            if not c.established or c.closing is not None:
                raise TcpError("connection closed")
            c.out.push(data)
            s._pump(c)
            end = time.monotonic() + timeout
            while len(c.out) >= SEND_BUFFER and not c.error:
                left = end - time.monotonic()
                if left <= 0:
                    raise TcpError("the device stopped taking data")
                c.changed.wait(min(left, 1))
            if c.error:
                raise TcpError(c.error)

    def _more(self, have, timeout):
        """Waits until more than `have` bytes are in."""
        c = self.c
        end = time.monotonic() + timeout
        while len(c.incoming) <= have:
            if c.error:
                raise TcpError(c.error)
            if c.eof:
                raise TcpError("the device closed the connection")
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError("the device did not answer in time")
            c.changed.wait(min(left, 1))

    def read_exact(self, n, timeout=60):
        with self.stack.lock:
            while len(self.c.incoming) < n:
                self._more(len(self.c.incoming), timeout)
            out = bytes(self.c.incoming[:n])
            del self.c.incoming[:n]
            return out

    def close(self):
        with self.stack.lock:
            self.stack._close(self.c)


class Stack:
    """The stack bound to one tunnel. `send` puts a raw IPv6 packet on the
    link; `deliver` takes one from it. `mtu` is the tunnel's (CDTunnel
    handshake)."""

    def __init__(self, local, remote, mtu, send):
        self.local, self.remote = local, remote     # 16-byte addresses
        self.max_mss = min(max(mtu, 1280), 8192) - 60
        self.send = send
        self.lock = threading.RLock()
        self.conns = {}
        self.down = None
        self.stopped = False
        threading.Thread(target=self._ticker, daemon=True, name="tcp-ticker").start()

    def _segment(self, c, flags, seq, payload=b"", options=b""):
        header_len = 20 + len(options)
        ack = c.rcv_nxt if flags & ACK else 0
        tcp = bytearray(struct.pack(">HHIIBBHHH", c.local_port, c.remote_port, seq, ack, (header_len // 4) << 4,
                                    flags, OUR_WINDOW, 0, 0) + options + payload)
        pseudo = self.local + self.remote + struct.pack(">II", len(tcp), 6)
        struct.pack_into(">H", tcp, 16, checksum(pseudo + tcp))
        self.send(struct.pack(">IHBB", 0x60000000, len(tcp), 6, 64) + self.local + self.remote + bytes(tcp))

    def _syn_options(self):
        """MSS (our receive size: the tunnel's) and window scale 0, which lets
        the peer scale its own window."""
        return struct.pack(">BBHBBBB", 2, 4, self.max_mss, 1, 3, 3, 0)

    def _send_ack(self, c):
        if c.established:
            self._segment(c, ACK, c.snd_nxt)

    def _pump(self, c):
        if not c.established:
            return
        sent = c.in_flight()
        seq = c.snd_nxt
        window = min(c.peer_window, SEND_WINDOW)
        moved = False
        while sent < len(c.out):
            room = window - sent
            if room <= 0:
                break
            n = min(len(c.out) - sent, c.mss, room)
            self._segment(c, ACK | PSH, seq, c.out.range(sent, sent + n))
            seq = (seq + n) & 0xFFFFFFFF
            sent += n
            moved = True
        if moved:
            c.snd_nxt = seq
            c.retransmit_at = time.monotonic() + c.rto

    def _fail(self, c, why):
        if self.conns.get(c.local_port) is c:
            del self.conns[c.local_port]
        c.error = why
        c.changed.notify_all()

    def connect(self, port, timeout=15):
        with self.lock:
            if self.down:
                raise TcpError(self.down)
            while True:
                local = 40000 + random.randrange(20000)
                if local not in self.conns:
                    break
            c = _Conn(self, local, port, int.from_bytes(os.urandom(4), "big"))
            self.conns[local] = c
            self._segment(c, SYN, c.iss, options=self._syn_options())
            end = time.monotonic() + timeout
            while not c.established:
                if c.error:
                    raise TcpError(c.error)
                left = end - time.monotonic()
                if left <= 0:
                    self.conns.pop(local, None)
                    raise TcpError("TCP connection to port %d timed out" % port)
                c.changed.wait(min(left, 1))
            return TcpConn(self, c)

    def deliver(self, p):
        if len(p) < 40 or p[0] >> 4 != 6 or p[24:40] != self.local:
            return
        nxt, at = p[6], 40
        while nxt in (0, 43, 44, 60):       # extension headers before TCP
            if len(p) < at + 8:
                return
            current, nxt = nxt, p[at]
            at += 8 if current == 44 else (p[at + 1] + 1) * 8
        if nxt != 6 or len(p) < at + 20:
            return
        t = p[at:]
        src, dst, seq, ack, off, flags, window = struct.unpack_from(">HHIIBBH", t)
        off = (off >> 4) * 4
        if off < 20 or len(t) < off:
            return
        payload = t[off:]
        with self.lock:
            c = self.conns.get(dst)
            if c is None or c.remote_port != src:
                return
            if flags & RST:
                self._fail(c, "the device reset the connection")
                return
            if not c.established:
                if flags & SYN and flags & ACK and ack == (c.iss + 1) & 0xFFFFFFFF:
                    mss = tcp_option(t[20:off], 2)
                    if mss and len(mss) == 2:
                        c.mss = min(max(int.from_bytes(mss, "big"), 536), self.max_mss)
                    shift = tcp_option(t[20:off], 3)
                    c.peer_shift = min(shift[0], 14) if shift else 0
                    c.snd_una, c.rcv_nxt, c.peer_window = ack, (seq + 1) & 0xFFFFFFFF, window
                    c.established = True
                    self._send_ack(c)
                    c.changed.notify_all()
                return
            if flags & ACK and _le(c.snd_una, ack) and _le(ack, c.snd_nxt):
                acked = (ack - c.snd_una) & 0xFFFFFFFF
                c.out.consume(acked)
                c.snd_una = ack
                if acked:
                    c.rto = 0.4
                    c.retransmit_at = time.monotonic() + c.rto
                c.peer_window = window << c.peer_shift
                if len(c.out) < SEND_BUFFER:
                    c.changed.notify_all()
                if c.closing is not None and not len(c.out):
                    self._close(c)
                    return
            need_ack = False
            if payload:
                need_ack = True
                if seq == c.rcv_nxt:
                    c.rcv_nxt = (c.rcv_nxt + len(payload)) & 0xFFFFFFFF
                    c.incoming += payload
                    while c.ooo:
                        s = min(c.ooo, key=lambda k: (k - c.rcv_nxt) & 0xFFFFFFFF)
                        if s == c.rcv_nxt:
                            data = c.ooo.pop(s)
                            c.rcv_nxt = (c.rcv_nxt + len(data)) & 0xFFFFFFFF
                            c.incoming += data
                        elif _lt(s, c.rcv_nxt):
                            c.ooo.pop(s)
                        else:
                            break
                    c.changed.notify_all()
                elif _lt(c.rcv_nxt, seq):
                    c.ooo[seq] = bytes(payload)
            if flags & FIN and (seq + len(payload)) & 0xFFFFFFFF == c.rcv_nxt and not c.fin_received:
                c.rcv_nxt = (c.rcv_nxt + 1) & 0xFFFFFFFF
                c.fin_received = c.eof = True
                c.changed.notify_all()
                need_ack = True
            if need_ack:
                self._send_ack(c)
            self._pump(c)

    def _ticker(self):
        while not self.stopped:
            time.sleep(TICK)
            with self.lock:
                self._tick()

    def _tick(self):
        now = time.monotonic()
        for c in list(self.conns.values()):
            if c.closing is not None:
                self._close(c)
                if self.conns.get(c.local_port) is not c:
                    continue
            if not c.established:
                if now > c.syn_deadline:
                    self._fail(c, "the device did not answer the TCP connection (service port closed?)")
                elif now >= c.retransmit_at:
                    self._segment(c, SYN, c.iss, options=self._syn_options())
                    c.retransmit_at = now + 1
                continue
            in_flight = c.in_flight()
            if in_flight and now >= c.retransmit_at:
                self._segment(c, ACK | PSH, c.snd_una, c.out.range(0, min(in_flight, c.mss)))
                c.rto = min(c.rto * 2, 4.0)
                c.retransmit_at = now + c.rto
            elif in_flight < len(c.out):
                self._pump(c)

    def _close(self, c):
        """FIN once everything written has been acknowledged (or after 15 s)."""
        if self.conns.get(c.local_port) is not c:
            return
        if not c.established:
            del self.conns[c.local_port]
            return
        if c.closing is None:
            c.closing = time.monotonic()
        if not len(c.out) or time.monotonic() - c.closing > 15:
            if not c.fin_sent:
                c.fin_sent = True
                self._segment(c, FIN | ACK, c.snd_nxt)
            del self.conns[c.local_port]
            c.error = c.error or "connection closed"
            c.changed.notify_all()

    def link_down(self, why):
        with self.lock:
            for c in list(self.conns.values()):
                self._fail(c, why)
            self.down = why
            self.stopped = True


class Reassembler:
    """Splits a byte stream into IPv6 packets."""

    def __init__(self):
        self.buf = bytearray()

    def push(self, data):
        self.buf += data
        out = []
        at = 0
        while len(self.buf) - at >= 40:
            total = 40 + int.from_bytes(self.buf[at + 4:at + 6], "big")
            if len(self.buf) - at < total:
                break
            out.append(bytes(self.buf[at:at + total]))
            at += total
        del self.buf[:at]
        return out
