"""mDNS packets (RFC 6762, RFC 6763): the pairable host's announcement, a
parser, and the system resolver as a probe of mDNSResponder's cache.

The announcement is one response (QR, AA; id 0; no questions) with PTR, SRV,
TXT and A (and AAAA) records; SRV, TXT, A and AAAA carry the cache-flush bit.
The same shape siboot and Seal's rootshell build send (device-proven)."""

import socket
import struct

PORT = 5353
A, PTR, TXT, AAAA, SRV = 1, 12, 16, 28, 33


def name(n):
    out = bytearray()
    for label in n.rstrip(".").split("."):
        raw = label.encode()[:63]
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def record(owner, kind, rdata, ttl, unique=False):
    return name(owner) + struct.pack(">HHIH", kind, 1 | (0x8000 if unique else 0), ttl, len(rdata)) + rdata


def header(answers, additional=0, flags=0x8400, questions=0, msg_id=0):
    return struct.pack(">HHHHHH", msg_id, flags, questions, answers, 0, additional)


def query_id(p):
    return struct.unpack(">H", p[:2])[0] if len(p) >= 2 else 0


class Announcement:
    def __init__(self, service, instance, host, addresses, port, txt, addresses6=()):
        self.service = service            # _remotepairing-pairable-host._tcp.local
        self.instance = instance          # the host identity's identifier
        self.host = host                  # <label>.local, what the SRV names
        self.addresses = list(addresses)  # IPv4 strings for A records
        self.addresses6 = list(addresses6)
        self.port = port
        self.txt = list(txt)

    @property
    def full(self):
        return "%s.%s" % (self.instance, self.service)

    def packet(self, ttl, msg_id=0, questions=()):
        """The response datagram. TTL 0 is the goodbye. A legacy
        unicast query (source port not 5353) is answered with its
        id and its questions echoed, or the querier ignores it."""
        full = self.full
        txt = b""
        for k, v in self.txt:
            entry = ("%s=%s" % (k, v)).encode()[:255]
            txt += bytes((len(entry),)) + entry
        records = [
            record(self.service, PTR, name(full), ttl),
            record(full, SRV, struct.pack(">HHH", 0, 0, self.port) + name(self.host), ttl, True),
            record(full, TXT, txt, ttl, True),
        ]
        records += [record(self.host, A, socket.inet_aton(ip), ttl, True) for ip in self.addresses]
        records += [record(self.host, AAAA, socket.inet_pton(socket.AF_INET6, ip), ttl, True)
                    for ip in self.addresses6]
        asked = b"".join(name(q[0]) + struct.pack(">HH", q[1], q[2] & 0x7FFF)
                          for q in questions)
        return (header(len(records), questions=len(questions), msg_id=msg_id)
                + asked + b"".join(records))


def _read_name(p, i):
    labels = []
    end = None
    for _ in range(128):
        n = p[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = i + 2
            i = ((n & 0x3F) << 8) | p[i + 1]
            continue
        labels.append(p[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return ".".join(labels), end if end is not None else i


def parse(p):
    """(flags, questions [(name, type, class)], records [(section, owner, type,
    class, ttl, rdata, target)]); target: the name a PTR points to, else
    None."""
    _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", p[:12])
    i = 12
    questions = []
    for _ in range(qd):
        n, i = _read_name(p, i)
        t, c = struct.unpack(">HH", p[i:i + 4])
        i += 4
        questions.append((n, t, c))
    records = []
    for section, count in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(count):
            n, i = _read_name(p, i)
            t, c, ttl, ln = struct.unpack(">HHIH", p[i:i + 10])
            i += 10
            records.append((section, n, t, c, ttl, p[i:i + ln], _read_name(p, i)[0] if t == PTR else None))
            i += ln
    return flags, questions, records

