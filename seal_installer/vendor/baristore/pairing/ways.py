"""The ways an announcement gets from a-Shell to this device's own
mDNSResponder.

a-Shell has no multicast entitlement and lists no NSBonjourServices, so what
Seal does in rootshell (a send to 224.0.0.251:5353) is refused with
EHOSTUNREACH, and so is 255.255.255.255 and IPv6 multicast; DNSServiceRegister
answers NoAuth and a raw socket EPERM. What iOS lets through is a datagram to
the Wi-Fi subnet's broadcast address or to one of this device's own Wi-Fi
addresses, port 5353: mDNSResponder, bound to *:5353, gets it and takes the
records while it has a question of its own open (Settings' Developer Mode
page has one).

Every way below made "Pair with Seal <way>" show in Settings and paired
at full speed (owner's iPhone 14, iOS 27.2.1, a-Shell, Wi-Fi and LocalDevVPN
on, 2026-11-30). Three more listed but did nothing when tapped: 127.0.0.1,
::1 and fe80::1%lo0, the loopback interface's addresses (the records are
tied to the interface they came in on, and Settings cannot reach a host on
lo0), so they are not here. Nothing reached mDNSResponder through
LocalDevVPN (10.7.0.1), the cellular or ipsec interfaces, utun or awdl."""

import errno
import select
import socket

from . import mdns

IP_BOUND_IF = 25        # Darwin <netinet/in.h>: send by this interface only

# id: (what it is, socket set-up)
WAYS = {
    "uni-wifi": ("unicast to this device's Wi-Fi IPv4 address", dict(family=4, dest="wifi")),
    "uni-wifi-5353": ("the same from a socket bound to 5353", dict(family=4, dest="wifi", src_port=5353)),
    "uni-wifi-srcbound": ("the same from a socket bound to the Wi-Fi address", dict(family=4, dest="wifi",
                                                                                   bind_ip=True)),
    "uni-wifi-connect": ("the same through a connected socket", dict(family=4, dest="wifi", connect=True)),
    "bc-subnet": ("the Wi-Fi subnet's broadcast address", dict(family=4, dest="subnet", broadcast=True)),
    "bc-5353": ("the same from a socket bound to 5353", dict(family=4, dest="subnet", broadcast=True,
                                                             src_port=5353)),
    "bc-subnet-srcbound": ("the same from a socket bound to the Wi-Fi address",
                           dict(family=4, dest="subnet", broadcast=True, bind_ip=True)),
    "bc-subnet-connect": ("the same through a connected socket", dict(family=4, dest="subnet", broadcast=True,
                                                                      connect=True)),
    "bc-subnet-boundif": ("the same with IP_BOUND_IF on the Wi-Fi interface",
                          dict(family=4, dest="subnet", broadcast=True, bound_if=True)),
    "uni6": ("unicast to the Wi-Fi interface's IPv6 link-local address", dict(family=6, dest="v6-link")),
    "uni6-global": ("unicast to each of the Wi-Fi interface's other IPv6 addresses", dict(family=6, dest="v6-global")),
}

# What Seal announces through: every way except the two bound to
# 5353. Those share mDNSResponder's port under SO_REUSEPORT, so a
# datagram for 5353 can be delivered to our drain socket instead of
# mDNSResponder. The rest all go: an unbound socket's egress follows
# the routing table, which a VPN can steer off the Wi-Fi interface
# entirely, while the srcbound/boundif ways force the packet out of
# the Wi-Fi interface. Cutting this to three unbound ways left
# Settings listing nothing on a phone where the full set had paired.
DEFAULT = ("uni-wifi", "uni-wifi-srcbound", "uni-wifi-connect",
           "bc-subnet", "bc-subnet-srcbound", "bc-subnet-connect",
           "bc-subnet-boundif", "uni6", "uni6-global")


def err_text(e):
    code = getattr(e, "errno", None)
    return ("%s (%s) %s" % (errno.errorcode.get(code, ""), code, getattr(e, "strerror", "") or e)).strip() \
        if code else str(e)


class Net:
    """This device's Wi-Fi as `netinfo.discover()` found it."""

    def __init__(self, info):
        wifi = info.get("wifi") or {}
        self.ip = wifi.get("addr")
        self.broadcast = wifi.get("broadcast")
        self.iface = wifi.get("iface") or "en0"
        self.ifindex = wifi.get("ifindex") or 0
        self.v6 = info.get("v6")
        self.v6_global = [a.split("%")[0] for i, a in info.get("inet6s", [])
                          if i == self.iface and not a.lower().startswith("fe80")]


class Way:
    def __init__(self, net, way_id):
        self.net = net
        self.id = way_id
        self.title, self.spec = WAYS[way_id]
        self.sock = None
        self.dests = []
        self.sent = 0
        self.failed = 0
        self.last_error = ""

    def destinations(self):
        d, n = self.spec["dest"], self.net
        if d == "wifi":
            return [(n.ip, mdns.PORT)] if n.ip else []
        if d == "subnet":
            return [(n.broadcast, mdns.PORT)] if n.broadcast else []
        if d == "v6-link":
            return [(n.v6, mdns.PORT, 0, n.ifindex)] if n.v6 and n.ifindex else []
        return [(a, mdns.PORT, 0, 0) for a in n.v6_global]

    def open(self):
        """Raises OSError (or ValueError when this network gives the way no
        destination, e.g. no Wi-Fi)."""
        spec, n = self.spec, self.net
        self.dests = self.destinations()
        if not self.dests:
            raise ValueError("no destination on this network")
        v6 = spec["family"] == 6
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
        self.sock = s
        try:
            if spec.get("src_port"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            if spec.get("broadcast"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if spec.get("bound_if") and n.ifindex:
                s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, n.ifindex)
            if spec.get("bind_ip"):
                s.bind((n.ip, 0))
            elif spec.get("src_port"):
                s.bind(("", spec["src_port"]))
            if spec.get("connect"):
                s.connect(self.dests[0])
        except OSError:
            self.close()
            raise

    def send(self, data):
        """To every destination; the first error (text) or None."""
        first = None
        if self.sock is None:
            self.failed += 1
            self.last_error = "socket closed"
            return self.last_error
        for dest in self.dests:
            try:
                if self.spec.get("connect"):
                    self.sock.send(data)
                else:
                    self.sock.sendto(data, dest)
                self.sent += 1
            except OSError as e:
                self.failed += 1
                self.last_error = first = first or err_text(e)
        return first

    def drain(self):
        """A socket bound to 5353 also gets what others send there: read it
        away so the buffer never fills."""
        while self.sock is not None and self.spec.get("src_port"):
            if not select.select([self.sock], [], [], 0)[0]:
                return
            try:
                self.sock.recv(9000)
            except OSError:
                return

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
