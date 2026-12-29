"""One pairing: announce Seal as a pairable host, wait for the device to
tap "Pair with Seal Installer", run pair-setup, save the pairing file.

What every rule here is for (each one was a failure on the owner's iPhone
before it was a rule; PAIRING.md tells the whole story):

* A fresh host identity for every pairing. The device keeps the identity it
  paired with; one it already holds is not listed again, or its entry opens
  pair-verify, which a pairable host does not answer: "tapping does nothing".
* TTL 120 s, sent every second for the first 30 s and every 3 s after.
  mDNSResponder takes a response that did not come as a multicast only while
  a question of its own is open (Settings' Developer Mode page asks while it
  is shown), so the entry appears within a second of the page asking; and an
  entry left behind when a-Shell is stopped dies within two minutes.
* Goodbyes (TTL 0) through every way when it ends, and at the next start for
  whatever the last one left announced (`live.json`), so no entry points at a
  closed port.
* The code is made when announcing starts, before any device connection,
  so the page and Picture in Picture show it up front; the same code is
  reused across reconnects and repeated M1s (the user types the code they
  saw), and a wrong code immediately issues a fresh one for the next try.
* a-Shell must keep running while Settings is in front: that is the page's
  job (a silent sound and Picture in Picture, PAIRING.md); a second that took
  much longer than a second is reported as a suspension.
* The network is re-discovered while announcing. The pair card itself tells
  the user to check Wi-Fi and the loopback VPN, so both may be toggled
  after tapping Pair: an announcement pinned to the Wi-Fi address found at
  tap time then goes to an address this device no longer has, its A record
  points nowhere, and Settings lists nothing. On a change the ways, the
  query sockets and the A record are rebuilt around the same identity,
  name, port and code (the cache-flush A record replaces the old address;
  no goodbye, which would withdraw the PTR/SRV/TXT names too).
"""

import json
import os
import struct
import random
import select
import socket
import threading
import time

from . import host, identity, mdns, netinfo, ways

# 每秒发满全程：mDNSResponder 只在 Settings 开发者页提问开着时收，
# 用户可能 30 秒后才进到那页，3 秒间隔会让入口迟迟不出现。
FAST_FOR = float("inf")
MAX_TRIES = 3
SERVICE = identity.SERVICE_TYPE + ".local"
# 广播期间重探网络的间隔：用户点配对后切 Wi-Fi/回环 VPN，
# 旧地址广播发到不存在的地址、A 记录指空，系统里没有选项。
NET_REFRESH = 5.0


def new_code():
    return "%06d" % random.SystemRandom().randrange(1000000)


def listen():
    """A TCP listener on every address (IPv6 dual-stack when there is IPv6),
    on a random port from 49200 to 61199."""
    last = None
    for _ in range(30):
        port = random.randint(49200, 61199)
        for family in (socket.AF_INET6, socket.AF_INET):
            s = None
            try:
                s = socket.socket(family, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    s.bind(("::", port))
                else:
                    s.bind(("0.0.0.0", port))
                s.listen(4)
                s.setblocking(False)
                return s
            except OSError as e:
                last = e
                if s is not None:
                    s.close()
    raise OSError("cannot listen: %s" % ways.err_text(last))


class Announcer:
    """state: starting → announcing → connected → paired, or failed /
    stopped; "code"/"wrong" are events, not states. Callbacks:
    on_state(state, text), on_log(text)."""

    def __init__(self, data_dir, name="Seal Installer", way_ids=ways.DEFAULT, ttl=120, interval=3.0,
                 on_state=None, on_log=None, net_info=None):
        self.dir = data_dir
        self.name = name
        self.way_ids = list(way_ids)
        self.ttl = ttl
        self.interval = interval
        self.on_state = on_state or (lambda state, text: None)
        self.log = on_log or (lambda text: None)
        self.info = net_info
        self.state = "starting"
        self.code = ""
        self.tries = 0
        self.peer = None
        self.record = None
        self.error = ""
        self.ways = []
        self.query_socks = []
        self.questions_seen = 0
        self._last_answer = 0.0
        self._discover = netinfo.discover
        self._net_key = None
        self._net_checked = 0.0
        self._net_lost = False
        self._query_expected = 0
        self._query_reopen_at = 0.0
        self.net = None
        self.listener = None
        self.ann = None
        self.stop_flag = threading.Event()
        self.thread = None
        self.started = 0.0

    def _set(self, state, text=""):
        self.state = state
        self.on_state(state, text)

    # -- start ----------------------------------------------------------------------

    def start(self):
        os.makedirs(self.dir, exist_ok=True)
        self.sweep()
        info = self.info or self._discover()
        net = ways.Net(info)
        self.net = net
        self._net_key = self._key_of(net)
        self._net_checked = time.time()
        if not net.ip:
            self.error = "no Wi-Fi IPv4 address: join Wi-Fi"
            self._set("failed", self.error)
            return False
        self.ways = self._open_ways(net)
        if not self.ways:
            self.error = "no way to announce on this network"
            self._set("failed", self.error)
            return False
        self.query_socks = self._open_query_sockets(net)
        self._query_expected = len(self.query_socks)
        self.identity = identity.HostIdentity.generate()
        self.listener = listen()
        port = self.listener.getsockname()[1]
        label = "seal-%s.local" % self.identity.identifier.lower().replace("-", "")[:8]
        self.ann = mdns.Announcement(SERVICE, self.identity.identifier, label, [net.ip], port,
                                     self.identity.txt(self.name))
        self._remember()
        self.started = time.time()
        self.log("announcing “%s” id %s on port %d through %s; A %s, TTL %d s" % (
            self.name, self.identity.identifier[:8], port,
            ", ".join(w.id for w in self.ways), net.ip, self.ttl))
        self._set("announcing")
        # 配对码提前生成并立刻发出：不等系统连接/M1，页面与
        # 画中画先显示，用户去设置里照着输；系统连进来用同
        # 一个码，重连/重复 M1 不换码。
        self._issue()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        threading.Thread(target=self._watch, daemon=True).start()
        return True

    # -- the loop ---------------------------------------------------------------------

    def _open_ways(self, net):
        opened = []
        for wid in self.way_ids:
            w = ways.Way(net, wid)
            try:
                w.open()
                opened.append(w)
            except (OSError, ValueError) as e:
                self.log("way %s not used: %s" % (wid, ways.err_text(e) if isinstance(e, OSError) else e))
        return opened

    @staticmethod
    def _key_of(net):
        return (net.ip, net.broadcast, net.iface, net.ifindex,
                net.v6, tuple(net.v6_global))

    def _refresh_net(self):
        """Re-discover the network; rebuild ways/query sockets/A record
        around the same identity, name, port and code when it changed
        (Wi-Fi or VPN toggled after tapping Pair). Injected net_info is
        fixed by the caller and never refreshed. A temporarily lost
        Wi-Fi keeps the old ways and retries next cycle: withdrawing
        would only make the entry vanish for good."""
        if self.info is not None or self.ann is None:
            return
        net = ways.Net(self._discover())
        if not net.ip:
            if not self._net_lost:
                self._net_lost = True
                self.log("Wi-Fi address gone while announcing; "
                         "waiting for it to come back")
            return
        self._net_lost = False
        if self._key_of(net) == self._net_key:
            return
        opened = self._open_ways(net)
        if not opened:
            self.log("network changed to %s but no way opens on it; "
                     "keeping the old ways" % net.ip)
            return
        old_ways, self.ways = self.ways, opened
        for w in old_ways:
            w.close()
        for sock in self.query_socks:
            try:
                sock.close()
            except OSError:
                pass
        self.query_socks = self._open_query_sockets(net)
        self._query_expected = len(self.query_socks)
        self.net = net
        self._net_key = self._key_of(net)
        # 同身份/同名/同端口，只换 A 记录地址：cache-flush 的
        # A 记录顶掉旧地址，PTR/SRV/TXT 不动，系统列表不闪退。
        self.ann = mdns.Announcement(
            self.ann.service, self.ann.instance, self.ann.host,
            [net.ip], self.ann.port, self.ann.txt)
        self._remember()
        self.log("network changed; re-announcing “%s” on %s through %s"
                 % (self.name, net.ip, ", ".join(w.id for w in self.ways)))
        self._send(self.ttl)

    def _send(self, ttl):
        packet = self.ann.packet(ttl)
        for w in self.ways:
            # 单路任何异常都不能杀死广播线程：线程死了页面还显示
            # 等待配对、系统里永远没有选项，且日志无声。
            try:
                err = w.send(packet)
            except Exception as e:
                err = ways.err_text(e) if isinstance(e, OSError) else str(e)
            if err:
                if w.failed <= 1:
                    self.log("way %s: %s" % (w.id, err))
                # a-Shell 被挂起后 socket 全 EPIPE，不重开就永远发不出去，
                # 系统设置里再也看不到配对选项。关掉重开再发一次。
                if ttl:
                    try:
                        w.close()
                        w.open()
                        w.send(packet)
                    except Exception:
                        pass

    # -- answering Settings' own question ----------------------------------
    # mDNSResponder 只在自己的提问开着时收非组播响应；每秒盲发
    # 是在赌提问窗口。组播提问能收到（上游 lab 实测 bind 5353
    # 加组听到设备提问）：提问一到立刻全路再发+单播回提问方，
    # 响应落在提问开着的当下，必被收进缓存列出。绑组播地址
    # 只收组播，不绑通配抢发往本机 5353 的单播包。

    def _open_query_sockets(self, net):
        socks = []
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (AttributeError, OSError):
                pass
            s.bind(("224.0.0.251", mdns.PORT))
            iface = socket.inet_aton(net.ip) if net.ip else socket.inet_aton("0.0.0.0")
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         socket.inet_aton("224.0.0.251") + iface)
            s.setblocking(False)
            socks.append(s)
        except OSError as e:
            self.log("query listener v4 not used: %s" % ways.err_text(e))
            try:
                s.close()
            except Exception:
                pass
        if net.ifindex:
            try:
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except (AttributeError, OSError):
                    pass
                s6.bind(("ff02::fb", mdns.PORT, 0, net.ifindex))
                s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                              socket.inet_pton(socket.AF_INET6, "ff02::fb")
                              + struct.pack("I", net.ifindex))
                s6.setblocking(False)
                socks.append(s6)
            except OSError as e:
                self.log("query listener v6 not used: %s" % ways.err_text(e))
                try:
                    s6.close()
                except Exception:
                    pass
        if socks:
            self.log("listening for Settings' mDNS question on %d socket(s)"
                     % len(socks))
        return socks

    def _answer_query(self, data, addr):
        """[(dest, packet)] unicast replies; also re-announces
        through every way at once. [] when not Settings asking
        for pairable hosts (or for us)."""
        try:
            flags, questions, _records = mdns.parse(data)
        except Exception:
            return []
        if flags & 0x8000 or not questions or self.ann is None:
            return []
        mine = {self.ann.service.lower(), self.ann.full.lower(),
                self.ann.host.lower()}
        relevant = [q for q in questions
                    if q[0].lower() in mine
                    or q[0].lower().endswith("." + self.ann.service.lower())]
        if not relevant:
            return []
        self.questions_seen += 1
        if self.questions_seen == 1 or self.questions_seen % 20 == 0:
            self.log("Settings asked for pairable hosts (%d question(s) seen); "
                     "answering at once" % self.questions_seen)
        now = time.time()
        if now - self._last_answer >= 0.2:
            self._last_answer = now
            # 设置提问窗口很短：连发三轮全路广播，确保应答
            # 落进 mDNSResponder 缓存、选项刷出来。
            for _ in range(3):
                self._send(self.ttl)
        if addr[1] != mdns.PORT:
            # legacy 单播提问：回同 id+带回问题，提问方才认
            packet = self.ann.packet(self.ttl, msg_id=mdns.query_id(data),
                                     questions=relevant)
        else:
            packet = self.ann.packet(self.ttl)
        return [(addr, packet)]

    def _drain_queries(self, sock):
        for _ in range(32):
            try:
                data, addr = sock.recvfrom(9000)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                # 挂起/切网后提问 socket 可能已死：留在 select 集里
                # 会一直报可读、空转烧 CPU，还永远听不到系统提问。
                # 摘掉关掉，循环里定时重开。
                self.log("query listener died (%s); reopening" % ways.err_text(e))
                if sock in self.query_socks:
                    self.query_socks.remove(sock)
                try:
                    sock.close()
                except OSError:
                    pass
                self._query_reopen_at = time.time() + 2.0
                return
            for dest, packet in self._answer_query(data, addr):
                try:
                    sock.sendto(packet, dest)
                except OSError:
                    pass

    def _loop(self):
        due = 0.0
        try:
            while not self.stop_flag.is_set():
                now = time.time()
                if now >= due:
                    self._send(self.ttl)
                    due = now + (1.0 if now - self.started < FAST_FOR else self.interval)
                    # 每 15 秒记发送计数：下次日志能分清没发出去
                    # 还是发了系统不收。
                    if now - getattr(self, "_sent_logged", 0) >= 15:
                        self._sent_logged = now
                        self.log("announced sent %s" % ", ".join(
                            "%s=%d/%d" % (w.id, w.sent, w.failed)
                            for w in self.ways))
                if now - self._net_checked >= NET_REFRESH:
                    self._net_checked = now
                    try:
                        self._refresh_net()
                    except Exception as e:
                        # 重探失败不能杀广播线程：旧路继续发。
                        self.log("network re-check failed: %s" % e)
                if (self._query_expected
                        and len(self.query_socks) < self._query_expected
                        and now >= self._query_reopen_at
                        and self.net is not None):
                    for sock in self.query_socks:
                        try:
                            sock.close()
                        except OSError:
                            pass
                    self.query_socks = self._open_query_sockets(self.net)
                    if self.query_socks:
                        self._query_expected = len(self.query_socks)
                    # 一只都开不出来时保留期望数，5 秒后再试，
                    # 不把提问应答一次性放弃。
                    self._query_reopen_at = now + 5.0
                for w in self.ways:
                    try:
                        w.drain()
                    except Exception:
                        pass
                try:
                    ready = select.select(
                        [self.listener] + self.query_socks, [], [], 0.2)[0]
                except (OSError, ValueError) as e:
                    # select 集里有已死 socket：清掉提问 socket
                    # 定时重开，广播本身继续，绝不退出循环撤公告。
                    self.log("announce loop select failed (%s); "
                             "dropping query listeners" % e)
                    for sock in self.query_socks:
                        try:
                            sock.close()
                        except OSError:
                            pass
                    self.query_socks = []
                    self._query_reopen_at = now + 2.0
                    continue
                for sock in ready:
                    if sock is not self.listener:
                        self._drain_queries(sock)
                if self.listener not in ready:
                    continue
                try:
                    conn, addr = self.listener.accept()
                except OSError:
                    continue
                self.log("the device connected from %s" % addr[0])
                self._set("connected")
                threading.Thread(target=self._session, args=(conn,), daemon=True).start()
        finally:
            self._close()

    def _issue(self):
        if self.code:
            return self.code
        self.code = new_code()
        self.tries += 1
        self.log("pairing code made (try %d)" % self.tries)
        self.on_state("code", self.code)
        return self.code

    def _session(self, conn):
        conn.setblocking(True)
        conn.settimeout(300)
        h = host.PairableHost(conn, self.identity, self.name, self.log)
        try:
            peer = h.accept(self._issue)
        except host.WrongCode:
            self.log("wrong code typed on the device; issuing a new one")
            self.code = ""
            self._set("wrong")
            if self.tries < MAX_TRIES:
                # 立刻换新码并发出：页面/PiP 先更新，用户再点
                # Pair 时输的是新码，不对着旧码发呆。
                self._issue()
                self._set("announcing")
        except (host.PairError, OSError, ValueError) as e:
            self.log("connection ended: %s" % e)
            if self.state in ("connected", "code"):
                self._set("announcing")
        else:
            self._paired(peer)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _paired(self, peer):
        self.peer = peer
        self.record = identity.PairingRecord(self.identity, peer)
        self.log("paired with %s (%s) in %.1f s" % (peer.name, peer.model, time.time() - self.started))
        self._set("paired", peer.name)
        self.stop_flag.set()

    def _watch(self):
        last = time.time()
        while not self.stop_flag.wait(1.0):
            now = time.time()
            if now - last > 3.5:
                self.log("a-Shell was suspended for %.0f s: nothing was announced meanwhile" % (now - last - 1))
            last = now

    # -- the end -----------------------------------------------------------------------

    def _close(self):
        for _ in range(2):
            self._send(0)
        for w in self.ways:
            w.close()
        for sock in self.query_socks:
            try:
                sock.close()
            except OSError:
                pass
        self.query_socks = []
        try:
            self.listener.close()
        except OSError:
            pass
        self._forget()
        self.log("announcement withdrawn")
        if self.state not in ("paired", "failed"):
            self._set("stopped")

    def stop(self):
        self.stop_flag.set()
        if self.thread:
            self.thread.join(5)

    def wait(self, timeout=None):
        if self.thread:
            self.thread.join(timeout)
        return self.state

    # -- what an earlier start left announced --------------------------------------------

    def _live(self):
        return os.path.join(self.dir, "live.json")

    def _remember(self):
        a = self.ann
        try:
            with open(self._live(), "w") as f:
                json.dump({"service": a.service, "instance": a.instance, "host": a.host, "addresses": a.addresses,
                           "port": a.port, "txt": a.txt, "ways": [w.id for w in self.ways]}, f)
        except OSError:
            pass

    def _forget(self):
        try:
            os.remove(self._live())
        except OSError:
            pass

    def sweep(self):
        """Goodbyes for a name the last run left announced (a-Shell closed
        or suspended before its own goodbye)."""
        try:
            with open(self._live()) as f:
                r = json.load(f)
        except (OSError, ValueError):
            return
        a = mdns.Announcement(r["service"], r["instance"], r["host"], r["addresses"], r["port"],
                              [tuple(kv) for kv in r["txt"]])
        net = ways.Net(self.info or self._discover())
        # goodbye 走 ways.DEFAULT：绑 5353 的 socket 会抢
        # mDNSResponder 的包（见 flow.py），sweep 时也不能开。
        for wid in ways.DEFAULT:
            w = ways.Way(net, wid)
            try:
                w.open()
            except (OSError, ValueError):
                continue
            for _ in range(2):
                w.send(a.packet(0))
            w.close()
        self._forget()
        self.log("withdrew “%s”, left announced by an earlier run" % dict(a.txt).get("name", a.instance))
