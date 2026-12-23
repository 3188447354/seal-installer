"""One pairing run in a-Shell: announce Seal as a pairable host through
the ways a-Shell has (announcer.py; docs/pairing.md) and wait for Settings to
connect. The code is made as soon as announcing starts and shown in the
page and its Picture in Picture over Settings before the user leaves for
Settings: a-Shell posts no notifications, and the Picture in Picture is
also what keeps a-Shell running behind Settings. The same code serves
reconnects; a wrong code issues a fresh one. Up to three tries."""

import os
import threading
import time

from .. import ashell, state
from ..log import line as log
from . import announcer, identity, mdns, netinfo, ways

DISPLAY_NAME = "Seal Installer"


def fresh_display_name():
    """每次配对一个带随机后缀的新名字。系统配对列表里已有旧身份
    （Seal/旧 Seal Installer）时，恒定名可能被系统归入已配对、
    不在「其他设备」列出；新 identifier 配新名字，系统必列新
    选项。后缀 6 位十六进制：配对次数多了 4 位后缀会与某个
    已配对旧名撞名，又被归入已配对不列出。"""
    return "%s %06X" % (DISPLAY_NAME, int.from_bytes(os.urandom(3), "big"))
TRIES = announcer.MAX_TRIES
WAIT_FOR_DEVICE = 10 * 60
# The first sends happen with a-Shell in front (the tap on Pair), where iOS
# asks for Local Network access; nothing sent by then means it was refused.
LOCAL_NETWORK_WAIT = 20
CANCELLED = "Pairing cancelled."
LOCAL_NETWORK = "%s may not use the local network: turn it on in Settings › Privacy & Security › Local Network." % \
    ashell.app_name()


def record_path():
    return state.path("pairing.plist")


def load_record():
    try:
        with open(record_path(), "rb") as f:
            return identity.PairingRecord.from_bytes(f.read())
    except OSError:
        return None


class Failed(Exception):
    pass


def run(on_event, cancelled=None):
    """Pairs; the PairingRecord. `on_event(kind, value)`:
    ("waiting", (code, attempt, name)), ("connected", (code, attempt)),
    ("code", (code, attempt)), ("wrong", tries_left), ("paired", name).
    `cancelled` (an Event): the page's Cancel, within a second."""
    done = threading.Event()
    seen = {"wrong": 0}
    name = fresh_display_name()

    def on_state(st, text):
        if st == "announcing":
            on_event("waiting", (ann.code, ann.tries, name))
        elif st == "connected":
            on_event("connected", (ann.code, ann.tries))
        elif st == "code":
            on_event("code", (text, ann.tries))
        elif st == "wrong":
            seen["wrong"] += 1
            on_event("wrong", TRIES - seen["wrong"])
            if seen["wrong"] >= TRIES:
                done.set()
        elif st in ("paired", "failed", "stopped"):
            done.set()

    # 走除绑 5353 两路外的全部路（ways.DEFAULT）：绑 5353 的
    # SO_REUSEPORT socket 与 mDNSResponder 同端口会抢包；其余
    # 路含绑 Wi-Fi 接口的 srcbound/boundif，VPN 路由把未绑
    # socket 送出别的接口时它们仍从 Wi-Fi 发。砍到三路后真机
    # 系统仍不列选项，全路广播是真机验证过的形态。
    _local_network_probe()
    ann = announcer.Announcer(state.home(), name, ways.DEFAULT, on_state=on_state,
                              on_log=lambda line: log("pair: %s" % line))
    if not ann.start():
        raise Failed(_why(ann.error))
    try:
        started = time.monotonic()
        while not done.wait(1):
            if cancelled is not None and cancelled.is_set():
                raise Failed(CANCELLED)
            waited = time.monotonic() - started
            if waited > LOCAL_NETWORK_WAIT and ann.state == "announcing" and not any(w.sent for w in ann.ways):
                log("pair: nothing could be sent (%s): no Local Network access" % "; ".join(
                    w.last_error for w in ann.ways if w.last_error))
                raise Failed(LOCAL_NETWORK)
            if waited > WAIT_FOR_DEVICE and ann.state == "announcing":
                raise Failed("Settings did not connect within 10 minutes")
        if ann.state == "paired" and ann.record:
            state.write_private(record_path(), ann.record.to_xml())
            on_event("paired", ann.record.peer.name)
            return ann.record
        if seen["wrong"] >= TRIES:
            raise Failed("Pairing failed after three tries")
        raise Failed(_why(ann.error) if ann.error else "pairing stopped")
    finally:
        ann.stop()


def _local_network_probe():
    """配对前在前台发一个 mDNS 问题到本机 Wi-Fi 地址：iOS 只在
    a-Shell 在前台时弹本地网络权限询问；权限被拒/重置时广播包
    会被静默丢弃，系统里永远没有配对选项。原版在首次配对前
    发此探针，抽取时漏了。"""
    try:
        wifi = netinfo.discover()["wifi"]
        if not wifi:
            return
        import socket
        import struct
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(mdns.header(0, flags=0, questions=1)
                     + mdns.name(announcer.SERVICE)
                     + struct.pack(">HH", mdns.PTR, 1),
                     (wifi["addr"], mdns.PORT))
        finally:
            s.close()
    except Exception as e:
        log("pair: local network probe: %s" % e)


def _why(error):
    if "Wi-Fi" in error:
        return "Pairing needs Wi-Fi: join Wi-Fi and try again."
    return error
