"""Anisette v3: device-identity headers minted by a remote server that runs
Apple's ADI. The server never sees the Apple ID or password: it gets a
random keychain identifier and relays Apple's provisioning blobs.

Identity usage follows Seal's official route (AnisetteClient.swift,
following iLoader/isideload): the fixed server list below (MJ-added
custom servers first, Seal's official server last), and
the client info each server advertises at /v3/client_info is used
verbatim (only "<macOS;" becomes "<Mac OS X;"), paired with the user
agent the server declared. Claiming a different, newer Mac than the
server's ADI was provisioned for is what Apple answers with -29004
"environment mismatch" (and -22410/-80045): the declared environment
must be the environment that minted the headers. The one exception is
Seal's compatible-Mac retry: when Apple refuses the legacy 10.12.6
identity itself (-23782), the same ADI/device is re-declared as the
13.6.7 Mac Seal uses, once.

The v3 server keeps nothing: an identity is its keychain identifier and
`adi_pb`, kept here (vault), stamped by the advertised client info it was
provisioned under. There is no fallback server: if the official server
does not answer, sign-in says so instead of handing the identity to
another operator."""

import base64
import hashlib
import json
import os
import plistlib
import secrets
import time
import uuid

from .. import http, state
from ..log import line as log

# 登录服务器固定列表（MJ 2026-12-25 给定两台自定义在前、官方在后）。
# 2026-12-25 真机：官方服务器声明身份在 SRP init 被 Apple -20970
# 拒绝（两个账号、Seal 与安装器一致），自定义服务器同账号登录成功；
# 故自定义优先，官方保留作最后候选。登录时原样采用各服务器
# /v3/client_info 声明，不冒充、不改写（改写即 -29004）。
SERVERS = [
    # MJ 2026-12-27 定：默认 Seal 官方服务器在前，公共服务器
    # 作后备。身份声明走 iloader-mac/current-mac，不依赖官方
    # 服务器自己的旧声明。
    "https://ani.749863.xyz",
    "https://mac-ani.jkcoxson.com",
    "https://ani.iloader.app",
    "https://ani.sidestore.io",
    "https://ani.sidestore.app",
]

AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# Seal's compatible-Mac identity (AppleAuthenticationDiagnosis
# .compatibleMacData): same model the official servers advertise, paired
# with macOS 13.6.7. Used only after Apple refuses the advertised legacy
# identity with -23782, reusing the same ADI and device identifier.
COMPATIBLE_MAC_CLIENT_INFO = "<MacBookPro13,3> <Mac OS X;13.6.7;22G720> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
COMPATIBLE_MAC_USER_AGENT = "akd/1.0 CFNetwork/1410.1 Darwin/22.6.0"
# Upstream BariStore 1.6.7 current-Mac claim: the identity is
# provisioned under this client info too (state stamped by it), so the
# declared environment is the minting environment. Tried only after
# the advertised identity is refused, never first.
CURRENT_MAC_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
# iLoader 2.4.7 / isideload 1.0.1 default client-info override
# (nab138/isideload 629759e "Fix -29004 environment error"): the
# identity is provisioned under this pair, stamped by it, so its
# state file is separate from every older identity -- the same
# effect as isideload renaming ani_state to ani_state_2.
ILOADER_MAC_CLIENT_INFO = "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
ILOADER_MAC_USER_AGENT = "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0"
LEGACY_MAC_MARKER = "<Mac OS X;10.12.6;16G29>"
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


def chosen():
    """No user-chosen server setting: the fixed SERVERS list is used.
    Any stale setting is ignored."""
    return None


def added():
    """No user-added servers beyond the fixed SERVERS list."""
    return []


def fallbacks(server):
    """No silent fallback: one anisette identity is disclosed to one
    operator only. When its server does not answer, sign-in rotates to a
    fresh identity on another fixed server instead of handing this
    identity's adi_pb to a second operator."""
    return []


def android_adi(info):
    c = info["client_info"].strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def mac_version(client):
    """The macOS version a client info names, as (major, minor), or None."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            rest = client.split(marker, 1)[1]
            text = rest.replace(">", ";").split(";")[0].strip().split(".")
            try:
                return int(text[0]), int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
            except ValueError:
                return None
    return None


# Which client GrandSlam is told it is talking to: exactly what the
# server advertises (Seal/iLoader/isideload), never a newer Mac invented
# here -- that mismatch is -29004. COMPATIBLE_MAC is Seal's one retry
# shape after -23782 on the legacy identity; it is never tried first.
ADVERTISED, COMPATIBLE_MAC = "advertised", "compatible-mac"
CURRENT_MAC = "current-mac"
ILOADER_MAC = "iloader-mac"
# 对齐上游 BariStore：current-mac 先、advertised 后。
# iloader-mac（27.2.1 声明）与 compatible-mac 只保留给旧保存路线/兼容重试。
CLAIMS = (CURRENT_MAC, ADVERTISED)


def authentication_info(advertised):
    """Seal's authenticationClientInfo: advertised verbatim except
    "<macOS;" -> "<Mac OS X;" (Apple 503s the former since 2026-11-19),
    advertised user agent, akd fallback only when the server sent none."""
    info = advertised["client_info"].strip().replace("<macOS;", "<Mac OS X;")
    ua = str(advertised.get("user_agent") or "").strip()
    return {"client_info": info, "user_agent": ua or AKD_USER_AGENT}


def fits(adv, claim):
    if claim == ADVERTISED:
        return True
    if claim in (CURRENT_MAC, ILOADER_MAC):
        # Upstream: only a server naming a Mac can claim another.
        return mac_version(adv["client_info"]) is not None
    if claim == COMPATIBLE_MAC:
        return LEGACY_MAC_MARKER in authentication_info(adv)["client_info"]
    return False


def claim_info(claim, advertised):
    if claim == CURRENT_MAC:
        return {"client_info": CURRENT_MAC_CLIENT_INFO,
                "user_agent": CURRENT_MAC_USER_AGENT}
    if claim == ILOADER_MAC:
        return {"client_info": ILOADER_MAC_CLIENT_INFO,
                "user_agent": ILOADER_MAC_USER_AGENT}
    if claim == COMPATIBLE_MAC:
        return {"client_info": COMPATIBLE_MAC_CLIENT_INFO,
                "user_agent": COMPATIBLE_MAC_USER_AGENT}
    return authentication_info(advertised)


def advertised(client, server):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046)."""
    try:
        try:
            r = client.get(server + "/v3/client_info", timeout=30)
        except http.HttpError:
            time.sleep(1)
            r = client.get(server + "/v3/client_info", timeout=30)
        if not r.ok:
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except http.HttpError as e:
        raise RuntimeError("登录服务器没有响应：%s" % e) from e
    if (not isinstance(info, dict) or not isinstance(info.get("client_info"), str)
            or not isinstance(info.get("user_agent", ""), str)):
        raise RuntimeError("登录服务器返回的身份信息不对")
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if any(len(v) > 512 or not v.isascii() or not v.isprintable()
           for v in info.values()):
        raise RuntimeError("登录服务器返回的身份信息不对")
    if android_adi(info) or not info["client_info"].strip():
        raise RuntimeError("登录服务器身份类型不对，Apple 会拒绝（-80046）")
    if "com.apple.dt.Xcode" in info["client_info"]:
        raise RuntimeError("登录服务器声明了 Xcode 身份，Apple 会在登录初始化时拒绝")
    return info


def advertised_for(client, server, claim):
    """What `server` advertises, for a saved session from before its route
    kept it; when it does not answer, what a fallback advertises if `claim`
    with it gives an identity `server` made here."""
    try:
        return advertised(client, server)
    except RuntimeError as e:
        first = e
    log("anisette: %s" % first)
    for other in fallbacks(server):
        try:
            adv = advertised(client, other)
        except RuntimeError as e:
            log("anisette: %s" % e)
            continue
        if fits(adv, claim) and Anisette(server, claim_info(claim, adv)).adi_pb is not None:
            return adv
    raise first


# 对齐上游 BariStore（2027-01-01 实测）：所有安装器共用的占位序列号
# C02000000000 已被 Apple 拒（-20970，不看账号）；每个身份用自己的
# 10 位序列号并持久保存，旧身份带共享号时换新号（renew_serial）。
SHARED = "C02000000000"


def new_serial():
    return "".join(secrets.choice("0123456789CDFGHJKLMNPQRTVWXY")
                   for _ in range(10))


def serial_pairs(serial):
    return [("X-Apple-I-SRL-NO", serial)] if serial else []


class Headers:
    def __init__(self, machine_id, otp, routing_info, device_id, local_user="", serial=""):
        self.machine_id, self.otp, self.routing_info, self.device_id = machine_id, otp, routing_info, device_id
        self.local_user = local_user
        self.serial = serial

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp),
                ("X-Apple-I-MD-M", self.machine_id)] + serial_pairs(self.serial)

    def cpd(self, client_info=""):
        """The cpd ("client provided data") dictionary GrandSlam requests carry."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US", "pbe": "false", "prkgen": "true",
             "svct": "iCloud",
             "X-Apple-I-Client-Time": time.strftime(
                 "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "X-Apple-I-TimeZone": "UTC", "X-Apple-Locale": "en_US"}
        if self.local_user:
            d["X-Apple-I-MD-LU"] = self.local_user
        d.update(dict(self.pairs()))
        return d


class Anisette:
    def __init__(self, server, info, identity_info=None):
        self.server = server      # provisions / answers get_headers
        self.via = server         # the server that answered last, kept with the identity
        self.info = info
        # The ADI is stamped by the advertised identity it was provisioned
        # under (Seal: state.matches(clientInfo)), not by the server host:
        # servers advertising the same Mac share one ADI,
        # and the compatible-Mac retry reuses the legacy ADI unchanged.
        self.identity_info = identity_info or info
        self.keychain_id = os.urandom(16)
        self.adi_pb = None
        self.serial = new_serial()
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16:
                self.keychain_id = bytes(d["keychain_identifier"])
                stored_pair = (str(d.get("client_info") or ""),
                               str(d.get("user_agent") or ""))
                current_pair = (self.identity_info["client_info"],
                                self.identity_info["user_agent"])
                # 旧条目没有身份对元数据时沿用；有元数据且任一项
                # 变化时只保留设备标识，ADI 按新声明重新 provision。
                if d.get("adi_pb") and (not any(stored_pair)
                                        or stored_pair == current_pair):
                    self.adi_pb = bytes(d["adi_pb"])
            if str(d.get("serial") or ""):
                self.serial = str(d["serial"])
            elif self.adi_pb:
                # 上游：旧身份（无序列号字段）保持无序列号，
                # Apple 接受；只有新身份才生成自己的。
                self.serial = ""
            if d.get("via") in fallbacks(server):
                self.via = d["via"]
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim):
        """None when the claim does not fit: only a server naming a Mac can
        claim another."""
        if not fits(adv, claim):
            return None
        # ADI stamp = the environment that provisions it: advertised
        # for advertised/compatible (compatible re-declares the legacy
        # ADI), the current-Mac claim itself for current-mac.
        stamp = (claim_info(claim, adv)
                 if claim in (CURRENT_MAC, ILOADER_MAC)
                 else authentication_info(adv))
        return cls(server, claim_info(claim, adv), identity_info=stamp)

    def state_path(self):
        kind = hashlib.sha256(
            self.identity_info["client_info"].encode()).hexdigest()[:8]
        return state.path("anisette-%s.plist" % kind)

    def device_id(self):
        return str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return hashlib.sha256(self.keychain_id).hexdigest()

    def reset_adi(self):
        """Drop only the ADI, keep the device identifier (Seal:
        resetProvisioning keeps the stable identifier; rotating it makes
        every retry a brand-new device and feeds Apple's limiting). The
        next headers() re-provisions under the advertised identity."""
        self.adi_pb = None
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def renew_serial(self):
        """旧身份带共享占位序列号时换自己的（上游 renew_serial）。"""
        if self.serial != SHARED:
            return False
        self.serial = new_serial()
        self._save()
        return True

    def forget(self):
        """Upstream BariStore 1.6.7 forget(): a brand-new identity --
        new keychain identifier and no ADI. Since 2026-12-22 Apple
        refuses about half of all new identities with -29004 for good
        (before the password); keeping the device identifier and only
        re-provisioning the ADI rebuilds the same refused identity,
        so a -29004 retry must start from a fresh identifier."""
        self.keychain_id, self.adi_pb, self.serial = os.urandom(16), None, new_serial()
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def _save(self):
        d = {"keychain_identifier": self.keychain_id,
             "client_info": self.identity_info["client_info"],
             "user_agent": self.identity_info["user_agent"]}
        if self.adi_pb:
            d["adi_pb"] = self.adi_pb
        if self.serial:
            d["serial"] = self.serial
        if self.via != self.server:
            d["via"] = self.via
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        for _ in range(3):
            if self.adi_pb is None:
                log("anisette: no ADI for %s; provisioning fresh identity"
                    % self.identity_info["client_info"])
                self._provision(gs)
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._ask(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id(),
                               self.local_user(), self.serial)
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: get_headers: %s" % message)
            if "-45061" in message:
                self.forget()   # upstream: server lost this identity
                continue
            raise RuntimeError("anisette server refused: %s" % message)
        raise RuntimeError("anisette provisioning kept failing")

    def _ask(self, client, body):
        """The reply of the server that answered last, else of the identity's
        own server, else of a fallback, which stays the one asked (kept with
        the identity, so the next run asks it first). Only the identity's own
        server can say it is lost (-45061): another that refuses it (a
        different ADI) is passed over."""
        order = [self.via] + [s for s in [self.server] + fallbacks(self.server) if s != self.via]
        first = None
        for server in order:
            try:
                reply = self._get_headers(client, server, body)
            except RuntimeError as e:
                log("anisette: %s" % e)
                first = first or e
                continue
            if server != self.server and reply.get("result") != "Headers":
                log("anisette: cannot use this identity: %s" % (reply.get("message") or reply))
                continue
            if server != self.via:
                log("anisette: answered for this identity")
                self.via = server
                if self.adi_pb is not None:
                    self._save()
            return reply
        raise first

    def _get_headers(self, client, server, body):
        """POST /v3/get_headers; a 5xx is asked again twice (servers have
        answered one request in three with 502 at times)."""
        for asked in range(1, 4):
            try:
                r = client.post(server + "/v3/get_headers", json=body, timeout=10, redirects=0)
                if r.status >= 500 and asked < 3:
                    r.read()
                    log("anisette: answered %d; asking again" % r.status)
                    time.sleep(1)
                    continue
                if not r.ok:
                    raise http.HttpError("HTTP %d" % r.status)
                reply = r.json()
                if not isinstance(reply, dict) or not reply.get("result"):
                    raise RuntimeError("登录服务器返回的身份头不对")
                if reply["result"] == "Headers" and not all(
                        isinstance(reply.get(k), str) and reply[k].strip()
                        and reply[k].isprintable()
                        for k in ("X-Apple-I-MD-M", "X-Apple-I-MD")):
                    raise RuntimeError("登录服务器返回的身份头不完整")
                return reply
            except http.HttpError as e:
                if asked < 3:
                    log("anisette: %s; asking again" % e)
                    time.sleep(1)
                    continue
                raise RuntimeError("登录服务器没有响应：%s" % e) from e
        raise RuntimeError("登录服务器没有响应")

    def _provision(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        if not self.server.startswith("https://"):
            raise RuntimeError("登录服务器必须用 https")
        ws_url = "wss" + self.server[len("https"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            raise RuntimeError("anisette provisioning socket: %s" % e) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id(),
                 **dict(serial_pairs(self.serial))}
        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    raise RuntimeError("anisette provisioning: %s" % e) from e
                if text is None:
                    raise RuntimeError("anisette provisioning socket closed")
                m = json.loads(text)
                result = m.get("result")
                if result == "GiveIdentifier":
                    reply = {"identifier": base64.b64encode(self.keychain_id).decode()}
                elif result == "GiveStartProvisioningData":
                    r = gs.plist_post(start, {"Header": {}, "Request": {}}, extra)
                    reply = {"spim": str(r.get("spim") or "")}
                elif result == "GiveEndProvisioningData":
                    r = gs.plist_post(finish, {"Header": {}, "Request": {"cpim": str(m.get("cpim") or "")}}, extra)
                    reply = {"ptm": str(r.get("ptm") or ""), "tk": str(r.get("tk") or "")}
                elif result == "ProvisioningSuccess":
                    self.adi_pb = base64.b64decode(m.get("adi_pb") or "")
                    self._save()
                    log("anisette: provisioned")
                    return
                else:
                    raise RuntimeError("anisette provisioning failed: %s %s" % (result, m.get("message") or ""))
                ws.send_text(json.dumps(reply))
        finally:
            ws.close()
