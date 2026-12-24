"""Developer services (developerservices2.apple.com, protocol QH65B2): teams,
devices, development certificates, App IDs, app groups, profiles, and the
v1 bundleIds PATCH that adds Increased Memory Limit."""

import base64
import calendar
import datetime
import json
import plistlib
import time
import uuid

from .. import crypto, der, http, state
from ..log import line as log

MACHINE_NAME = "Seal"
CERTS_FULL = 7460           # submitDevelopmentCSR's code when the team has no room for a certificate
FREE_APP_IDS = 10           # nominal free-team cap; the live quota is listAppIds' availableQuantity
# What only reads is asked again when the network or Apple's server fails
# (issue 29: a refresh from a Shortcut failed where the App IDs came slowly).
READS = {"listTeams", "listDevices", "listAllDevelopmentCerts", "listAppIds", "listApplicationGroups",
         "downloadTeamProvisioningProfile"}
RETRY_WAITS = (1, 3, 6)
# 描述文件下载的响应最大（plist 里 base64 包着整份 profile），
# 真机网络反复在半路 reset：多试几次、退避拉长，每次都是
# 新连接（gs.http 是 fresh client），且 gzip / identity 两路
# 轮换——压缩路在途字节少，明文路避开压缩流被掐的形状。
PROFILE_RETRY_WAITS = (2, 5, 10, 20)
PROFILE_ENCODINGS = ("gzip", "identity")


class PortalError(Exception):
    def __init__(self, message, code=0):
        super().__init__(message)
        self.message, self.code = message, code

    def __str__(self):
        return self.message if self.code == 0 else "%s (Apple code %d)" % (self.message, self.code)


# "Your session has expired. Please log in." (Xcode's DVTPortalServiceErrorDomain 1100).
SESSION_EXPIRED = 1100


class SessionEnded(PortalError):
    """The developer services refused the session's token (1100, or HTTP
    401): its account is marked `ended`, and a new token, else a new sign-in,
    is what helps."""


class DevCert:
    """A development certificate: DER, its key, the serial AltStore-family
    apps match ALTCertificateID against, and the machineId sent with the CSR
    (the password of ALTCertificate.p12)."""

    def __init__(self, der_bytes, key, serial, machine_id):
        self.der, self.key, self.serial, self.machine_id = der_bytes, key, serial, machine_id

    @classmethod
    def listed(cls, c, content, key):
        return cls(content, key, _s(c, "serialNumber") or _s(c, "serialNum"), _s(c, "machineId"))


class Team:
    """`free`: a free Apple ID's team (the Xcode free provisioning
    membership): 10 App IDs a week, 7-day profiles, 3 apps on a device. Paid
    teams (the Apple Developer Program) have none of these limits."""

    def __init__(self, id, name, kind, free):
        self.id, self.name, self.kind, self.free = id, name, kind, free


def is_free(t):
    """Whether listTeams describes a free team, as AltSign reads it: a company
    is paid; an individual is free when its only membership is the free one
    (no memberships at all: treated as free, the stricter case)."""
    if _s(t, "type") in ("Company/Organization", "In-House"):
        return False
    names = [_s(m, "name").lower() for m in _list(t, "memberships")]
    return not names or (len(names) == 1 and "free" in names[0])


class AppId:
    """`expires`: unix seconds; 0 when Apple gives none (paid teams)."""

    def __init__(self, id, identifier, name, features, expires):
        self.id, self.identifier, self.name, self.features, self.expires = id, identifier, name, features, expires


class AppIdInventory:
    """listAppIds reply: the App IDs plus Apple's own quota counters.

    `available_quantity` is how many *new* App IDs Apple will register
    right now (rolling 7-day window on free teams); it is not
    max-minus-listed: expired-but-listed IDs, IDs registered by other
    tools, and window roll-off all make the two differ. Either counter
    is None when Apple omits it (seen on paid teams / empty replies);
    callers must then show "not provided", never guess from the list.
    """

    def __init__(self, app_ids, max_quantity, available_quantity):
        self.app_ids = app_ids
        self.max_quantity = max_quantity
        self.available_quantity = available_quantity


def _quantity(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if v >= 0 else None
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def _s(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def _list(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _unix(v):
    if isinstance(v, datetime.datetime):
        return calendar.timegm(v.utctimetuple()) if v.tzinfo else calendar.timegm(v.timetuple())
    return 0


def to_app_id(d):
    features = d.get("features") if isinstance(d.get("features"), dict) else {}
    return AppId(_s(d, "appIdId"), _s(d, "identifier"), _s(d, "name"), dict(features), _unix(d.get("expirationDate")))


def clean_name(name):
    """Apple accepts letters, digits and spaces in App ID names."""
    cleaned = "".join(c if (c.isascii() and c.isalnum()) or c == " " else " " for c in name)
    trimmed = " ".join(cleaned.split())
    return trimmed[:60] if trimmed else "Seal App"


def spki_matches(spki, pkcs1_public):
    return pkcs1_public in spki


def load_key():
    try:
        with open(state.path("signing-key.der"), "rb") as f:
            return crypto.rsa_from_der(f.read())
    except (OSError, ValueError, TypeError):
        return None


def load_or_create_key():
    key = load_key()
    if key is not None:
        return key
    log("portal: generating a 2048-bit signing key")
    key = crypto.rsa_generate(2048)
    state.write_private(state.path("signing-key.der"), crypto.rsa_to_der(key))
    return key


def build_csr(key):
    """PKCS#10 request, PEM, subject CN/O/C as Xcode's."""
    rdn = lambda o, v: der.set_of(der.seq(der.oid(o), v))
    subject = der.seq(rdn("2.5.4.6", der.printable("US")), rdn("2.5.4.10", der.utf8("Seal")),
                      rdn("2.5.4.3", der.utf8("Seal")))
    spki = der.seq(der.seq(der.oid("1.2.840.113549.1.1.1"), der.null()), der.bits(crypto.rsa_public_pkcs1(key)))
    info = der.seq(der.integer(0), subject, spki, der.ctx(0, b""))
    signature = crypto.rsa_sign_sha256(key, info)
    csr = der.seq(info, der.seq(der.oid("1.2.840.113549.1.1.11"), der.null()), der.bits(signature))
    b64 = base64.b64encode(csr).decode()
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return "-----BEGIN CERTIFICATE REQUEST-----\n%s\n-----END CERTIFICATE REQUEST-----\n" % lines


class CertSummary:
    """A development certificate as Options › Apple ID › Certificates lists
    it: serial, the machine name the tool that made it gave, expiry (unix
    seconds), whether Seal signs with it."""

    def __init__(self, serial, name, expires, current):
        self.serial, self.name, self.expires, self.current = serial, name, expires, current

    def json(self):
        return {"serial": self.serial, "name": self.name, "expires": self.expires, "current": self.current}


class Portal:
    def __init__(self, gs, account):
        self.gs, self.account = gs, account

    def _headers(self):
        try:
            a = self.gs.portal_headers()
        except Exception as e:
            raise PortalError(str(e)) from e
        h = self.gs.base_headers(False)
        h["X-Xcode-Version"] = "26.0"   # Seal's portal-session version
        h.update(dict(a.pairs()))
        h["X-Apple-GS-Token"] = self.account.xcode_token
        h["X-Apple-I-Identity-Id"] = self.account.adsid
        return h

    def call(self, endpoint, team=None, body=None, large=False):
        platform = "" if endpoint == "listTeams" else "ios/"
        url = "https://developerservices2.apple.com/services/QH65B2/%s%s.action?clientId=XABBG36SBA" % (
            platform, endpoint)
        body = dict(body or {})
        body.update({"clientId": "XABBG36SBA", "protocolVersion": "QH65B2",
                     "requestId": str(uuid.uuid4()).upper(), "userLocale": ["en_US"]})
        if team:
            body["teamId"] = team
        if large:
            waits = list(PROFILE_RETRY_WAITS)
        elif endpoint in READS:
            waits = list(RETRY_WAITS)
        else:
            waits = []
        attempt = 0
        while True:
            attempt += 1
            try:
                headers = self._headers()
                if large:
                    # 大响应两路轮换 + 明说关连接：每次重试都是
                    # 新连接（fresh client），不复用被 reset 的那条。
                    headers["Accept-Encoding"] = PROFILE_ENCODINGS[
                        (attempt - 1) % len(PROFILE_ENCODINGS)]
                    headers["Connection"] = "close"
                # large（描述文件下载）优先 curl 子进程：Python
                # socket 真机大响应必 reset，curl 失败自动回退。
                r = self.gs.http.post(url, headers=headers,
                                      body=plistlib.dumps(body, fmt=plistlib.FMT_XML),
                                      via_curl=large)
                text = r.read()
            except PortalError as e:
                # anisette 取头 TLS EOF 等网络失败：读请求重试，别误判会话失效
                if waits:
                    log("portal: %s headers: %s; again in %d s" % (endpoint, e, waits[0]))
                    time.sleep(waits.pop(0))
                    continue
                raise
            except http.HttpError as e:
                if waits:
                    log("portal: %s: %s; again in %d s" % (endpoint, e, waits[0]))
                    time.sleep(waits.pop(0))
                    continue
                raise PortalError("developer services: %s" % e) from e
            try:
                reply = plistlib.loads(text)
                if not isinstance(reply, dict):
                    raise ValueError
                break
            except Exception:
                # 读请求响应被截断（200 但 plist 解析不出）与 5xx
                # 同类退避重试；写请求不盲目重发，只报截断。
                # 401 是会话失效，不重试。
                if waits and r.status != 401:
                    log("portal: %s: HTTP %d unparseable (%d bytes); "
                        "again in %d s" % (endpoint, r.status, len(text),
                                           waits[0]))
                    time.sleep(waits.pop(0))
                    continue
                message = "developer services answer truncated (HTTP %d): %s" % (r.status, text[:160].decode("utf-8", "replace"))
                if r.status == 401:
                    self.account.ended = True
                    raise SessionEnded(message)
                raise PortalError(message)
        code = reply.get("resultCode", 0)
        if isinstance(code, int) and code != 0:
            message = _s(reply, "userString") or _s(reply, "resultString") or "refused"
            log("portal: %s -> %d %s" % (endpoint, code, message))
            if code == SESSION_EXPIRED:
                self.account.ended = True
                raise SessionEnded(message, code)
            raise PortalError(message, code)
        return reply

    def teams(self):
        r = self.call("listTeams")
        return [Team(_s(t, "teamId"), _s(t, "name"), _s(t, "type"), is_free(t)) for t in _list(r, "teams")]

    def ensure_device(self, team, udid, name):
        """Registers the device unless the team already has it."""
        norm = lambda u: u.replace("-", "").lower()
        if any(norm(_s(d, "deviceNumber")) == norm(udid) for d in _list(self.call("listDevices", team), "devices")):
            return
        self.call("addDevice", team, {"deviceNumber": udid, "name": name})

    def certificates(self, team):
        return _list(self.call("listAllDevelopmentCerts", team), "certificates")

    def certificate_list(self, team):
        """The team's development certificates, newest expiry last."""
        key = load_key()
        modulus = crypto.rsa_public_pkcs1(key) if key is not None else None
        out = []
        for c in self.certificates(team):
            content = c.get("certContent") if isinstance(c.get("certContent"), bytes) else b""
            try:
                info = der.cert_info(content)
            except ValueError:
                info = None
            expires = _unix(c.get("expirationDate")) or (info.not_after if info else 0)
            current = bool(info and modulus and spki_matches(info.spki, modulus))
            name = _s(c, "machineName") or _s(c, "name") or "Unnamed"
            out.append(CertSummary(_s(c, "serialNumber") or _s(c, "serialNum"), name, expires, current))
        out.sort(key=lambda c: c.expires)
        return out

    def revoke(self, team, serial):
        self.call("revokeDevelopmentCert", team, {"serialNumber": serial})

    def certificate(self, team):
        """Our development certificate and its key, reused while Apple still
        lists it; a new one otherwise. When the team has no room (7460),
        nothing is revoked here: a certificate Seal cannot sign with is
        another tool's, or Seal's on another device with this Apple ID,
        and revoking it stops that one's apps; the caller asks (CERTS_FULL)."""
        key = load_or_create_key()
        modulus = crypto.rsa_public_pkcs1(key)
        for c in self.certificates(team):
            content = c.get("certContent")
            if isinstance(content, bytes):
                try:
                    if spki_matches(der.cert_info(content).spki, modulus):
                        return DevCert.listed(c, content, key)
                except ValueError:
                    pass
        machine_id = str(uuid.uuid4()).upper()
        try:
            submitted = self.call("submitDevelopmentCSR", team, {"csrContent": build_csr(key),
                                                                 "machineName": MACHINE_NAME, "machineId": machine_id})
        except PortalError as e:
            if e.code != CERTS_FULL:
                raise
            # 7460 也可能是上次 CSR 已签发/pending、列表没刷新：
            # 重查一次，能配对就复用现有证书，不直接失败。
            for c in self.certificates(team):
                content = c.get("certContent")
                if isinstance(content, bytes):
                    try:
                        if spki_matches(der.cert_info(content).spki, modulus):
                            return DevCert.listed(c, content, key)
                    except ValueError:
                        pass
            raise
        request = submitted.get("certRequest") if isinstance(submitted.get("certRequest"), dict) else {}
        request_id = _s(request, "certRequestId")
        for c in self.certificates(team):
            content = c.get("certContent") if isinstance(c.get("certContent"), bytes) else b""
            try:
                matches_key = spki_matches(der.cert_info(content).spki, modulus)
            except ValueError:
                matches_key = False
            if (request_id and _s(c, "certificateId") == request_id) or matches_key:
                cert = DevCert.listed(c, content, key)
                cert.machine_id = cert.machine_id or machine_id
                log("portal: new certificate %s" % cert.serial)
                return cert
        raise PortalError("Apple issued a certificate but does not list it yet; try again in a minute")

    def adopt(self, team, cert_der, key):
        """Options › Apple ID › Certificates › Import: the key of a
        certificate the team still lists (Seal's on another device,
        exported there) becomes the one Seal signs with, so both devices
        sign with one certificate and neither has to revoke the other's."""
        try:
            info = der.cert_info(cert_der)
        except ValueError as e:
            raise PortalError(str(e)) from e
        if not spki_matches(info.spki, crypto.rsa_public_pkcs1(key)):
            raise PortalError("The key in the file does not belong to its certificate.")
        listed = next((c for c in self.certificates(team) if c.get("certContent") == cert_der), None)
        if listed is None:
            raise PortalError("This Apple ID does not list that certificate: it belongs to another Apple ID, or it "
                              "was revoked. Export it again where Seal signs with it.")
        state.write_private(state.path("signing-key.der"), crypto.rsa_to_der(key))
        return DevCert.listed(listed, cert_der, key).serial

    def app_id_inventory(self, team):
        reply = self.call("listAppIds", team)
        return AppIdInventory(
            [to_app_id(d) for d in _list(reply, "appIds")],
            _quantity(reply.get("maxQuantity")),
            _quantity(reply.get("availableQuantity")),
        )

    def app_ids(self, team):
        return self.app_id_inventory(team).app_ids

    def add_app_id(self, team, identifier, name):
        r = self.call("addAppId", team, {"identifier": identifier, "name": clean_name(name)})
        if not isinstance(r.get("appId"), dict):
            raise PortalError("addAppId answered without an App ID")
        return to_app_id(r["appId"])

    def update_features(self, team, app, features):
        body = dict(features)
        body["appIdId"] = app.id
        r = self.call("updateAppId", team, body)
        return to_app_id(r["appId"]) if isinstance(r.get("appId"), dict) else app

    def group_id(self, team, group):
        """The portal's id of an app group, created when missing; None when
        the team refuses groups."""
        r = self.call("listApplicationGroups", team)
        for g in _list(r, "applicationGroupList"):
            if _s(g, "identifier") == group:
                return _s(g, "applicationGroup")
        try:
            r = self.call("addApplicationGroup", team, {"identifier": group,
                                                        "name": clean_name("Seal %s" % group)})
            return _s(r["applicationGroup"], "applicationGroup") if isinstance(r.get("applicationGroup"), dict) \
                else None
        except PortalError as e:
            log("portal: cannot create group %s: %s" % (group, e))
            return None

    def assign_group(self, team, app, group_id):
        """Enables App Groups on the App ID when it is off and assigns the
        group. False when the team refuses."""
        if app.features.get("APG3427HIY") is not True:
            try:
                self.update_features(team, app, {"APG3427HIY": True})
            except PortalError:
                return False
        try:
            ids = group_id if isinstance(group_id, list) else [group_id]
            self.call("assignApplicationGroupToAppId", team, {"appIdId": app.id, "applicationGroups": ids})
            return True
        except PortalError:
            return False

    def profile(self, team, app):
        r = self.call("downloadTeamProvisioningProfile", team,
                      {"appIdId": app.id}, large=True)
        p = r.get("provisioningProfile") if isinstance(r.get("provisioningProfile"), dict) else {}
        if not isinstance(p.get("encodedProfile"), bytes):
            raise PortalError("Apple sent no provisioning profile")
        return bytes(p["encodedProfile"])

    def add_capability(self, team, app, capability):
        """Enable one capability on an App ID via the v1 bundleIds
        PATCH (the channel Increased Memory Limit uses; capability
        ids like HEALTHKIT / ASSOCIATED_DOMAINS). One at a time so
        a refused capability never blocks the rest. Needs a new
        profile and a reinstall to apply. Raises PortalError when
        Apple refuses (free teams refuse most); the caller degrades
        that entitlement instead of stopping the signing."""
        body = {"data": {
            "type": "bundleIds", "id": app.id,
            "attributes": {"hasExclusiveManagedCapabilities": False, "teamId": team, "bundleType": "bundle",
                           "identifier": app.identifier, "seedId": team, "name": app.name},
            "relationships": {"bundleIdCapabilities": {"data": [{
                "type": "bundleIdCapabilities",
                "attributes": {"settings": [], "enabled": True},
                "relationships": {"capability": {"data": {"id": capability, "type": "capabilities"}}},
            }]}},
        }}
        h = self._headers()
        h["Content-Type"] = "application/vnd.api+json"
        h["Accept"] = "application/vnd.api+json"
        try:
            r = self.gs.http.patch("https://developerservices2.apple.com/services/v1/bundleIds/" + app.id, headers=h,
                                   body=json.dumps(body, separators=(",", ":")))
            text = r.read()
        except http.HttpError as e:
            raise PortalError(str(e)) from e
        if not r.ok:
            raise PortalError("Apple refused %s (HTTP %d): %s" % (
                capability, r.status, text[:200].decode("utf-8", "replace")))

    def add_increased_memory(self, team, app):
        """Increased Memory Limit on an App ID (works on free teams, as
        GetMoreRam and isideload show)."""
        self.add_capability(team, app, "INCREASED_MEMORY_LIMIT")
