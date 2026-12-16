"""
fota.py — client for TCL's FOTA download servers.

Talks to master.tctsdc.com the way the on-device FOTA app does: signs each
request with a VK (SHA-1 over the ordered params plus a shared secret), then
parses the XML fileset. Two secrets are used:

  * OLD  — the legacy decimal "VDKEY", signs download_request.php (the fileset
           + slave hosts for a known tv/fw_id).
  * NEW  — a binary passphrase, signs check_new.php (used to auto-discover a
           device's latest tv/fw_id from just its curef).

No account, no Google, no dongle — only the public service credentials the app
itself posts (see crypto.ENC_ACCOUNT / ENC_PASSWORD).
"""

from __future__ import annotations

import http.client
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterator, Optional

from .crypto import ENC_ACCOUNT, ENC_PASSWORD, is_header_blob

SERVER = "master.tctsdc.com"
USER_AGENT = "com.tcl.fota.system/7.2321.07.14078.141.0 , Android"
_SSL = ssl._create_unverified_context()

# download_request.php signing secret — the legacy decimal VDKEY (live-proven).
_OLD = (
    "1271941121281905392291845155542171963889169361242115412511417616616958244916823523421516924614"
    "3771311619514022614511610020510420117572167139126116825320315911818610818366126430165962312128"
    "72211620511861302106446924625728571011411121471811641125920123641181975581511602312222261817375"
    "462445966911723844130106116313122624220514"
)
# check_new.php signing secret — the binary passphrase (used for tv/fw_id
# discovery). Decodes to the ASCII string "How are you get this key word?".
_NEW = "".join(
    format(b, "08b") for b in b"How are you get this key word?"
)


@dataclass
class FileEntry:
    file_id: str
    rel_url: str
    size: int = 0


@dataclass
class DownloadInfo:
    curef: str
    tv: str
    fw_id: str
    slave: Optional[str]
    encslave: Optional[str]
    files: list[FileEntry] = field(default_factory=list)

    def by_id(self) -> dict[str, str]:
        return {f.file_id: f.rel_url for f in self.files}


def salt() -> str:
    return "%d%06d" % (int(time.time() * 1000), random.randint(0, 999999))


def vk(params: "OrderedDict[str, str]", secret: str) -> str:
    """VK = SHA-1 over 'k1=v1&k2=v2&...&kN=vN{secret}' (secret appended to the
    last value, no trailing '&'), lowercase hex."""
    import hashlib
    items = list(params.items())
    q = "".join(
        ("%s=%s%s" % (k, v, secret)) if i == len(items) - 1 else ("%s=%s&" % (k, v))
        for i, (k, v) in enumerate(items)
    )
    return hashlib.sha1(q.encode()).hexdigest()


class ServerError(RuntimeError):
    """TCL's FOTA server answered with something that isn't its XML (an error
    page, an empty body). Usually temporary on TCL's side."""


#: Retries for a transient failure (TCL's server answering an error page, a dropped or timed-out connection).
#: The error reports showed request_download returning a non-XML page 41 times, and the GUI dying on a single
#: connection reset or timeout; one or two quick retries turn most of those into a normal pull.
RETRY_DELAYS = (2.0, 5.0)
#: Header blobs get longer: they cannot be continued halfway like a body, and a pull that rides out a 30 s Wi-Fi
#: drop in its big files must not lose the small ones to it.
HEADER_RETRY_DELAYS = (2.0, 5.0, 10.0, 20.0)


def is_transient(exc: BaseException) -> bool:
    """A failure worth retrying (and worth a plain 'try again' message, not a crash)."""
    import socket

    if isinstance(exc, ServerError):
        return True
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code >= 500 or exc.code == 429
    return isinstance(exc, (urllib.error.URLError, ConnectionError, TimeoutError, socket.timeout,
                            http.client.HTTPException, ssl.SSLError))


def _retry(fn, *args, delays: Optional[tuple] = None, **kw):
    for delay in (*(RETRY_DELAYS if delays is None else delays), None):
        try:
            return fn(*args, **kw)
        except Exception as e:  # noqa: BLE001 - only transient errors are retried
            if delay is None or not is_transient(e):
                raise
            time.sleep(delay + random.uniform(0, 0.5))
    raise AssertionError("unreachable")  # pragma: no cover


def _post_xml(path: str, params: dict, timeout: int = 30) -> ET.Element:
    return _retry(_post_xml_once, path, params, timeout)


def _post_xml_once(path: str, params: dict, timeout: int = 30) -> ET.Element:
    req = urllib.request.Request(
        "https://%s/%s" % (SERVER, path),
        data=urllib.parse.urlencode(params).encode(),
        headers={"User-Agent": USER_AGENT},
    )
    raw = urllib.request.urlopen(req, timeout=timeout, context=_SSL).read()
    try:
        return ET.fromstring(raw.decode("utf-8", "replace"))
    except ET.ParseError:
        # Seen live: request_download occasionally returns a non-XML page.
        raise ServerError(
            "TCL's update server returned an invalid response to %s "
            "(not XML, %d bytes) - it is usually temporary, try again in a "
            "few minutes" % (path, len(raw))) from None


def discover(curef: str, fv: str = "000000", mode: int = 4) -> tuple[Optional[str], Optional[str]]:
    """Auto-discover (tv, fw_id) for a curef via check_new.php. fv=000000 poses
    as a 'very old' build so the server always offers the latest full image."""
    pre = OrderedDict(
        id="543212345000000", salt=salt(), curef=curef, fv=fv,
        type="Firmware", mode=str(mode), cltp="10",
    )
    p = OrderedDict(pre)
    p["vk"] = vk(pre, _NEW)
    p["cktp"] = "2"; p["rtd"] = "1"; p["chnl"] = "2"; p["osvs"] = "15"; p["ckot"] = "2"
    try:
        root = _post_xml("check_new.php", p, timeout=25)
        return root.findtext(".//TV"), root.findtext(".//FW_ID")
    except Exception:
        return None, None


def check_svn(curef: str, mode: int = 4, fv: str = "000000") -> Optional[str]:
    """The SVN (TCL software version, e.g. 'v9.0.AXAM') from a check — the only
    place it's returned. Used only for the community 'SW ver' column; best-effort."""
    pre = OrderedDict(
        id="543212345000000", salt=salt(), curef=curef, fv=fv,
        type="Firmware", mode=str(mode), cltp="10",
    )
    p = OrderedDict(pre)
    p["vk"] = vk(pre, _NEW)
    p["cktp"] = "2"; p["rtd"] = "1"; p["chnl"] = "2"; p["osvs"] = "15"; p["ckot"] = "2"
    try:
        return _post_xml("check_new.php", p, timeout=20).findtext(".//SVN") or None
    except Exception:
        return None


def request_download(curef: str, tv: str, fw_id: str,
                     fv: str = "AAA000", mode: int = 4) -> DownloadInfo:
    """POST download_request.php -> slaves + the full FILE_LIST. foot=1 makes the
    server return resolvable /body/ paths for FULL (mode 4)."""
    pre = OrderedDict(
        id="543212345000000", salt=salt(), curef=curef, fv=fv, tv=tv,
        type="Firmware", fw_id=fw_id, mode=str(mode), cltp="10",
    )
    p = OrderedDict(pre)
    p["vk"] = vk(pre, _OLD)
    p["cktp"] = "2"; p["rtd"] = "1"; p["foot"] = "1"; p["chnl"] = "2"
    root = _post_xml("download_request.php", p, timeout=30)

    sl = root.find("SLAVE_LIST")
    slave = sl.findtext("SLAVE") if sl is not None else None
    encslave = sl.findtext("ENCRYPT_SLAVE") if sl is not None else None
    files: list[FileEntry] = []
    fl = root.find("FILE_LIST")
    if fl is not None:
        for f in fl.findall("FILE"):
            fid = f.findtext("FILE_ID")
            rel = f.findtext("DOWNLOAD_URL")
            if fid and rel:
                files.append(FileEntry(fid, rel, int(f.findtext("SIZE") or 0)))
    return DownloadInfo(curef, tv, fw_id, slave, encslave, files)


#: Encrypt slave -> the scheme that last gave a good answer, so a network that
#: blocks port 443 costs one short wait, not one per file.
_good_scheme: dict[str, str] = {}
_CONNECT_TIMEOUT = 10


def encrypt_slave_replies(encslave: str, path: str, form: dict,
                          timeout: int) -> Iterator[tuple[str, int, bytes]]:
    """POST `form` to an encrypt slave and yield (scheme, status, body), HTTPS
    first and plain HTTP only if the caller asks for another answer.

    Plain HTTP to a bare IP address is easy for a filter on the way (antivirus,
    VPN, mobile carrier) to answer with its own page, which then looks like a
    broken firmware file (#20). The server's certificate is self-signed and
    expired, so HTTPS here only keeps filters out; whether the bytes are right is
    proven by the padding and TCL's checksums. Raises only if neither connects."""
    body = urllib.parse.urlencode(form).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "User-Agent": USER_AGENT, "Content-Length": str(len(body))}
    order = ["https", "http"]
    if _good_scheme.get(encslave) == "http":
        order.reverse()
    answered, last = False, None
    for scheme in order:
        conn = (http.client.HTTPSConnection(encslave, timeout=_CONNECT_TIMEOUT, context=_SSL)
                if scheme == "https" else http.client.HTTPConnection(encslave, timeout=_CONNECT_TIMEOUT))
        try:
            conn.connect()
            if getattr(conn, "sock", None):
                conn.sock.settimeout(timeout)          # connecting is quick; building a blob is not
            conn.request("POST", path, body, headers)
            resp = conn.getresponse()
            status, data = resp.status, resp.read()
        except (OSError, http.client.HTTPException) as e:
            last = e
            continue
        finally:
            conn.close()
        answered = True
        yield scheme, status, data
    if not answered and last is not None:
        raise last


def fetch_header(encslave: str, rel: str, timeout: int = 120) -> bytes:
    """See _fetch_header_once; a dropped / timed-out connection is retried (GUI crash reports)."""
    return _retry(_fetch_header_once, encslave, rel, timeout, delays=HEADER_RETRY_DELAYS)


def _fetch_header_once(encslave: str, rel: str, timeout: int = 120) -> bytes:
    """POST encrypt_header.php on an encrypt slave -> the raw encrypted header
    blob, or b"" if the server answered with an error status (an error page must
    never reach the decryptor as if it were a blob). A 2xx answer that is not a
    blob is returned as it is, so the caller can refuse it and say what it was."""
    other = b""
    for scheme, status, data in encrypt_slave_replies(
            encslave, "/encrypt_header.php",
            {"account": ENC_ACCOUNT, "password": ENC_PASSWORD, "address": rel}, timeout):
        # Any 2xx carries the blob: since ~2026-10-09 the server answers 206
        # (with no Content-Range) for complete, checksum-valid blobs. Accepting
        # only 200 discarded every header for every device. Integrity is
        # enforced downstream (strict PKCS#7 + the FOOTER checksum), not here.
        if not 200 <= status < 300:
            continue
        if is_header_blob(data):
            _good_scheme[encslave] = scheme
            return data
        other = other or data
    return other


#: body_size() result for a file the CDN no longer has (HTTP 404). Distinct from
#: -1 (network error): retrying a 404 never helps, and expired OTA deltas 404.
BODY_GONE = -2


def body_size(slave: str, rel: str, timeout: int = 25) -> int:
    """Range-probe a body. Returns total size; 0 for an empty body (HTTP 416 or
    a zero-length range) meaning the image lives in the encrypted header;
    BODY_GONE (-2) if the CDN no longer has the file; -1 on any other error."""
    try:
        req = urllib.request.Request(
            "http://%s%s" % (slave, rel),
            headers={"User-Agent": USER_AGENT, "Range": "bytes=0-1"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            cr = r.headers.get("Content-Range", "")
            if "/" in cr:
                return int(cr.split("/")[-1])
            # Range ignored (200): trust Content-Length rather than reading
            # what may be a multi-GB body just to measure it.
            cl = r.headers.get("Content-Length")
            if cl is not None:
                return int(cl)
            return len(r.read(2))
    except Exception as e:
        code = getattr(e, "code", None)
        if code == 416:
            return 0
        if code == 404:
            return BODY_GONE
        return -1


def body_head(slave: str, rel: str, n: int = 64, timeout: int = 25) -> bytes:
    """Fetch the first n bytes of a body (for content-magic naming without a full pull)."""
    try:
        req = urllib.request.Request(
            "http://%s%s" % (slave, rel),
            headers={"User-Agent": USER_AGENT, "Range": "bytes=0-%d" % (n - 1)},
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(n)
    except Exception:
        return b""


def manifest(curef: str, fv: str = "000000",
             mode: int = 4) -> tuple[dict[str, str], Optional[str]]:
    """check_new.php -> ({FILE_ID: coded_filename}, sca_FILE_ID). Used to give
    partitions their server-authoritative names. fv=000000 = universal 'very old'."""
    pre = OrderedDict(
        id="543212345000000", salt=salt(), curef=curef, fv=fv,
        type="Firmware", mode=str(mode), cltp="10",
    )
    p = OrderedDict(pre)
    p["vk"] = vk(pre, _NEW)
    p["cktp"] = "2"; p["rtd"] = "1"; p["chnl"] = "2"; p["osvs"] = "15"; p["ckot"] = "2"
    try:
        root = _post_xml("check_new.php", p, timeout=25)
    except Exception:
        return {}, None
    m: dict[str, str] = {}
    sca: Optional[str] = None
    for f in root.iter("FILE"):
        fid = f.findtext("FILE_ID")
        nm = f.findtext("FILENAME")
        if fid:
            m[fid] = nm or ""
        if nm and nm.endswith(".sca"):
            sca = fid
    return m, sca


def resolve(curef: str, tv: Optional[str] = None, fw_id: Optional[str] = None,
            mode: int = 4, fv: str = "000000") -> tuple[str, Optional[str], Optional[str]]:
    """Fill in a missing tv/fw_id by discovery, also trying the '-V' carrier
    variant of the curef. Returns (curef, tv, fw_id) — any may still be None if
    the server has nothing.

    fv only matters for OTA (mode 2): the server computes a delta from the
    device's *current* firmware, so a real fv must be passed for mode 2 to
    return anything. FULL (mode 4) is fv-independent, hence the '000000'
    'very old build' default."""
    if tv and fw_id:
        return curef, tv, fw_id
    candidates = [curef] if curef.endswith("-V") else [curef, curef + "-V"]
    for cand in candidates:
        ctv, cfw = discover(cand, fv=fv, mode=mode)
        if ctv and cfw:
            return cand, tv or ctv, fw_id or cfw
    return curef, tv, fw_id
