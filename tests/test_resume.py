"""v4.5.3: interrupted downloads continue, and a failure says what it was.

The anonymous reports showed 19 pulls of 15 devices ending in "pull_error" and
10 more in "body_short". A single dropped connection failed a multi-GB file, a
server that closed early also got the partial file deleted, and the report did
not say which of network, disk or permissions it was.

The CDN here is a real HTTP server that misbehaves on request.
"""

import errno
import hashlib
import http.client
import http.server
import io
import os
import random
import socket
import struct
import threading
import time
import urllib.error
import zipfile

import pytest
from Crypto.Cipher import AES

from tcl_fw import crypto, download, fota, naming, puller, reporting
from tcl_fw.download import PartChecksums
from tcl_fw.fota import DownloadInfo, FileEntry

MB = 1 << 20
BODY = random.Random(1).randbytes(11 * MB + 123)
FOOT = random.Random(2).randbytes(4096)


def sha1(b):
    return hashlib.sha1(b).hexdigest()


def encrypt(plain):
    n = 16 - len(plain) % 16
    return AES.new(crypto.KEY, AES.MODE_ECB).encrypt(plain + bytes([n]) * n)


class Cdn(http.server.BaseHTTPRequestHandler):
    data, cut, how, honour_range, starts, etags = b"", None, "reset", True, [], None

    def do_GET(self):
        c = type(self)
        rng = self.headers.get("Range")
        start = int(rng.split("=")[1].split("-")[0]) if rng else 0
        c.starts.append(start)
        if not c.honour_range:
            rng, start = None, 0
        chunk = c.data[start:]
        self.send_response(206 if rng else 200)
        if rng:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, len(c.data) - 1, len(c.data)))
        self.send_header("Content-Length", str(len(chunk)))
        if c.etags:
            self.send_header("ETag", c.etags.pop(0) if len(c.etags) > 1 else c.etags[0])
        self.end_headers()
        cut = c.cut.pop(0) if isinstance(c.cut, list) and c.cut else (None if isinstance(c.cut, list) else c.cut)
        if cut is None or len(chunk) <= cut:
            self.wfile.write(chunk)
            return
        self.wfile.write(chunk[:cut])
        self.wfile.flush()
        self.close_connection = True
        if c.how == "reset":
            time.sleep(0.2)                 # a reset also destroys what the client has not read yet
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.connection.close()

    def handle(self):
        try:
            super().handle()
        except (OSError, ValueError):       # the connection this test just cut
            pass

    def finish(self):
        try:
            super().finish()
        except (OSError, ValueError):
            pass

    def log_message(self, *a):
        pass


@pytest.fixture
def cdn(monkeypatch):
    Cdn.data, Cdn.cut, Cdn.how, Cdn.honour_range, Cdn.starts, Cdn.etags = BODY, None, "reset", True, [], None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cdn)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    # the test server has no TLS; a switch to https must not slow or fail the suite
    real = download.urllib.request.urlopen

    def plain(req, *a, **k):
        req.full_url = req.full_url.replace("https://", "http://")
        return real(req, *a, **k)

    monkeypatch.setattr(download.urllib.request, "urlopen", plain)
    yield "127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def pull(cdn, monkeypatch, tmp_path):
    def run(body=BODY, foot=FOOT, sums=True, name="system.img", head=None):
        monkeypatch.setattr(fota, "fetch_header", lambda *a, **k: encrypt(foot))
        monkeypatch.setattr(puller, "fetch_checksums",
                            lambda *a, **k: PartChecksums(sha1(body), sha1(foot)) if sums else None)
        f = FileEntry("7", "/body/x/7")
        plan = puller.PullPlan(info=DownloadInfo("X-1", "tv", "fw", cdn, "enc.invalid", [f]),
                               names={"7": name}, sizes={"7": len(body)}, heads={"7": body[:65536] if head is None else head})
        return puller.pull_one(plan, f, str(tmp_path))
    return run


# ── a dropped connection no longer fails the file ────────────────────────────

@pytest.mark.parametrize("how", ["reset", "early"])
def test_an_interrupted_body_continues_and_is_byte_exact(pull, tmp_path, how):
    Cdn.how, Cdn.cut = how, [5 * MB, 5 * MB]
    r = pull()
    assert r.error is None and r.verified is True
    assert (tmp_path / "system.img").read_bytes() == BODY + FOOT
    assert len(Cdn.starts) == 3 and 0 == Cdn.starts[0] < Cdn.starts[1] < Cdn.starts[2]     # continued, not restarted


def test_a_server_that_ignores_range_still_gives_the_right_bytes(pull, tmp_path):
    Cdn.honour_range, Cdn.cut = False, [5 * MB]
    r = pull()
    assert r.error is None and r.verified is True
    assert (tmp_path / "system.img").read_bytes() == BODY + FOOT


@pytest.mark.parametrize("how", ["reset", "early"])
def test_an_interrupted_zip_wrapped_image_continues(pull, tmp_path, how):
    image = b"\x3a\xff\x26\xed" + random.Random(3).randbytes(9 * MB)
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("system.mbn", image)
    blob = z.getvalue()
    body, foot = blob[:-4096], blob[-4096:]
    assert naming.zip_wrapped_image(body[:65536])
    Cdn.data, Cdn.how, Cdn.cut = body, how, [5 * MB]
    r = pull(body=body, foot=foot)
    assert r.error is None and r.verified is True
    assert (tmp_path / "system.img").read_bytes() == image


def test_a_connection_that_keeps_dropping_still_finishes_if_it_moves(cdn, tmp_path, monkeypatch):
    monkeypatch.setattr(download, "RESUME_PROGRESS", MB)
    Cdn.how, Cdn.cut = "early", [int(1.5 * MB)] * 20                      # more drops than RESUME_DELAYS
    d = tmp_path / "x"
    assert download.stream_body(cdn, "/b", str(d)) == len(BODY)
    assert d.read_bytes() == BODY and len(Cdn.starts) > len(download.RESUME_DELAYS) + 1


# ── when it cannot finish: nothing lost, nothing wrong ───────────────────────

def test_giving_up_keeps_the_part_and_the_next_pull_continues(pull, tmp_path):
    Cdn.how, Cdn.cut = "early", [5 * MB] + [0] * 20
    r = pull()
    assert r.code == "body_short" and not (tmp_path / "system.img").exists()
    part = tmp_path / ".7.part"
    assert part.read_bytes() == BODY[:5 * MB]                             # 4.5.2 deleted this
    Cdn.cut, Cdn.starts = None, []
    r = pull()
    assert r.error is None and r.verified is True and Cdn.starts == [5 * MB]
    assert (tmp_path / "system.img").read_bytes() == BODY + FOOT


def test_a_dead_network_gives_up_with_plain_words(pull, tmp_path):
    Cdn.cut = 0
    r = pull()
    assert r.code == "pull_error" and "pull again to continue" in r.error
    assert len(Cdn.starts) == len(download.RESUME_DELAYS)
    assert list(tmp_path.iterdir()) == []


def test_a_file_that_changed_on_the_server_is_never_mixed(pull, tmp_path):
    Cdn.cut, Cdn.etags = [5 * MB], ['"a"', '"b"']
    r = pull()
    assert r.code == "pull_error" and "changed on the server" in r.error
    assert list(tmp_path.iterdir()) == []


def test_not_found_is_not_retried(cdn, tmp_path, monkeypatch):
    calls = []

    def gone(req, timeout=0):
        calls.append(1)
        raise urllib.error.HTTPError("u", 404, "nf", {}, None)

    monkeypatch.setattr(download.urllib.request, "urlopen", gone)
    with pytest.raises(urllib.error.HTTPError):
        download.stream_body(cdn, "/b", str(tmp_path / "x"))
    assert len(calls) == 1


def test_a_full_disk_is_not_mistaken_for_the_network(pull, tmp_path, monkeypatch):
    class Full(io.BytesIO):
        def write(self, b):
            raise OSError(errno.ENOSPC, "No space left on device", r"C:\Users\kasey\fw\system.img")

    monkeypatch.setattr(download, "open", lambda *a, **k: Full(), raising=False)
    r = pull()
    assert "disk is full" in r.error and len(Cdn.starts) == 1             # no retry
    assert r.event["exc_type"] == "OSError" and r.event["errno"] == errno.ENOSPC


@pytest.mark.parametrize("wrapped", [False, True])
def test_a_failed_look_at_the_file_is_taken_again(pull, tmp_path, wrapped):
    """Naming reads the first bytes once and gets b"" on any error. Taking that
    for "not wrapped" saved the zip under the image's name, checksums matching;
    refusing the file would lose plain images that are fine."""
    image = BODY
    if wrapped:
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("system.mbn", b"\x3a\xff\x26\xed" + BODY)
        image = b"\x3a\xff\x26\xed" + BODY
        body, foot = z.getvalue()[:-4096], z.getvalue()[-4096:]
    else:
        body, foot, image = BODY, FOOT, BODY + FOOT
    Cdn.data, Cdn.cut = body, [0]                                         # the second look is cut off too
    r = pull(body=body, foot=foot, head=b"")
    assert r.error is None and r.verified is True
    assert (tmp_path / "system.img").read_bytes() == image


def test_no_look_at_all_writes_nothing(pull, tmp_path):
    Cdn.cut = 0
    r = pull(head=b"")
    assert r.code == "pull_error" and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("https", [403, 404, '"other file"', "refused"])
def test_https_can_never_end_a_download_that_http_would_finish(pull, tmp_path, monkeypatch, https):
    """Some CDN host may not serve HTTPS, or serve something else there."""
    plain, asked = download.urllib.request.urlopen, []

    def urlopen(req, *a, **k):
        asked.append(req.full_url.split(":")[0])
        if asked[-1] == "http":
            return plain(req, *a, **k)
        if https == "refused":
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
        if isinstance(https, int):
            raise urllib.error.HTTPError(req.full_url, https, "no", {}, None)
        Cdn.etags = [https, '"a"']
        return plain(req, *a, **k)

    monkeypatch.setattr(download.urllib.request, "urlopen", urlopen)
    Cdn.how, Cdn.cut, Cdn.etags = "early", [5 * MB, 0], ['"a"']
    r = pull()
    assert asked == ["http", "http", "https", "http"]
    assert r.error is None and r.verified is True
    assert (tmp_path / "system.img").read_bytes() == BODY + FOOT


def test_a_briefly_locked_file_is_renamed_after_all(tmp_path, monkeypatch):
    real, tries = os.replace, []

    def locked(a, b):
        tries.append(1)
        if len(tries) < 3:
            raise PermissionError(13, "The process cannot access the file")
        return real(a, b)

    monkeypatch.setattr(puller.os, "replace", locked)
    (tmp_path / "a").write_bytes(b"x")
    puller._replace(str(tmp_path / "a"), str(tmp_path / "b"))
    assert (tmp_path / "b").read_bytes() == b"x" and len(tries) == 3


# ── disk space ───────────────────────────────────────────────────────────────

def test_space_needed_counts_what_is_already_there(tmp_path, monkeypatch):
    files = [FileEntry(i, "/" + i) for i in "abc"]
    plan = puller.PullPlan(info=DownloadInfo("X", "t", "f", "s", "e", files),
                           names={"a": "system.img", "b": "vendor.img"}, sizes={"a": 1000, "b": 500, "c": 0})
    assert puller.space_needed(plan, files, str(tmp_path)) == 1500
    (tmp_path / "system.img").write_bytes(b"x" * 1100)                    # body + footer, complete
    (tmp_path / ".b.part").write_bytes(b"x" * 200)
    assert puller.space_needed(plan, files, str(tmp_path)) == 300
    monkeypatch.setattr(puller.shutil, "disk_usage", lambda p: type("U", (), {"free": 299})())
    assert "Not enough disk space" in puller.space_warning(plan, files, str(tmp_path))
    monkeypatch.setattr(puller.shutil, "disk_usage", lambda p: type("U", (), {"free": 300})())
    assert puller.space_warning(plan, files, str(tmp_path)) is None


# ── #20: something else answers instead of TCL's server ──────────────────────

PAGE = b"<html><head><title>Blocked</title><style>p{}</style></head><body><p>This site is blocked by SafeNet</p></body></html>"


@pytest.fixture
def slave(monkeypatch):
    """Fake encrypt slave: answers per scheme; an exception instance is raised."""
    answers, asked = {}, []

    def conn(scheme):
        class Conn:
            sock = None

            def __init__(self, host, **k):
                pass

            def connect(self):
                if isinstance(answers[scheme], Exception):
                    raise answers[scheme]

            def request(self, *a, **k):
                asked.append(scheme)
                self.connect()

            def getresponse(self):
                status, body = answers[scheme]
                return type("R", (), {"status": status, "read": lambda s: body})()

            def close(self):
                pass
        return Conn

    monkeypatch.setattr(fota.http.client, "HTTPConnection", conn("http"))
    monkeypatch.setattr(fota.http.client, "HTTPSConnection", conn("https"))
    return answers, asked


def test_headers_come_over_https_first(slave):
    answers, asked = slave
    answers.update(https=(206, encrypt(b"AVB0")), http=(200, PAGE))
    assert fota.fetch_header("enc", "/x") == encrypt(b"AVB0") and asked == ["https"]


def test_plain_http_is_the_fallback_and_is_remembered(slave):
    answers, asked = slave
    answers.update(https=ConnectionRefusedError(111, "refused"), http=(206, encrypt(b"AVB0")))
    assert fota.fetch_header("enc", "/x") == encrypt(b"AVB0")
    answers["https"] = (200, PAGE)
    assert fota.fetch_header("enc", "/y") == encrypt(b"AVB0") and asked == ["http", "http"]


def test_a_web_page_over_https_does_not_stop_a_good_http_answer(slave):
    answers, asked = slave
    answers.update(https=(200, PAGE), http=(206, encrypt(b"AVB0")))
    assert fota.fetch_header("enc", "/x") == encrypt(b"AVB0") and asked == ["https", "http"]


def test_a_page_instead_of_firmware_is_named_for_the_user(slave, tmp_path):
    answers, _ = slave
    answers.update(https=(200, PAGE), http=(200, PAGE))
    f = FileEntry("9", "/body/x/9")
    plan = puller.PullPlan(info=DownloadInfo("X", "t", "f", "s", "enc", [f]), sizes={"9": 0})
    r = puller.pull_one(plan, f, str(tmp_path))
    assert r.code == "header_rejected" and "This site is blocked by SafeNet" in r.error
    assert "VPN, antivirus" in r.error and "<p>" not in r.error and r.event is None


def test_no_connection_at_all_is_still_an_error(slave):
    answers, _ = slave
    answers.update(https=ConnectionRefusedError(111, "no"), http=ConnectionResetError(104, "no"))
    with pytest.raises(ConnectionResetError):
        fota.fetch_header("enc", "/x")


def test_checksums_fall_back_the_same_way(slave):
    answers, asked = slave
    xml = (b"<GOTU><FILE_CHECKSUM_LIST><FILE><ADDRESS>/x</ADDRESS><FOOTER>AB</FOOTER><BODY>CD</BODY>"
           b"</FILE></FILE_CHECKSUM_LIST></GOTU>")
    answers.update(https=(200, PAGE), http=(200, xml))
    assert download.fetch_checksums("enc", "/x") == PartChecksums("cd", "ab")
    assert asked == ["https", "http"]


def test_headers_and_checksums_outlast_a_few_dropped_connections(monkeypatch):
    """Seen while killing a live pull's connections: the body carried on, its
    header blob gave up after three tries."""
    xml = (b"<GOTU><FILE_CHECKSUM_LIST><FILE><ADDRESS>/x</ADDRESS><FOOTER>AB</FOOTER><BODY>CD</BODY>"
           b"</FILE></FILE_CHECKSUM_LIST></GOTU>")
    for drops, call, good, want in (
            (4, lambda: fota.fetch_header("enc", "/x"), (206, encrypt(b"AVB0")), encrypt(b"AVB0")),
            (2, lambda: download.fetch_checksums("enc", "/x"), (200, xml), PartChecksums("cd", "ab"))):
        left = [drops]

        def replies(*a, _left=left, _good=good, **k):
            if _left[0]:
                _left[0] -= 1
                raise http.client.IncompleteRead(b"", 5)
            yield ("https", *_good)

        monkeypatch.setattr(fota, "encrypt_slave_replies", replies)
        assert call() == want and left == [0]


def test_blob_check_agrees_with_the_decryptor():
    for n in (0, 1, 15, 16, 17, 4096):
        assert crypto.is_header_blob(encrypt(b"q" * n))
    assert not crypto.is_header_blob(b"") and not crypto.is_header_blob(b"x" * 712)
    assert not crypto.is_header_blob(b"\x00" * 64)


# ── the report says what it was, and nothing more ────────────────────────────

def test_reports_tell_failures_apart_without_any_text():
    def res(e, code="pull_error"):
        return puller.PartResult("1", "system.img", "body", error=puller.plain_error(e), verified=False,
                                 code=code, event=reporting.exception_event(e, code))

    secret = r"C:\Users\kasey\Downloads\fw\system.img"
    events = reporting.pull_events(
        [res(OSError(errno.ENOSPC, "full", secret)) for _ in range(9)]
        + [res(ConnectionResetError(10054, secret)), res(urllib.error.URLError(ConnectionRefusedError(10061, secret))),
           res(urllib.error.HTTPError("http://h/" + secret, 403, secret, {}, None))])
    assert [(e["exc_type"], e.get("errno"), e["count"]) for e in events] == [
        ("OSError", 28, 9), ("ConnectionResetError", 10054, 1), ("ConnectionRefusedError", 10061, 1), ("HTTPError", 403, 1)]
    assert all(e["code"] == "pull_error" and set(e) <= {"code", "count", "exc_type", "errno", "stack"} for e in events)
    assert "kasey" not in repr(events) and "system.img" not in repr(events)
