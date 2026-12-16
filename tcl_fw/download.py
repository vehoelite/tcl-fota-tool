"""
download.py — low-level transfer helpers: streaming body download (with resume),
SHA-1 verification, and the per-part checksum lookup (checksum.php).

Higher-level orchestration (which files are headers vs bodies, parallelism,
progress UI) lives in puller.py; this module is just the I/O primitives.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import http.client
import zlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from . import fota
from .crypto import ENC_ACCOUNT, ENC_PASSWORD
from .fota import USER_AGENT

ProgressCb = Optional[Callable[[int, int], None]]  # (received_total, total)


@dataclass
class PartChecksums:
    body: Optional[str] = None
    footer: Optional[str] = None
    encrypt_footer: Optional[str] = None


def sha1_file(path: str, chunk: int = 1 << 20, limit: Optional[int] = None) -> str:
    """SHA-1 of a file, or of only its first `limit` bytes."""
    h = hashlib.sha1()
    left = limit
    with open(path, "rb") as f:
        while left is None or left > 0:
            block = f.read(chunk if left is None else min(chunk, left))
            if not block:
                break
            h.update(block)
            if left is not None:
                left -= len(block)
    return h.hexdigest()


def _content_range_total(cr: Optional[str]) -> Optional[int]:
    """Parse the total size out of a 'Content-Range: bytes */12345' header."""
    if cr and "/" in cr:
        tail = cr.rsplit("/", 1)[-1].strip()
        if tail.isdigit():
            return int(tail)
    return None


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def crc_trusted(entry: dict) -> bool:
    """True when a zip entry's CRC-32 is in its local header (general-purpose
    flag bit 3 clear), so stream_unwrap can check it."""
    return not (entry.get("flags", 0) & 0x08)


#: Pauses before continuing an interrupted body. Only attempts in a row that get
#: nowhere count: a connection that drops every few hundred MB still finishes.
RESUME_DELAYS = (2.0, 5.0, 10.0, 20.0, 30.0)
#: An attempt that brought at least this much is progress, not a failure.
RESUME_PROGRESS = 4 << 20
_BLOCK = 256 << 10      # what a dropped connection can cost at most


class BodyChanged(RuntimeError):
    """The file on the server is not the one this download started with."""


def _range_start(cr: Optional[str]) -> Optional[int]:
    """The first byte position in a 'Content-Range: bytes 100-199/200' header."""
    head = (cr or "").replace("bytes", "", 1).strip().split("-", 1)[0]
    return int(head) if head.isdigit() else None


def iter_body(slave: str, rel: str, start: int = 0,
              timeout: int = 60) -> Iterator[tuple[bytes, int, Optional[int]]]:
    """Yield (chunk, position, total) for a body from byte `start` on, continuing
    where it stopped when the connection drops or the server closes early.

    Through 4.5.2 one dropped connection failed the whole multi-GB file. An
    attempt that gets nowhere switches between HTTP and HTTPS, in case something
    on the way blocks one. HTTPS is only ever a bonus: whatever goes wrong there
    (a CDN host without it, another answer) counts as one failed attempt and can
    never end a download that plain HTTP would finish. When every attempt in a row gets nowhere, the network error is raised;
    if the server just keeps closing early, the iterator ends short of `total`
    and the caller sees a short body.

    Errors while *writing* happen in the caller, so a full disk is never mistaken
    for a network problem and retried."""
    pos, total, etag = start, None, None
    failed, scheme = 0, "http"
    while True:
        before, err = pos, None
        try:
            headers = {"User-Agent": USER_AGENT}
            if pos:
                headers["Range"] = "bytes=%d-" % pos
            req = urllib.request.Request("%s://%s%s" % (scheme, slave, rel), headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                length = int(r.headers.get("Content-Length", 0) or 0)
                skip = 0
                if pos and getattr(r, "status", 200) == 206:
                    cr = r.headers.get("Content-Range")
                    if _range_start(cr) not in (None, pos):
                        raise BodyChanged("the server answered a different range than asked for")
                    now = _content_range_total(cr) or (pos + length)
                else:
                    skip, now = pos, length or None      # Range ignored: drop what we have
                tag = r.headers.get("ETag")
                if (total and now and now != total) or (etag and tag and tag != etag):
                    raise BodyChanged("the file changed on the server during the download")
                total, etag = total or now, etag or tag
                while True:
                    buf = r.read(_BLOCK)
                    if not buf:
                        break
                    if skip:
                        cut = min(skip, len(buf))
                        skip -= cut
                        buf = buf[cut:]
                        if not buf:
                            continue
                    pos += len(buf)
                    yield buf, pos, total
        except (urllib.error.HTTPError, BodyChanged) as e:
            # 403 / 404 / 416 or another file: asking again cannot help
            if scheme == "http" and not fota.is_transient(e):
                raise
            err = e
        except (OSError, http.client.HTTPException) as e:
            err = e
        if err is None and (total is None or pos >= total):
            return
        if pos - before >= RESUME_PROGRESS:
            failed = 0
        else:
            failed += 1
            scheme = "https" if scheme == "http" else "http"
        if failed >= len(RESUME_DELAYS):
            if err is not None:
                raise err
            return
        time.sleep(RESUME_DELAYS[failed])


def read_head(slave: str, rel: str, n: int) -> bytes:
    """The first n bytes of a body, with iter_body's retries."""
    out = b""
    for buf, _pos, _total in iter_body(slave, rel):
        out += buf
        if len(out) >= n:
            break
    return out[:n]


def stream_unwrap(slave: str, rel: str, dest: str, entry: dict,
                  on_progress: ProgressCb = None, timeout: int = 60,
                  tail: bytes = b"") -> tuple[int, str, int]:
    """Stream a zip-wrapped payload, inflating its first entry straight to dest.

    TCL wraps the big partitions as zip -> .mbn -> sparse, so the container has
    no value of its own. Decompressing in-flight means the 720 MB archive never
    touches the disk — only the image inside it does.

    The served body is NOT the whole container: its last 4 MiB arrive as the
    decrypted header blob (`tail`). The deflate stream runs straight across that
    seam, so `tail` is fed through the same pipeline after the body. Without it
    every wrapped partition stopped 4 MiB short (#15).

    Only the served body bytes are hashed, so the result can be checked against
    checksum.php's BODY. Returns (bytes_written, body_sha1, body_bytes).

    A dropped connection continues at the same byte (iter_body) while the inflater
    is still in memory. A *later* run cannot: it starts this file over, so whatever
    a failed run wrote is removed.
    """
    h = hashlib.sha1()
    dec = zlib.decompressobj(-15) if entry.get("method") == 8 else None
    skip = entry.get("data_offset", 0)          # bytes of zip header to drop
    # comp_size is 0 with a trailing data descriptor and 0xFFFFFFFF for zip64;
    # either way the real length is unknown, so feed everything and let the
    # decompressor find the end of the stream.
    csz = entry.get("comp_size") or 0
    remaining = csz if 0 < csz < 0xFFFFFFFF else None
    if dec is None and remaining is None:
        raise IOError("stored zip entry of unknown length - cannot unwrap safely")
    state = {"skip": skip, "remaining": remaining, "written": 0, "crc": 0}

    def feed(chunk: bytes, f) -> None:
        if state["skip"]:
            if len(chunk) <= state["skip"]:
                state["skip"] -= len(chunk)
                return
            chunk = chunk[state["skip"]:]
            state["skip"] = 0
        if state["remaining"] is not None:
            chunk = chunk[:state["remaining"]]
            state["remaining"] -= len(chunk)
        if chunk:
            out = dec.decompress(chunk) if dec else chunk
            if out:
                f.write(out)
                state["written"] += len(out)
                state["crc"] = zlib.crc32(out, state["crc"])

    raw = 0
    try:
        with open(dest, "wb") as f:
            for buf, raw, total in iter_body(slave, rel, 0, timeout):
                h.update(buf)                        # hash the body as served
                feed(buf, f)
                if on_progress:
                    on_progress(raw, total)
            if tail:
                feed(tail, f)
            if dec:
                out = dec.flush()
                if out:
                    f.write(out)
                    state["written"] += len(out)
                    state["crc"] = zlib.crc32(out, state["crc"])
    except Exception:
        _remove(dest)
        raise

    # A short stream yields a short image. Silently writing a truncated
    # system.img is the dangerous outcome here — someone could flash it — so
    # fail loudly and delete the partial instead.
    short = ((state["remaining"] or 0) > 0
             or (dec is not None and not dec.eof)
             # a stored entry of unknown length has no end marker: we would
             # write the zip's central directory into the image. Refuse.
             or (dec is None and remaining is None))
    if short:
        _remove(dest)
        raise IOError(
            "wrapped payload ended early after %d body + %d footer bytes "
            "(the download is incomplete)" % (raw, len(tail)))
    # The zip records a CRC-32 of the whole uncompressed image. When it sits in
    # the local header (no data descriptor), it proves every byte we wrote -
    # including for files where checksum.php publishes no BODY hash.
    if crc_trusted(entry) and state["crc"] != entry.get("crc", 0):
        _remove(dest)
        raise IOError("unwrapped image fails the zip's CRC-32 (corrupt download)")
    return state["written"], h.hexdigest(), raw


def stream_body(slave: str, rel: str, dest: str,
                on_progress: ProgressCb = None, resume: bool = True,
                timeout: int = 60) -> int:
    """Stream a plaintext body to dest, continuing a partial file if present and
    riding out dropped connections (iter_body). Returns the total bytes on disk,
    which is short of the body if the server kept closing early. Raises on a
    network error that retrying did not cure; what was downloaded stays on disk
    so the next pull continues from it."""
    have = os.path.getsize(dest) if (resume and os.path.exists(dest)) else 0
    got = have
    try:
        with open(dest, "ab" if have else "wb") as f:
            for buf, pos, total in iter_body(slave, rel, have, timeout):
                f.write(buf)
                got = pos
                if on_progress:
                    on_progress(got, total or got)
    except BodyChanged:
        _remove(dest)                                 # two versions must never be mixed
        raise
    except urllib.error.HTTPError as e:
        # 416 = our resume offset is at/past EOF: the file is already complete
        # (or, if the local file is longer than the remote, it's corrupt).
        if e.code == 416 and have:
            total = _content_range_total(e.headers.get("Content-Range"))
            if total is not None and have > total:
                os.remove(dest)                       # over-long -> start clean
                return stream_body(slave, rel, dest, on_progress,
                                   resume=False, timeout=timeout)
            if on_progress:
                on_progress(have, total or have)
            return have
        raise
    return got


def parse_checksums(text: str, rel: str) -> Optional[PartChecksums]:
    """Parse a checksum.php response for `rel`.

    The server answers in XML (<GOTU><FILE_CHECKSUM_LIST><FILE>...), with
    BODY = SHA-1 of the plaintext body, FOOTER = SHA-1 of the decrypted,
    PKCS#7-unpadded header blob, and ENCRYPT_FOOTER = SHA-1 of the raw blob.
    Older code parsed this as JSON, failed, and returned None — so through 4.3
    no checksum was ever actually checked. JSON is still accepted in case a
    server variant uses it."""
    text = (text or "").strip()
    if text.startswith("<"):
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return None
        for f in root.iter("FILE"):
            addr = (f.findtext("ADDRESS") or "").strip()
            if addr and addr != rel:
                continue
            got = PartChecksums(
                body=(f.findtext("BODY") or "").strip().lower() or None,
                footer=(f.findtext("FOOTER") or "").strip().lower() or None,
                encrypt_footer=(f.findtext("ENCRYPT_FOOTER") or "").strip().lower() or None,
            )
            return got if (got.body or got.footer) else None
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    entry = data.get(rel) if isinstance(data, dict) else None
    if not isinstance(entry, dict):
        return None
    got = PartChecksums(
        body=(entry.get("body") or "").lower() or None,
        footer=(entry.get("footer") or "").lower() or None,
        encrypt_footer=(entry.get("encrypt_footer")
                        or entry.get("encryptFooter") or "").lower() or None,
    )
    return got if (got.body or got.footer) else None


def fetch_checksums(encslave: str, rel: str, timeout: int = 30) -> Optional[PartChecksums]:
    """Query checksum.php for a file's authoritative per-part SHA-1s, or None if
    the server has none. The address must be the JSON map form; a bare path
    returns an empty <GOTU/>. A dropped connection is retried: giving up on the
    first one left correct images marked "unverified"."""
    try:
        return fota._retry(_fetch_checksums_once, encslave, rel, timeout)
    except Exception:
        return None


def _fetch_checksums_once(encslave: str, rel: str, timeout: int) -> Optional[PartChecksums]:
    payload = json.dumps({rel: rel})
    for scheme, status, data in fota.encrypt_slave_replies(
            encslave, "/checksum.php",
            {"account": ENC_ACCOUNT, "password": ENC_PASSWORD, "address": payload}, timeout):
        got = parse_checksums(data.decode("utf-8", "replace"), rel) if status == 200 else None
        if got:
            return got
    return None
