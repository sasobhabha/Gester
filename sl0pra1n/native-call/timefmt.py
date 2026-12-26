#!/usr/bin/env python3
"""timefmt.py -- the birthtime decode for the native-call marker.

Darwin arm64 `struct stat64` carries three timespecs; the v3 marker reads two
of them (MEASURED, RESEARCH.md §4.2.1):

  +0x30  st_mtimespec.tv_sec       st_mtime  (seconds since 1970, UTC)
  +0x38  st_mtimespec.tv_nsec
  +0x50  st_birthtimespec.tv_sec   st_birthtime
  +0x58  st_birthtimespec.tv_nsec

The canonical decode from that run is `0x6b1fb28a` = 1 797 239 434 =
**2026-12-14T09:10:34Z** (the instant the page's own `_open` created the
file).  This module turns epoch seconds into that exact `YYYY-MM-DDTHH:MM:SSZ`
form without `datetime.fromtimestamp` (no platform range/tz surprises), and
carries the page-side twin of the helper (`emit.ISO_JS`) so the row and the
pwn decode the same way.

    >>> timefmt.iso_utc(1797239434)
    '2026-12-14T09:10:34Z'
"""
from __future__ import annotations

import datetime

# struct stat64 fields the v3 rows read (byte offsets, MEASURED)
MTIME_OFF = 0x30
MTIME_NSEC_OFF = 0x38
BIRTH_OFF = 0x50
BIRTH_NSEC_OFF = 0x58
SIZE_OFF = 0x60
MODE_SHIFT = 32          # st_mode is the high u16 of qword 0 (at +0x04)

# Darwin struct stat64 is 144 bytes; we prefill exactly that many bytes.
STAT64_SIZE = 0x90

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_MAX = 253402300799      # 9999-12-31T23:59:59Z


def iso_utc(sec: int) -> str:
    """epoch seconds -> 'YYYY-MM-DDTHH:MM:SSZ' (UTC).  Range-checked."""
    if not isinstance(sec, int) or isinstance(sec, bool):
        raise TypeError("iso_utc wants integer epoch seconds, got %r" % (sec,))
    if sec < 0:
        raise ValueError("negative epoch seconds: %d" % sec)
    if sec > _MAX:
        raise ValueError("epoch seconds beyond year 9999: %d" % sec)
    t = _EPOCH + datetime.timedelta(seconds=sec)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_basic(sec: int) -> str:
    """epoch seconds -> 'YYYYMMDDTHHMMSSZ' (the row's colon-free field)."""
    return iso_utc(sec).replace("-", "").replace(":", "")


def iso_extended(text: str) -> str | None:
    """'YYYYMMDDTHHMMSSZ' -> 'YYYY-MM-DDTHH:MM:SSZ'; None if not basic form."""
    if (len(text) != 16 or text[8] != "T" or text[-1] != "Z"
            or not text[:8].isdigit() or not text[9:15].isdigit()):
        return None
    return "%s-%s-%sT%s:%s:%sZ" % (text[0:4], text[4:6], text[6:8],
                                   text[9:11], text[11:13], text[13:15])


def decode_stat(q0: int, birth: int, mtime: int, size: int) -> dict:
    """The four fields a v3 stat row reports, decoded the way the row does."""
    mode = (q0 >> MODE_SHIFT) & 0xFFFF
    return {"mode": "0x%04x" % mode, "size": size,
            "birth": birth, "mtime": mtime,
            "biso": iso_utc(birth), "miso": iso_utc(mtime)}


# --- offline model of the kernel side (SIM) ----------------------------------
# RESEARCH.md §4.2.2 stat64 writes the whole struct iff the path exists
# and leaves the caller's buffer untouched on ENOENT.  This is that rule, and
# nothing else, so the sentinel+changed check can be tested without a device.
def sim_stat64(buf: bytearray, present: bool, *, mode: int = 0x8000,
               size: int = 0, birth: int = 0, birth_nsec: int = 0,
               mtime: int = 0, mtime_nsec: int = 0,
               uid: int = 0, gid: int = 0) -> bool:
    """Apply _stat64's side effect to `buf` in place.  -> wrote?"""
    if not present:
        return False
    import struct
    dev, ino, nlink = 0x01000000, 0x64F55, 1
    struct.pack_into("<Q", buf, 0x00, dev | (mode << MODE_SHIFT) | (nlink << 48))
    struct.pack_into("<Q", buf, 0x08, ino)
    for off in range(0x10, STAT64_SIZE, 8):      # the kernel zeroes the rest
        struct.pack_into("<Q", buf, off, 0)
    struct.pack_into("<Q", buf, 0x10, uid | (gid << 32))   # st_uid | st_gid
    struct.pack_into("<Q", buf, MTIME_OFF, mtime)
    struct.pack_into("<Q", buf, MTIME_NSEC_OFF, mtime_nsec)
    struct.pack_into("<Q", buf, BIRTH_OFF, birth)
    struct.pack_into("<Q", buf, BIRTH_NSEC_OFF, birth_nsec)
    struct.pack_into("<Q", buf, SIZE_OFF, size)
    return True


def sentinel_buffer(sentinel: int, size: int = STAT64_SIZE) -> bytearray:
    """A buffer prefilled with `sentinel` in every qword (what the row does)."""
    import struct
    buf = bytearray(size)
    for off in range(0, size, 8):
        struct.pack_into("<Q", buf, off, sentinel)
    return buf


def qword(buf: bytearray, off: int) -> int:
    import struct
    return struct.unpack_from("<Q", buf, off)[0]


def changed(buf: bytearray, sentinel: int) -> int:
    """The row's check: 1 iff any of the three measured fields moved."""
    return int(any(qword(buf, off) != sentinel
                   for off in (0x00, BIRTH_OFF, SIZE_OFF)))


if __name__ == "__main__":
    print(iso_utc(1797239434))
