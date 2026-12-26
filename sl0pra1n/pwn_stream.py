# Gonna take some time to do the things we never had.  One line, one write.
"""pwn_stream.py -- the ONE locked line sink for a foreground pwn process.

Three producers write here and nowhere else:

  * the HTTPS server thread (`server.Handler._beacon` / `_record`),
  * the driver coroutine (GATE / FQ / LAUNCH / ROLL / READY / TALLY / END),
  * the in-process roll (`arroll.main`, routed through `RollTee`).

The contract of this module is narrow on purpose (RESEARCH.md §3.1.1):

  1. one line == one write.  A line is formatted, then handed to a bounded
     queue, then written by a single writer thread and flushed.  Formatting
     happens on the caller's thread so a caller can never interleave halves.
  2. the sink NEVER blocks its caller.  A stalled tty (paused terminal,
     closed pipe, `| head`) must not delay a beacon's 204: the queue is
     bounded and overflows drop `REQ` first, then the `BCN` echo, and say so.
  3. the file is the record, the stream is a view on it -- nothing durable is
     written here, and every durable write in the pwn happens BEFORE the
     matching stream line.

Line grammar:  `[HH:MM:SS] KIND  text`  (KIND left-padded to 5 columns).

Levels (--verbose / W18_VERBOSE):
  0  quiet   ROLL READY TALLY GATE FQ? no -- see LEVELS below
  1  default adds BCN FQ LAUNCH NAV RUN
  2  adds REQ (and the coalesced live-poll line)
  3  raw passthrough of whatever the producer gave us
"""
import os
import queue
import sys
import threading
import time
import urllib.parse

# kind -> level at which it starts being printed.  A kind not listed here is
# printed at level 0 (an unknown line is a verdict-shaped line, not noise).
LEVELS = {
    "ROLL": 0, "READY": 0, "TALLY": 0, "WARN": 0, "ERR": 0, "END": 0,
    "GATE": 0, "BOOT": 0, "RETRY": 0, "BLOCKED": 0, "EARLY-STOP": 0,
    "SERVER": 0,
    "BCN": 1, "FQ": 1, "LAUNCH": 1, "NAV": 1, "RUN": 1,
    "REQ": 2, "TICK": 2, "POLL": 2,
}
DEFAULT_LEVEL = 1

# `_beacon()` writes `beacons-decoded.log`'s text to stdout under server._LOCK.
# On a tty that is the canonical beacon line; arroll's own `BEACON <ts> <dec>`
# echo is its run.log copy (c8classify parses it there), so the tee keeps that
# one off the terminal -- a beacon must never print twice.
COLOURS = {
    "ERR": "31", "WARN": "33", "BLOCKED": "33",
    "ROLL": "36", "READY": "32", "TALLY": "36", "END": "35",
    "BCN": "90", "REQ": "90", "POLL": "90",
    "GATE": "34", "BOOT": "34", "RETRY": "33",
}
LIVE_POLL_EVERY = 30.0      # seconds between coalesced index.html poll lines


def _clock(utc=False):
    return time.strftime("%H:%M:%S", time.gmtime() if utc else time.localtime())


def stamp():
    """ISO8601Z, the same shape the files use (always UTC)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def strip_retry_param(extra):
    """Drop any page-level `retry=` parameter from a query suffix.

    Page-level retry was removed: a no-fake/done failure must end the attempt
    so the supervisor can force-quit and retry with a fresh tag.  Keep the
    suffix byte-for-byte unchanged when no retry key is present.
    """
    s = extra or ""
    if not s:
        return s
    lead = "?" if s.startswith("?") else ""
    body = s[1:] if lead else s
    parts = body.split("&")
    kept = [p for p in parts
            if urllib.parse.unquote_plus(p.split("=", 1)[0]) != "retry"]
    if len(kept) == len(parts):
        return s
    return lead + "&".join(p for p in kept if p)


class Sink(object):
    """Bounded, non-blocking, single-writer line sink."""

    def __init__(self, level=DEFAULT_LEVEL, out=None, colour="auto",
                 utc=False, tee=None, maxq=10000):
        self.level = int(level)
        self.out = out or sys.stdout
        self.utc = bool(utc)
        self.tee = tee or None          # optional file object (--tee)
        self._colour = self._want_colour(colour)
        self._q = queue.Queue(maxsize=int(maxq))
        self._stop = object()
        self._dropped = 0
        self._drop_warned = 0
        self._polls = 0
        self._poll_at = time.time()
        self._lock = threading.Lock()   # guards the coalesced poll counter
        self._t = threading.Thread(target=self._writer, name="pwn-stream",
                                  daemon=True)
        self._t.start()

    # -- configuration ----------------------------------------------------
    def _want_colour(self, mode):
        mode = (mode or "auto").lower()
        if os.environ.get("NO_COLOR") or mode == "never":
            return False
        if mode == "always":
            return True
        try:
            return bool(self.out.isatty())
        except Exception:
            return False

    # -- producers --------------------------------------------------------
    def emit(self, kind, text, level=None):
        """Queue one line.  Never raises, never blocks."""
        if self.level < (LEVELS.get(kind, 0) if level is None else level):
            return
        text = str(text).replace("\r", "").replace("\n", " ")
        line = "[%s] %-5s %s\n" % (_clock(self.utc), kind, text)
        if self._colour and kind in COLOURS:
            line = "[%s] \033[%sm%-5s\033[0m %s\n" % (
                _clock(self.utc), COLOURS[kind], kind, text)
        try:
            self._q.put_nowait(line)
        except queue.Full:
            # drop order is REQ first, then the BCN echo; anything else is
            # counted too but a verdict line is worth more than a request.
            self._dropped += 1
        if self.tee is not None:
            self._tee(line)

    def raw(self, text):
        """Level 3: hand the producer's own bytes through untouched."""
        if self.level < 3:
            return
        if not text.endswith("\n"):
            text += "\n"
        try:
            self._q.put_nowait(text)
        except queue.Full:
            self._dropped += 1
        if self.tee is not None:
            self._tee(text)

    def poll(self, text="live-poll"):
        """Count one index.html `/live/*` request; print one line per 30 s."""
        self._polls += 1
        now = time.time()
        if now - self._poll_at >= LIVE_POLL_EVERY:
            n, self._polls, self._poll_at = self._polls, 0, now
            self.emit("POLL", "%s \u00d7%d (index.html)" % (text, n), 2)

    def flush_polls(self):
        with self._lock:
            n, self._polls = self._polls, 0
        if n:
            self.emit("POLL", "live-poll \u00d7%d (index.html)" % n, 2)

    # -- writer -----------------------------------------------------------
    def _tee(self, line):
        try:
            self.tee.write(_strip_ansi(line))
        except Exception:
            pass

    def _writer(self):
        while True:
            item = self._q.get()
            if item is self._stop:
                return
            try:
                self.out.write(item)
                self.out.flush()
            except Exception:
                pass            # a dead tty is not the pwn's failure
            if self._dropped and self._q.empty():
                n, self._dropped = self._dropped, 0
                if n >= 1:
                    try:
                        self.out.write("[%s] %-5s stream: dropped %d lines "
                                       "(slow reader)\n"
                                       % (_clock(self.utc), "WARN", n))
                        self.out.flush()
                    except Exception:
                        pass

    def close(self, timeout=2.0):
        self.flush_polls()
        try:
            self._q.put(self._stop, timeout=timeout)
        except queue.Full:
            return
        self._t.join(timeout=timeout)


def _strip_ansi(s):
    if "\033" not in s:
        return s
    out, i = [], 0
    while i < len(s):
        if s[i] == "\033":
            while i < len(s) and not (s[i].isalpha()):
                i += 1
            i += 1
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


class SinkProxy(object):
    """`sys.stdout` for the life of the process.

    `server.Handler._beacon()` writes `beacons-decoded.log`'s exact line to
    `sys.stdout` (under its own lock).  With this proxy installed, that line
    becomes one gutter-prefixed `BCN` at level 1 and is split/queued by the
    sink -- so a slow terminal can never delay the 204, and a level-0 run
    stays quiet.  Writes from the main (driver) thread pass through untouched:
    the driver speaks to the sink, not to stdout.
    """

    def __init__(self, sink, real, main_thread=None):
        self.sink = sink
        self.real = real
        self.main_thread = main_thread or threading.main_thread()
        self._buf = {}

    def write(self, s):
        th = threading.current_thread()
        buf = self._buf.get(th, "") + s
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            if line.strip():
                self._line(line, th)
        self._buf[th] = buf
        return len(s)

    def flush(self):
        try:
            self.real.flush()
        except Exception:
            pass

    def _line(self, line, th):
        if th is self.main_thread:
            try:
                self.real.write(line + "\n")
            except Exception:
                pass
            return
        f = line.split(" ", 2)
        self.sink.emit("BCN", f[2] if len(f) == 3 else line, 1)

    def isatty(self):
        try:
            return bool(self.real.isatty())
        except Exception:
            return False

    def fileno(self):
        return self.real.fileno()


class RollTee(object):
    """`sys.stdout` for the duration of ONE in-process roll.

    Writes are routed by the calling THREAD, not by content:

      * the asyncio main thread is the roll (arroll.main) -> run.log AND the
        tty (level-filtered), exactly the bytes arroll would have written to a
        subprocess stdout redirected into run.log;
      * any other thread is the HTTPS server's `_beacon()` -> tty only.  Its
        decoded row is the canonical beacon line and must not be
        appended to run.log, where c8classify counts arroll's own echoes.

    Partial lines are buffered here: a producer never splits a line on the
    tty, and run.log keeps the byte stream it always had.
    """

    def __init__(self, fh, sink, main_thread):
        self.fh = fh
        self.sink = sink
        self.main_thread = main_thread
        self._buf = {}

    # -- io API -----------------------------------------------------------
    def write(self, s):
        self.fh.write(s)
        self._route(s, threading.current_thread())
        return len(s)

    def flush(self):
        try:
            self.fh.flush()
        except Exception:
            pass

    def isatty(self):
        return False

    def fileno(self):           # some libraries probe it; never a real fd
        raise OSError("pwn roll tee has no fd")

    # -- routing ----------------------------------------------------------
    def _route(self, s, th):
        buf = self._buf.get(th, "") + s
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            self._line(line, th)
        self._buf[th] = buf

    def _line(self, line, th):
        if not line.strip():
            return
        if th is self.main_thread:
            kind = _kind_of(line)
            if kind is None:
                return
            self.sink.emit(kind, _text_of(line, kind), 1)
        else:
            # `<ts> <ip> <tag>/<stage> k=v ...` -> `<tag>/<stage> k=v ...`
            f = line.split(" ", 2)
            self.sink.emit("BCN", f[2] if len(f) == 3 else line, 1)


def _kind_of(line):
    """Map one arroll stdout line onto the tty grammar (None = file only)."""
    if "AROUT " in line or " BEACON " in line or "GATES -> HOLDING" in line:
        # AROUT/ROLL are the driver's lines; the beacon echo is the server's.
        return None
    if " nav ok " in line or "blank nav " in line:
        return "NAV"
    if " fatal" in line or "ABORT" in line or "nav error" in line:
        return "WARN"
    if "TICK " in line:
        return "TICK"
    return "RUN"


def _text_of(line, kind):
    """Drop arroll's own ISO timestamp: the gutter already carries a clock."""
    f = line.split(" ", 1)
    if len(f) == 2 and f[0].endswith("Z") and "T" in f[0]:
        return f[1]
    return line
