#!/usr/bin/env python3
"""Synthetic live-follow tests for visualizer.py / ./pwn --visualize.

No device, no server, no network: the tests append BEACON-shaped lines to a
file under a temporary directory and prove that

  * LiveTail/LiveFeed pick up complete appended lines and hold a partial tail,
  * a newly appended roll tag becomes the auto-followed one,
  * truncation/rotation resets instead of duplicating history,
  * App keeps pause/scroll state while grafting live events,
  * the real curses UI (pty) follows a growing log and quits cleanly on q,
  * ./pwn --visualize without a TTY falls back to a normal run and exits.

Run:  python3 -B tests/test_visualizer_live.py -v
"""

import os
import pty
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import fcntl
import struct
import termios

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import visualizer as viz  # noqa: E402


def beacon(tag, event, ts, payload="{}"):
    """One raw /beacon line, as server.py appends it to beacons.log."""
    from urllib.parse import quote
    return "%s 192.0.2.9 /beacon/%s?%s\n" % (
        ts, quote(tag + "/" + event, safe=""), quote(payload, safe=""))


def ts(sec):
    return "2026-12-16T05:%02d:%02dZ" % divmod(int(sec), 60)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="viz-live-")
        self.path = os.path.join(self.dir, "beacons.log")
        open(self.path, "w").close()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def append(self, text):
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()


class TailTests(Base):
    def test_missing_file_waits_then_loads(self):
        os.unlink(self.path)                  # pwn not started yet
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        self.assertEqual(feed.groups, [])
        self.append(beacon("vz1a", "probe", ts(0)))
        time.sleep(0.03)
        self.assertTrue(feed.refresh())
        self.assertEqual([g.label for g in feed.groups], ["vz1a"])

    def test_partial_line_is_held_then_completed(self):
        first = beacon("vz1a", "probe", ts(0))
        cut = first.index("/beacon/") + 20
        self.append(first[:cut])
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        self.assertEqual(feed.groups, [])
        self.assertTrue(feed.tail.pending)
        self.append(first[cut:])
        time.sleep(0.02)
        self.assertTrue(feed.refresh())
        self.assertEqual(len(feed.groups), 1)
        self.assertEqual([e.event for e in feed.groups[0].events], ["probe"])

    def test_appends_accumulate_without_restart(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        events = ["probe", "leak", "stage/uc1", "stage/uc2", "stage/pe"]
        for i, ev in enumerate(events):
            self.append(beacon("vz1a", ev, ts(i)))
            time.sleep(0.02)
            self.assertTrue(feed.refresh())
        self.assertEqual(len(feed.groups), 1)
        self.assertEqual([e.event for e in feed.groups[0].events], events)
        # re-reading the same bytes must not duplicate anything
        self.assertFalse(feed.refresh())
        self.assertEqual(len(feed.groups[0].events), len(events))

    def test_new_tag_becomes_active(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        self.append(beacon("vz1a", "probe", ts(0)))
        self.append(beacon("vz1a", "leak", ts(1)))
        time.sleep(0.02)
        feed.refresh()
        self.assertEqual(feed.active().label, "vz1a")
        self.append(beacon("vz1b", "probe", ts(2)))
        time.sleep(0.02)
        feed.refresh()
        self.assertEqual(feed.active().label, "vz1b")
        self.assertEqual({g.label for g in feed.groups}, {"vz1a", "vz1b"})

    def test_pinned_tag_ignores_other_rolls(self):
        feed = viz.LiveFeed(self.path, tag="vz1a", poll_interval=0.01)
        self.append(beacon("vz1a", "probe", ts(0)))
        self.append(beacon("vz9z", "probe", ts(1)))
        time.sleep(0.02)
        feed.refresh()
        self.assertEqual([g.label for g in feed.groups], ["vz1a"])

    def test_truncation_resets_history(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        self.append(beacon("vz1a", "probe", ts(0)))
        time.sleep(0.02)
        feed.refresh()
        self.assertEqual(feed.active().label, "vz1a")
        with open(self.path, "w", encoding="utf-8") as fh:   # rotation
            fh.write(beacon("vz2a", "probe", ts(10)))
            fh.flush()
        time.sleep(0.02)
        self.assertTrue(feed.refresh())
        self.assertEqual([g.label for g in feed.groups], ["vz2a"])
        self.assertGreaterEqual(feed.tail.resets, 1)

    def test_partial_flush_after_grace(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        feed.tail.partial_grace = 0.05
        self.append(beacon("vz1a", "probe", ts(0)).rstrip("\n"))
        time.sleep(0.03)
        feed.refresh()                    # read, but the line is still open
        self.assertEqual(feed.groups, [])
        time.sleep(0.12)                  # writer stalled: flush the tail
        self.assertTrue(feed.refresh())
        self.assertEqual(len(feed.groups), 1)
        # the same line growing again must stay one visible record
        self.append(" trailing")
        time.sleep(0.03)
        feed.refresh()
        self.assertEqual(len(feed.groups[0].events), 1)
        # completing the same line replaces the tentative record
        self.append("\n")
        time.sleep(0.02)
        feed.refresh()
        self.assertEqual(len(feed.groups[0].events), 1)


class AppTests(Base):
    def test_waits_for_first_beacon_then_follows_edge(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        app = viz.App(self.path, feed.groups, live=feed, speed=1.0)
        self.assertEqual(app.events, [])
        self.assertEqual(app.grp.label, "(waiting)")
        self.append(beacon("vz1a", "probe", ts(0)))
        time.sleep(0.02)
        app.refresh_live()
        app.tick()
        self.assertEqual(len(app.events), 1)
        self.assertEqual(app.revealed, 1)
        self.append(beacon("vz1a", "leak", ts(1)))
        time.sleep(0.02)
        app.refresh_live()
        app.tick()
        self.assertEqual(app.revealed, 2)
        self.assertAlmostEqual(app.pos, app.duration, places=6)

    def test_pause_and_scroll_survive_new_beacons(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        self.append(beacon("vz1a", "probe", ts(0)))
        self.append(beacon("vz1a", "leak", ts(1)))
        time.sleep(0.02)
        feed.refresh()
        app = viz.App(self.path, feed.groups, live=feed, speed=1.0)
        app.toggle_play()                 # pause
        app.seek_frac(0.0)                # scroll to the start
        pos, revealed = app.pos, app.revealed
        self.append(beacon("vz1a", "stage/uc1", ts(2)))
        time.sleep(0.02)
        app.refresh_live()
        app.tick()
        self.assertFalse(app.playing)
        self.assertEqual(app.revealed, revealed)
        self.assertAlmostEqual(app.pos, pos, places=6)
        self.assertEqual(len(app.events), 3)

    def test_new_roll_switches_automatically(self):
        feed = viz.LiveFeed(self.path, poll_interval=0.01)
        self.append(beacon("vz1a", "probe", ts(0)))
        time.sleep(0.02)
        feed.refresh()
        app = viz.App(self.path, feed.groups, live=feed, speed=1.0)
        self.append(beacon("vz1b", "probe", ts(5)))
        time.sleep(0.02)
        app.refresh_live()
        self.assertEqual(app.grp.label, "vz1b")
        self.assertEqual(len(app.events), 1)
        self.assertTrue(app.playing)


class PtyFollowTest(Base):
    """Drive the real curses UI through a pty while the log grows."""

    def run_follow(self, write_lines, window=120, height=40, timeout=25):
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", height, window, 0, 0))
        env = dict(os.environ, TERM="xterm-256color", LINES=str(height),
                   COLUMNS=str(window))
        proc = subprocess.Popen(
            [sys.executable, "-B", os.path.join(ROOT, "visualizer.py"),
             "--follow", self.path, "--poll", "0.05"],
            stdin=slave, stdout=slave, stderr=slave, env=env,
            start_new_session=True, close_fds=True)
        os.close(slave)
        chunks = []

        def reader():
            while True:
                try:
                    r, _w, _x = select.select([master], [], [], 0.2)
                except (OSError, ValueError):
                    break
                if not r:
                    if proc.poll() is not None:
                        break
                    continue
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)

        th = threading.Thread(target=reader, daemon=True)
        th.start()
        started = time.monotonic()
        # let curses paint the empty "waiting" state before the first beacon
        time.sleep(0.8)
        sent = False
        for text in write_lines:
            if proc.poll() is not None:
                break
            self.append(text)
            time.sleep(0.28)
            if not sent and time.monotonic() - started > 2.0:
                os.write(master, b"q")
                sent = True
        # q must have been sent by now even for short scripts
        if not sent:
            time.sleep(1.0)
            os.write(master, b"q")
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            proc.wait()
            rc = -9
        th.join(timeout=2)
        try:
            os.close(master)
        except OSError:
            pass
        return rc, b"".join(chunks).decode("utf-8", "replace")

    def test_curses_follows_growing_log_and_quits(self):
        lines = [beacon("vz1a", ev, ts(i)) for i, ev in enumerate(
            ["probe", "leak", "stage/uc1", "stage/uc2", "stage/pe"])]
        rc, out = self.run_follow(lines)
        self.assertEqual(rc, 0, out[-2000:])
        # the dashboard did start...
        self.assertIn("VISUALIZER", out)
        # ...and the later events were appended to the live view
        self.assertIn("waiting for first beacon", out)
        self.assertRegex(out, r"LIVE|PLAY")
        self.assertIn("probe", out)
        self.assertRegex(out, r"stage|uc1|leak")
        self.assertNotIn("Traceback", out)


class RigFallbackTest(unittest.TestCase):
    """`./pwn --visualize` without a TTY must run normally, not crash."""

    def test_non_tty_falls_back(self):
        d = tempfile.mkdtemp(prefix="viz-pwn-")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        try:
            proc = subprocess.run(
                [sys.executable, "-B", os.path.join(ROOT, "pwn_foreground.py"),
                 "--visualize", "--rolls", "0", "--serve-for", "0.4",
                 "--data", d, "--port", str(port),
                 "--udid", "00008150-001170D63483C01C"],
                cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=30)
            out = proc.stdout.decode("utf-8", "replace")
            self.assertEqual(proc.returncode, 0, out[-2000:])
            self.assertIn("needs an interactive terminal", out)
            self.assertIn("visualizer.py --follow", out)
            self.assertIn("SERVER", out)
            self.assertNotIn("Traceback", out)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
