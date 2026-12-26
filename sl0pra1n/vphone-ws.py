#!/usr/bin/env python3
"""vphone-ws.py -- non-interactive operator CLI for the w18 ws hub.

The interactive wsrepl client needs a TTY; this speaks the same operator
protocol one shot:

    vphone-ws.py show                    hub pending queue, sealed, for-tag
    vphone-ws.py clear                   drop the pending queue
    vphone-ws.py add 'js one-liner'      buffer one command
    vphone-ws.py add --file cmds.txt     buffer one per line
    vphone-ws.py seal                    deliver at the next matching hello
    vphone-ws.py publish --tag c8a --file cmds.txt
    vphone-ws.py results --tag c8a [--wait 300]

Only the operator messages {"type":"operator"} and show / queue_clear /
queue_add / seal are ever sent.  Nothing is written INTO a page: the page
receives the sealed queue at its own hello, exactly as gc6_driver4.py's
seal() does.  `.show`/`.status` are never piped into anything -- `show` here
is a request to the hub's operator handler, which is the only reader of the
pending queue.

Safety: queue_clear is GLOBAL on the hub, not tag-scoped.  `publish` therefore
refuses unless the hub's own show note reports a --for-tag that matches, the
same guard vphone_lib.Hub.seal() applies to a driver.
"""
import argparse
import json
import sys
import time

import vphone_lib as V


def load_cmds(args):
    out = list(args.js)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            out += [ln.strip() for ln in fh if ln.strip()]
    return out


def show(hub):
    notes = hub.op([{"type": "show"}], settle=1.0)
    for d in V.parse_notes(notes):
        print("%-8s %s" % (d.get("what"), d.get("detail")))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vphone-ws.py")
    ap.add_argument("--hub", default="", help="ws://host:port/ (default W18_VPHONE_HUB)")
    sub = ap.add_subparsers(dest="verb", required=True)
    sub.add_parser("show")
    sub.add_parser("clear")
    sub.add_parser("seal")
    p = sub.add_parser("add")
    p.add_argument("js", nargs="*")
    p.add_argument("--file", default="")
    p = sub.add_parser("publish")
    p.add_argument("--tag", required=True)
    p.add_argument("js", nargs="*")
    p.add_argument("--file", default="")
    p = sub.add_parser("results")
    p.add_argument("--tag", required=True)
    p.add_argument("--wait", type=float, default=0.0,
                   help="keep following the ws log for this many seconds")
    args = ap.parse_args(argv)

    hub = V.Hub(args.hub or None)

    if args.verb == "show":
        return show(hub)
    if args.verb == "clear":
        for d in V.parse_notes(hub.op([{"type": "queue_clear"}])):
            print("%-8s %s" % (d.get("what"), d.get("detail")))
        return 0
    if args.verb == "seal":
        for d in V.parse_notes(hub.op([{"type": "seal"}])):
            print("%-8s %s" % (d.get("what"), d.get("detail")))
        return 0
    if args.verb == "add":
        cmds = load_cmds(args)
        if not cmds:
            print("vphone-ws: nothing to add", file=sys.stderr)
            return 2
        for d in V.parse_notes(hub.op([{"type": "queue_add", "cmds": cmds}])):
            print("%-8s %s" % (d.get("what"), d.get("detail")))
        return 0
    if args.verb == "publish":
        cmds = load_cmds(args)
        if not cmds:
            print("vphone-ws: nothing to publish", file=sys.stderr)
            return 2
        ok, why = hub.seal(args.tag, cmds)
        print(("publish: " + why) if ok else ("publish REFUSED: " + why),
              file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 3
    if args.verb == "results":
        tail = V.Tail(V.cfg_wslog())
        # from the start: a campaign tag is a run id, so any match is this
        # run's; starting at EOF would miss the results of a finished roll.
        tail.start(pos="start")
        deadline = time.time() + args.wait
        seen = 0
        try:
            while True:
                for ln in tail.read().splitlines():
                    if V.results_line_tag(ln, args.tag):
                        outer, inner = V.parse_results_line(ln)
                        if inner is not None:
                            print(json.dumps(inner), flush=True)
                            seen += 1
                        elif outer is not None:
                            print(json.dumps(outer), flush=True)
                            seen += 1
                if time.time() >= deadline:
                    break
                time.sleep(2)
        except KeyboardInterrupt:
            pass
        finally:
            tail.stop()
        if not seen:
            print("vphone-ws: no results for tag %r" % args.tag, file=sys.stderr)
            return 1
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
