#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io TLS.
#
# Ghoti.io TLS is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""tlsfuzzer's scripts against this library's server, each result pinned.

    tlsfuzzer_gate.py [--echo PATH] [--only SUBSTRING] [-j N] [--discover] [--plant NAME] [--batching] [--anchors]

tlsfuzzer is not linked or vendored: its scripts run, as published, in a
container (podman, or $GHOTI_CONTAINER_ENGINE) from the image
tools/oracle/containers/tlsfuzzer builds (`make oracle-build-tlsfuzzer`), on
the host network, against examples/echo.c serving on credentials from
tests/data/pki. Each script gets a server of its own (--keep-serving, so one
refused connection does not end it, and --http, since the scripts are written
against web servers), and the scripts run a few at a time.

What runs is tools/oracle/tlsfuzzer-scripts.txt: a block per script, with the
script's arguments, the server's key and options, and its result pinned: the
probe counts (total, passed, failed; the passes left unpinned, `*`, only for a
script that repeats a probe until a random event, and failures the script
itself expects counted by `xfail`, never asked for with -x) and, for every
probe that fails, its name and a word its failure must contain (the alert, a
handshake message by its type, or the failure's whole text), and for each such
word the reason it
fails (a feature not built, or a decision this library made, with the RFC
section that allows it). A probe whose outcome depends on timing rather than
on the server can be left out, with its reason (`exclude`, run as -e); the
script must then report exactly that many skipped. A result that differs in any way - a probe that
passed failing, a pinned failure passing, a failure for another reason, a count
that moved, our server dying - fails the gate, naming the script and the probe
and printing the end of our server's output; so does a passing count below the
floor. Every other script in the image has a `notrun` line with the reason it
does not apply, and the gate fails when the image has a script the list does
not name either way.

A script is stopped when it has printed nothing for QUIET_LIMIT seconds (a
probe stopped answering), or, as a backstop, at SCRIPT_CAP. It is not stopped
for being slow: the longest scripts take 800 to 1,000 seconds on an idle host
and more under load, and they print as each probe ends (PYTHONUNBUFFERED, so
the pipe does not hold the lines back). Each result line gives the script's
longest silence, the margin QUIET_LIMIT has to keep.

Client authentication runs the same way: a block whose server options ask for
a client certificate (`--client-auth request|require`, or `--pha` for
post-handshake authentication) gets the issuing CA by `@PKI@/<kind>-ca.der`,
which names the server's copy of tests/data/pki, while the scripts take the
client's key and certificate as PEM from /pki in the container (-k, -c). Such
a block's key carries the mode, `[client-auth require]` or `[pha request]`,
so that one script can be pinned against a server that requires a
certificate and one that only requests it.

  --discover     run the listed scripts and print, for each, the totals and
                 fail lines its result would pin (a tool for writing the
                 list; it checks nothing).
  --plant NAME   build a scratch copy with a defect planted (see PLANTS) and
                 require each script it names to differ from its pinned result,
                 while the unplanted build matches it.
  --batching     run the block BATCHING names through a relay that hands the
                 server everything the client sent together in one write, as
                 a loaded host can, BATCHING_PROBE alone: as listed
                 (--feed-records) it must pass, and without --feed-records it
                 must fail. On an ordinary run, whether records arrive
                 together is the host's timing; this makes it the only case.
  --anchors      check the list's form, that every failure word and every
                 script not run has a reason, that the list covers what it
                 must, that the floors are what the list pins, that every
                 plant applies exactly once and is run by `make
                 tlsfuzzer-plants`, and that the Makefile builds the image
                 containers/IMAGES pins.
"""

import argparse
import atexit
import collections
import copy
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import interop as base  # noqa: E402  (sockets and the planted builds)
import lifetime  # noqa: E402

ROOT = base.ROOT
PKI = base.PKI
ENGINE = base.ENGINE
LIST = os.path.join(HERE, "tlsfuzzer-scripts.txt")
IMAGE = os.environ.get("GHOTI_TLS_TLSFUZZER_IMAGE", "localhost/ghoti-tls-oracle-tlsfuzzer:51aad6e")
PIN = "tlsfuzzer 51aad6e tlslite-ng 0.9.0b2 ecdsa 0.19.1"
# A script is stopped when it prints nothing for QUIET_LIMIT seconds, not when
# it is slow. A wall-clock cap of 1200 s once did that job: the two `-n 0`
# length scripts take 800 to 1,013 s on an idle host and were stopped at 1200 s
# under ordinary load, every probe answering, which failed the gate for the
# host's load. The longest silence measured in a whole run is printed with each
# result; QUIET_LIMIT is set well above it. SCRIPT_CAP only ends a script that
# keeps printing and never finishes.
QUIET_LIMIT = 300
SCRIPT_CAP = 4 * 3600
# The most any container lives, enforced inside it (lifetime.py): past the
# longest a script may run, so it ends only a container nothing else will.
LIFETIME = SCRIPT_CAP + 600
SCRIPT_FLOOR = 174       # runs that must match their pins, every listed one
PROBE_PASS_FLOOR = 62727 # probes that must pass, over every run whose passes are pinned
KINDS = base.KINDS
# A server kind from the revocation PKI (tests/data/revocation-oracle): an RSA leaf its intermediate
# issued, presented with that intermediate and stapling the intermediate's OCSP response for it from a
# status store (examples/echo --staple), for the scripts about OCSP stapling.
REV_KIND = "rev-rsa"


def server_identity(kind):
    """examples/echo's options for the identity a block's server presents."""
    if kind == REV_KIND:
        rev = base.REV
        return ["--chain", os.path.join(rev, "server-rsa.der"), "--staple", os.path.join(rev, "server-rsa.ocsp"),
                "--chain", os.path.join(rev, "inter.der"), "--key", os.path.join(rev, "server-rsa.pkcs8"),
                "--name", base.REV_NAME]
    return ["--chain", os.path.join(PKI, kind + "-leaf.der"), "--key", os.path.join(PKI, kind + "-leaf.pkcs8"),
            "--name", KINDS[kind]]

# The block whose result depends on how the client's records are batched into the server's reads
# unless the server is fed a record at a time (--batching), and the probe that shows it.
BATCHING = "test-tls13-keyupdate.py -n 0"
BATCHING_PROBE = "multiple KeyUpdate messages"
RELAY_QUIET = 0.3   # seconds the client must be quiet before the relay writes what it holds

# What the list must cover (each a `covers` word some block carries).
COVERAGE = ("sanity12", "sanity13", "ems", "renegotiation", "clienthello", "ccs", "finished", "record-size",
            "alerts", "ecdhe-points", "sigalgs", "hrr-keyshare", "rsa-key-transport", "client-auth12",
            "client-auth13", "pha")


class Entry:
    def __init__(self, line):
        self.line = line          # where the block starts in the list
        self.script = None
        self.args = []
        self.kind = "rsa"
        self.server = []          # echo options beyond the defaults
        self.covers = []
        self.totals = None        # (total, passed, failed)
        self.fails = []           # (probe, word)
        self.because = {}         # word -> reason
        self.excludes = {}        # probe left out (run as -e) -> reason
        self.xfail = 0            # failures the script itself expects (its own XFAIL, no -x given)

    @property
    def key(self):
        """The script and its arguments, and the server's client-authentication mode when it has one:
        the same script runs against a server that requests a certificate and one that requires it."""
        k = self.script + ("" if not self.args else " " + " ".join(self.args))
        for opt in ("--client-auth", "--pha"):
            if opt in self.server and self.server.index(opt) + 1 < len(self.server):
                k += " [%s %s]" % (opt.lstrip("-"), self.server[self.server.index(opt) + 1])
        return k


def read_list(path=LIST):
    """(the blocks, {script: reason} for each script not run, the problems with the list)."""
    entries, problems, notrun = [], [], {}
    cur = None
    with open(path) as f:
        lines = f.read().split("\n")
    for n, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if not line or line.startswith("#"):
            if not line and cur is not None:
                entries.append(cur)
                cur = None
            continue
        word, _, rest = line.partition(" ")
        rest = rest.strip()
        if word == "notrun":
            # A line of its own, outside every block: a script in the image that is not run, and why.
            script, _, reason = rest.partition("\t")
            script, reason = script.strip(), reason.strip()
            if cur is not None:
                problems.append("line %d: a `notrun` line inside a block (a blank line must come first)" % n)
            if not reason:
                problems.append("line %d: no reason for not running %r" % (n, script))
            if script in notrun:
                problems.append("line %d: %r is listed as not run twice" % (n, script))
            notrun[script] = reason
            continue
        if cur is None:
            cur = Entry(n)
        if word == "script":
            if cur.script is not None:
                problems.append("line %d: a second `script` in the block that starts at line %d (blocks are "
                                "separated by a blank line)" % (n, cur.line))
            cur.script = rest
        elif word == "args":
            cur.args = shlex.split(rest)
        elif word == "server":
            parts = shlex.split(rest)
            if not parts:
                problems.append("line %d: a `server` line with no key kind" % n)
            else:
                cur.kind, cur.server = parts[0], parts[1:]
        elif word == "covers":
            cur.covers += rest.split()
        elif word == "totals":
            # PASSED may be `*`: a script that repeats a probe until a random event happens counts a
            # number of passes no run can pin (a `because *` says which script and why).
            try:
                cur.totals = tuple(None if i == 1 and x == "*" else int(x) for i, x in enumerate(rest.split()))
            except ValueError:
                problems.append("line %d: `totals` takes three integers (the second may be *), not %r" % (n, rest))
        elif word == "xfail":
            try:
                cur.xfail = int(rest)
            except ValueError:
                problems.append("line %d: `xfail` takes an integer, not %r" % (n, rest))
        elif word == "fail":
            probe, _, w = rest.partition("\t")
            cur.fails.append((probe, w.strip()))
        elif word == "because":
            w, _, reason = rest.partition("\t")
            cur.because[w.strip()] = reason.strip()
        elif word == "exclude":
            probe, _, reason = rest.partition("\t")
            cur.excludes[probe.strip()] = reason.strip()
        else:
            problems.append("line %d: unknown word %r" % (n, word))
    if cur is not None:
        entries.append(cur)
    keys = collections.Counter(e.key for e in entries)
    for e in entries:
        if not e.script:
            problems.append("line %d: a block with no script" % e.line)
            continue
        if e.kind not in KINDS and e.kind != REV_KIND:
            problems.append("%s: unknown key kind %r" % (e.key, e.kind))
        if e.totals is None or len(e.totals) != 3:
            problems.append("%s: no `totals TOTAL PASSED FAILED`" % e.key)
        elif e.totals[2] + e.xfail != len(e.fails):
            # (TOTAL counts a script's probes and PASS and FAIL its runs of them, so a script that repeats
            # a probe can pass and fail more often than it has probes. A failure the script expects is
            # pinned by a fail line too, and counted by `xfail`, not by FAIL.)
            problems.append("%s: totals %s and xfail %d do not agree with %d fail lines"
                            % (e.key, e.totals, e.xfail, len(e.fails)))
        if e.totals is not None and len(e.totals) == 3 and e.totals[1] is None and "*" not in e.because:
            problems.append("%s: passes not pinned (*) with no `because *` saying why" % e.key)
        for _, w in e.fails:
            if w not in e.because:
                problems.append("%s: no `because` for the failure word %r" % (e.key, w))
        for w in e.because:
            if w != "*" and w not in {x for _, x in e.fails}:
                problems.append("%s: a `because` for %r, which no failure carries" % (e.key, w))
        for probe, reason in e.excludes.items():
            if not reason:
                problems.append("%s: no reason for leaving out the probe %r" % (e.key, probe))
        if "-x" in e.args or "-X" in e.args:
            problems.append("%s: -x hides a failure's reason; a failure is pinned by a fail line" % e.key)
        if "-e" in e.args:
            problems.append("%s: a probe is left out with `exclude`, which carries the reason, not with -e" % e.key)
        if keys[e.key] > 1:
            problems.append("%s is listed twice" % e.key)
    for script in sorted(notrun.keys() & {e.script for e in entries if e.script}):
        problems.append("%s is both run and listed as not run" % script)
    covered = {c for e in entries for c in e.covers}
    for c in COVERAGE:
        if c not in covered:
            problems.append("no script covers %s" % c)
    return entries, notrun, problems


def floor_problems(entries):
    """The floors must be what the list pins, so that a block taken out of the list fails here, and not
    only when the gate runs: every listed run, and the passes their totals pin."""
    problems = []
    passes = sum(e.totals[1] for e in entries if e.totals and len(e.totals) == 3 and e.totals[1] is not None)
    if len(entries) != SCRIPT_FLOOR:
        problems.append("the list has %d runs and SCRIPT_FLOOR is %d: a run was taken out, or the floor was not "
                        "raised with a new one" % (len(entries), SCRIPT_FLOOR))
    if passes != PROBE_PASS_FLOOR:
        problems.append("the list's totals pin %d passes and PROBE_PASS_FLOOR is %d" % (passes, PROBE_PASS_FLOOR))
    return problems


def image_scripts_problems(entries, notrun):
    """Every script in the image is run or listed as not run, with its reason, and the list names no script
    the image does not have."""
    r = subprocess.run(lifetime.command(ENGINE, IMAGE, ["ls", "scripts"], LIFETIME), capture_output=True, text=True)
    if r.returncode != 0:
        return ["could not list the image's scripts (rc %d): %s" % (r.returncode, r.stderr.strip()[:200])]
    have = {l.strip() for l in r.stdout.splitlines() if l.strip().endswith(".py")}
    named = {e.script for e in entries} | set(notrun)
    problems = ["the image has %s, which the list neither runs nor lists as not run" % s
                for s in sorted(have - named)]
    problems += ["the list names %s, which the image does not have" % s for s in sorted(named - have)]
    return problems


def images_problems(name):
    """The image and version this harness asks for must be the ones containers/IMAGES pins."""
    path = os.path.join(HERE, "containers", "IMAGES")
    with open(path) as f:
        rows = [l.rstrip("\n").split("\t") for l in f if l.strip() and not l.startswith("#")]
    row = [r for r in rows if r[0] == name]
    if len(row) != 1:
        return ["containers/IMAGES has %d lines for %s" % (len(row), name)]
    if row[0][1:3] != [IMAGE, PIN]:
        return ["containers/IMAGES pins %s as %s, %s; this harness asks for %s, %s"
                % (name, row[0][1], row[0][2], IMAGE, PIN)]
    return base.makefile_image_problems(name, row[0][1])


# --------------------------------------------------------------------------------- running

def engine_ok():
    if shutil.which(ENGINE) is None:
        return "no container engine (%s)" % ENGINE
    r = subprocess.run(lifetime.command(ENGINE, IMAGE, ["tlsfuzzer-version"], LIFETIME),
                       capture_output=True, text=True)
    if r.returncode != 0 or r.stdout.strip() != PIN:
        return ("the reference did not report %r (it said %r, rc %d, stderr %r). Build the image with `make "
                "oracle-build-tlsfuzzer`." % (PIN, r.stdout.strip(), r.returncode, r.stderr.strip()[:200]))
    return None


_lock = threading.Lock()
_counter = [0]


def container_name():
    with _lock:
        _counter[0] += 1
        return "gtls-tlsfuzzer-%d-%d" % (os.getpid(), _counter[0])


def word_of(message):
    """The word a pinned failure is matched by: the alert received; `closed`; the message received
    instead, with the handshake message's type (`Handshake(certificate)`); `timeout`; or else the
    failure's whole text, with only what changes from run to run (an object's address) taken out."""
    m = re.search(r'received "([a-z_]+)"', message)
    if m:
        return m.group(1)
    m = re.search(r"Alert\((?:fatal|warning), ([a-z_]+)\)", message)
    if m:
        return m.group(1)
    if re.search(r"Unexpected closure|ConnectionResetError|BrokenPipeError|Connection reset", message):
        return "closed"
    m = re.search(r"Unexpected message from peer: ([A-Za-z]+)(?:\(([a-z_]+)\))?", message)
    if m:
        return m.group(1) + ("(%s)" % m.group(2) if m.group(2) else "")
    if "Timeout" in message or "timed out" in message:
        return "timeout"
    text = re.sub(r" at 0x[0-9a-fA-F]+", "", message)
    return re.sub(r"\s+", " ", text).strip()


def parse(text):
    """(totals or None, [(probe, message)] for each probe that failed)."""
    counts = dict((k, int(v)) for k, v in re.findall(r"^(TOTAL|PASS|FAIL|SKIP|XFAIL|XPASS): (\d+)$", text, re.M))
    failed = []
    cur, msg, done = None, None, True
    lines = text.splitlines()
    for n, line in enumerate(lines):
        # A probe starts "name ..."; one a script repeats starts '"name" repeat N...', and is pinned by
        # its name, as often as it fails. A check a script makes over its probes once they are done
        # starts "name..." and is followed at once by OK or by a line that ends "FAIL".
        m = re.match(r'^"(.+)" repeat \d+\.\.\.$', line) or re.match(r"^(.+) \.\.\.$", line)
        if not m and n + 1 < len(lines) and (lines[n + 1] == "OK" or lines[n + 1].endswith("FAIL")):
            m = re.match(r"^(\S.*[^ .])\.\.\.$", line)
        if m:
            if cur is not None and not done:
                failed.append((cur, msg or "no message"))
            cur, msg, done = m.group(1), None, False
            continue
        if cur is None or done:
            continue
        if line == "OK":
            done = True
        elif re.match(r"^[A-Za-z_.]*(Error|Exception)\b", line) or line.endswith(", FAIL"):
            msg = line   # the last one is the one that ended the probe
        elif line.startswith("Test end") or line.startswith("====="):
            failed.append((cur, msg or "no message"))
            done = True
    if cur is not None and not done:
        failed.append((cur, msg or "no message"))
    if not counts:
        return None, failed
    return (counts.get("TOTAL", 0), counts.get("PASS", 0), counts.get("FAIL", 0), counts.get("SKIP", 0),
            counts.get("XFAIL", 0), counts.get("XPASS", 0)), failed


_pems = []


def pems_dir():
    """The test PKI as PEM (interop.py's make_pems), made once a run and mounted at /pki in each
    script's container, for the client certificate and key a script presents (-c, -k)."""
    if not _pems:
        d = tempfile.mkdtemp(prefix="gtls-tlsfuzzer-pems.")
        atexit.register(shutil.rmtree, d, True)
        base.make_pems(d)
        _pems.append(d)
    return _pems[0]


class Relay:
    """Carries connections from a port of its own to the server's, one at a time: the server's bytes
    back at once, and the client's held until the client has been quiet for RELAY_QUIET seconds,
    then written in one send, so that the server's next read takes all the records the client sent
    together."""

    def __init__(self, server_port):
        self.server_port = server_port
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            try:
                self.carry(c)
            except OSError:
                pass
            finally:
                c.close()

    def carry(self, c):
        s = socket.create_connection(("127.0.0.1", self.server_port))

        def back():
            try:
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    c.sendall(d)
                c.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        t = threading.Thread(target=back, daemon=True)
        t.start()
        held = b""
        c.settimeout(RELAY_QUIET)
        try:
            while True:
                try:
                    d = c.recv(65536)
                except socket.timeout:
                    if held:
                        s.sendall(held)
                        held = b""
                    continue
                if not d:
                    s.sendall(held)
                    s.shutdown(socket.SHUT_WR)
                    break
                held += d
            t.join(SCRIPT_CAP)
        finally:
            s.close()

    def close(self):
        self.listener.close()


_quiet = {}   # the longest silence of each script's last run, by key


def run_watched(cmd, quiet=None, cap=None):
    """(rc, output, longest silence in seconds) of @p cmd, stdout and stderr
    together. The command is stopped, with rc 124 and a line saying why, when it
    has printed nothing for @p quiet seconds or has run for @p cap."""
    quiet = QUIET_LIMIT if quiet is None else quiet
    cap = SCRIPT_CAP if cap is None else cap
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    chunks = []
    started = time.time()
    last = [started]
    longest = [0.0]

    def read():
        while True:
            d = p.stdout.read1(65536)
            if not d:
                break
            now = time.time()
            longest[0] = max(longest[0], now - last[0])
            last[0] = now
            chunks.append(d)
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    why = None
    while p.poll() is None:
        now = time.time()
        if now - last[0] > quiet:
            why = "(stopped: nothing printed for %d s)" % quiet
        elif now - started > cap:
            why = "(stopped: still running at %d s)" % cap
        if why:
            p.kill()
            break
        time.sleep(0.2)
    p.wait()
    reader.join(10)
    longest[0] = max(longest[0], time.time() - last[0])
    out = b"".join(chunks).decode("utf-8", "replace")
    if why:
        return 124, out + "\n" + why, longest[0]
    return p.returncode, out, longest[0]


def watch_problems():
    """run_watched stops a command that goes quiet, and lets one that keeps
    printing run past the quiet limit (checked against a local shell)."""
    problems = []
    rc, out, _ = run_watched(["sh", "-c", "echo a; sleep 5; echo b"], quiet=1, cap=30)
    if rc != 124 or "nothing printed" not in out or "b" in out.split():
        problems.append("run_watched: a command silent for 5 s under a 1 s limit was not stopped (rc %d, %r)"
                        % (rc, out))
    rc, out, longest = run_watched(["sh", "-c", "echo 1; sleep 0.7; for i in 2 3 4 5 6 7 8; do echo $i; sleep 0.3; "
                                    "done"], quiet=1, cap=30)
    if rc != 0 or out.split() != [str(i) for i in range(1, 9)] or not 0.5 < longest < 1:
        problems.append("run_watched: a command printing for 2.8 s, never silent for 1 s, was stopped under a 1 s "
                        "limit or its longest silence (0.7 s) misread (rc %d, %r, %.2f)" % (rc, out, longest))
    rc, out, _ = run_watched(["sh", "-c", "i=0; while [ $i -lt 50 ]; do echo x; i=$((i+1)); sleep 0.1; done"],
                             quiet=1, cap=1)
    if rc != 124 or "still running" not in out:
        problems.append("run_watched: a command printing for 5 s was not stopped at a 1 s cap (rc %d)" % rc)
    return problems


def run_entry(e, echo, relay=False, drop=()):
    """(rc, tlsfuzzer's output, our server's output, our server's exit status if it died, else None).
    With `relay`, the script reaches the server through a Relay; `drop` names server options left out."""
    port = base.free_port()
    # `no-http` on a block's server line asks for the plain echo (a script that sends records of each
    # length and expects each back); every other block's server answers as a web server.
    http = [] if "no-http" in e.server else ["--http"]
    ours = [echo, "server", "--keep-serving"] + http + ["--versions", "13,12"] + server_identity(e.kind) + \
        [o.replace("@PKI@", PKI) for o in e.server if o != "no-http" and o not in drop] + [str(port)]
    srv_out = tempfile.TemporaryFile()
    srv = subprocess.Popen(ours, stdout=srv_out, stderr=subprocess.STDOUT)
    name = container_name()
    via = None
    try:
        if not base.wait_listening(port, srv):
            srv_out.seek(0)
            return 1, "our server did not start listening", srv_out.read().decode("utf-8", "replace"), srv.poll()
        if relay:
            via = Relay(port)
        cmd = lifetime.command(ENGINE, IMAGE, [
            "python3", "scripts/" + e.script, "-h", "127.0.0.1", "-p", str(via.port if via else port)] + e.args,
            LIFETIME, ["--network", "host", "-v", "%s:/pki:ro,z" % pems_dir(), "-e", "PYTHONUNBUFFERED=1"], name)
        for probe in sorted(e.excludes):
            cmd += ["-e", probe]
        rc, out, _quiet[e.key] = run_watched(cmd)
    finally:
        if via is not None:
            via.close()
        subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
        # --keep-serving never exits by itself, so a server that is gone by now died under the script.
        died = srv.poll()
        if died is None:
            srv.kill()
        srv.wait()
    srv_out.seek(0)
    return rc, out, srv_out.read().decode("utf-8", "replace"), died


def compare(e, rc, out, died=None):
    """The ways a result differs from its pin (empty when it matches)."""
    problems = []
    if died is not None:
        problems.append("our server died while the script ran (exit status %d)" % died)
    totals, failed = parse(out)
    if totals is None:
        return problems + ["the script printed no summary (rc %d): %s"
                           % (rc, out.strip().replace("\n", " ")[-300:])]
    total, passed, nfail, skip, xfail, xpass = totals
    if xpass != 0 or xfail != e.xfail:
        problems.append("XFAIL %d, XPASS %d; pinned XFAIL %d, XPASS 0 (nothing is pinned through -x; an XFAIL is "
                        "only a failure the script itself expects)" % (xfail, xpass, e.xfail))
    if skip != len(e.excludes):
        problems.append("SKIP %d, but %d probe(s) are left out with `exclude`" % (skip, len(e.excludes)))
    want_passed = passed if e.totals[1] is None else e.totals[1]
    if (total, passed, nfail) != (e.totals[0], want_passed, e.totals[2]):
        problems.append("totals %d %d %d, pinned %s" % (total, passed, nfail, " ".join("*" if x is None else str(x)
                                                                                     for x in e.totals)))
    if (rc == 0) != (nfail == 0):
        problems.append("exit status %d with %d failed" % (rc, nfail))
    want = collections.Counter(e.fails)
    got = collections.Counter((p, word_of(m)) for p, m in failed)
    for (p, w), n in sorted((want - got).items()):
        problems.append("probe %r: pinned to fail (%s) %d time(s) more than it did" % (p, w, n))
    for (p, w), n in sorted((got - want).items()):
        msg = [m for q, m in failed if q == p]
        problems.append("probe %r failed (%s) %d time(s) more than pinned: %s" % (p, w, n, msg[-1][:160]))
    return problems


def run_all(entries, echo, jobs, report):
    results = {}

    def one(e):
        started = time.time()
        try:
            rc, out, srv, died = run_entry(e, echo)
        except Exception as x:   # one script's harness failing is that script's failure, not the run's
            rc, out, srv, died = 1, "(the harness raised %s: %s)" % (type(x).__name__, x), "", None
        report(e, rc, out, srv, died, time.time() - started)
        return e.key, (rc, out, srv, died)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for k, v in pool.map(one, entries):
            results[k] = v
    return results


# ------------------------------------------------------------------------------------ plants

# name: (an interop.py plant whose edit is made here too, or (file, old, new) of its own;
#        the scripts, by their key in the list, that must differ from their pinned results).
SIGS = ("-s rsa_pss_rsae_sha256 rsa_pss_rsae_sha384 rsa_pss_rsae_sha512 ecdsa_secp256r1_sha256 "
        "ecdsa_secp384r1_sha384 ed25519 rsa_pkcs1_sha256 rsa_pkcs1_sha384 rsa_pkcs1_sha512")

PLANTS = {
    # Extended master secret no longer required of a 1.2 client.
    # test-renegotiation-disabled.py has no -M at the pinned commit, so its hellos are refused for want
    # of it, and without the requirement they are not. test-extended-master-secret-extension.py cannot
    # see this: it has no option for the suite, and every hello it sends offers only RSA key transport
    # or CBC, so each is refused for want of a suite before extended master secret is looked at.
    #
    # No plant leaves out the TLS 1.2 downgrade sentinel: the script written for it,
    # test-downgrade-protection.py, offers only CBC suites in its TLS 1.2 hello and has no option for
    # the suite, so against this server its 1.2 probe ends at handshake_failure with or without the
    # sentinel. The interop gates plant that defect instead (interop.py's
    # tls12-server-sentinel-written).
    "tls12-server-ems-required": ("tls12-server-ems-required", ["test-renegotiation-disabled.py -d "
                                                                "-C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]),
    # A TLS 1.2 ChangeCipherSpec taken before the client's key exchange is complete (CVE-2014-0224):
    # the server waiting for the ClientKeyExchange takes one, even between two of its fragments, which
    # is where test-interleaved-CKE-with-CCS puts it (test-ccs sends no early one).
    "tls12-early-ccs": (("src/client/stream.c",
                         "  if (c->state != (client ? GTLS_STATE_WAIT_CCS12 : GTLS_STATE_S_WAIT_CCS12) ||\n"
                         "      c->in.len != 0 || n != 1u || body[0] != 1u) {",
                         "  if (c->state != GTLS_STATE_S_WAIT_CKE &&\n"
                         "      (c->state != (client ? GTLS_STATE_WAIT_CCS12 : GTLS_STATE_S_WAIT_CCS12) ||\n"
                         "       c->in.len != 0 || n != 1u || body[0] != 1u)) {"),
                        ["test-interleaved-CKE-with-CCS.py -C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -M"]),
    # A TLS 1.3 dummy ChangeCipherSpec taken in every state (RFC 8446 section 5 allows it only during
    # the handshake).
    "tls13-ccs-anywhere": (("src/client/stream.c",
                            "    allowed = c->state == GTLS_STATE_S_WAIT_CH2 || c->state == GTLS_STATE_S_WAIT_FIN ||\n"
                            "        c->state == GTLS_STATE_S_WAIT_EOED || c->state == GTLS_STATE_S_WAIT_CERT ||\n"
                            "        c->state == GTLS_STATE_S_WAIT_CV;",
                            "    allowed = 1;"),
                           ["test-tls13-ccs.py"]),
    # Finished labels: the server's TLS 1.2 Finished made with the client's label, and its TLS 1.3
    # Finished under the client's handshake secret.
    "tls12-server-finished": ("tls12-server-finished", ["test-conversation.py -d -C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -M"]),
    "tls13-server-finished": (("src/server/server.c",
                               "result = gtls_finished_verify_data(hash, c->sec.schedule.s_hs, k->th, k->verify,",
                               "result = gtls_finished_verify_data(hash, c->sec.schedule.c_hs, k->th, k->verify,"),
                              ["test-tls13-conversation.py"]),
    # Client authentication. A CertificateVerify with an empty signature refused as a decoding error
    # rather than by its verification (RFC 8446 section 4.4.3 and RFC 5246 section 7.4.8 declare the
    # signature `<0..2^16-1>`, so it decodes; tlsfuzzer expects decrypt_error), in both versions.
    "cv-empty-signature": (("src/msg/msg.c",
                            "    result = gtls_reader_vector(&r, 2, 0, 0, &sig);",
                            "    result = gtls_reader_vector(&r, 2, 1, 0, &sig);"),
                           ["test-certificate-verify-malformed.py -d -C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -M "
                            "-k /pki/rsa-key.pem -c /pki/rsa-leaf.pem -n 0 [client-auth require]",
                            "test-tls13-eddsa-in-certificate-verify.py -k /pki/ed-key.pem -c /pki/ed-leaf.pem -n 0 "
                            + SIGS + " [client-auth require]"]),
    # The client CertificateVerify's context string (RFC 8446 section 4.4.3), so that this server
    # refuses what the script signs, in the handshake and after it.
    "client-cv-label": ("client-cv-label",
                        ["test-tls13-certificate-verify.py -k /pki/rsa-key.pem -c /pki/rsa-leaf.pem -n 0 "
                         + SIGS + " [client-auth require]",
                         "test-tls13-post-handshake-auth.py -k /pki/rsa-key.pem -c /pki/rsa-leaf.pem -n 0 "
                         "[pha request]"]),
    # Post-handshake authentication's transcript without the server's CertificateRequest (RFC 8446
    # section 4.4, "Post-Handshake").
    "pha-server-transcript": ("pha-server-transcript",
                              ["test-tls13-post-handshake-auth.py --cert-required -k /pki/rsa-key.pem "
                               "-c /pki/rsa-leaf.pem -n 0 [pha require]",
                               "test-tls13-post-handshake-auth.py --pha-as-reply -k /pki/rsa-key.pem "
                               "-c /pki/rsa-leaf.pem -n 0 [pha request]"]),
    # A required certificate that is missing refused with handshake_failure, not certificate_required
    # (RFC 8446 section 4.4.2.4).
    "require-alert": ("require-alert",
                      ["test-tls13-certificate-request.py -k /pki/rsa-key.pem -c /pki/rsa-leaf.pem "
                       "-E key_share:SH supported_versions:SH status_request:CR signature_algorithms_cert:CR 47:CR "
                       + SIGS + " [client-auth require]"]),
}


def plant_edit(name):
    src = PLANTS[name][0]
    if isinstance(src, tuple):
        return src
    rel, old, new, _ = base.PLANTS[src]
    return rel, old, new


def plant_problems(entries):
    problems = []
    keys = {e.key for e in entries}
    for n, (src, must) in sorted(PLANTS.items()):
        if not isinstance(src, tuple) and src not in base.PLANTS:
            problems.append("the plant %s names %s, which interop.py no longer has" % (n, src))
            continue
        rel, old, _ = plant_edit(n)
        with open(os.path.join(ROOT, rel)) as f:
            count = f.read().count(old)
        if count != 1:
            problems.append("plant %s: its text occurs %d times in %s (stale plant)" % (n, count, rel))
        for m in must:
            if m not in keys:
                problems.append("plant %s names the script %r, which is not in the list" % (n, m))
    try:
        with open(os.path.join(ROOT, "Makefile")) as f:
            text = f.read()
        rule = text[text.index("\ntlsfuzzer-plants:"):]
        rule = rule[:rule.index("\n\n")]
        for n in PLANTS:
            if n not in re.findall(r"[\w-]+", rule):
                problems.append("the plant %s is not run by `make tlsfuzzer-plants`" % n)
    except (OSError, ValueError):
        problems.append("could not read the tlsfuzzer-plants rule from the Makefile")
    return problems


def plant_run(name, entries, args):
    if name not in PLANTS:
        print("unknown plant %r; the plants are: %s" % (name, ", ".join(sorted(PLANTS))))
        return 2
    rel, old, new = plant_edit(name)
    must = PLANTS[name][1]
    wanted = [e for e in entries if e.key in must]
    if len(wanted) != len(must):
        print("plant %s: a script it names is not in the list" % name)
        return 1
    scratch, planted, why = base.build_planted(name, rel, old, new)
    try:
        if why:
            print(why)
            return 1
        status = 0
        for e in wanted:
            rc, out, _, died = run_entry(e, args.echo)
            good = compare(e, rc, out, died)
            rc, out, _, died = run_entry(e, planted)
            bad = compare(e, rc, out, died)
            if good:
                print("plant %s: %s differs from its pin BEFORE the plant (%s), so nothing was measured"
                      % (name, e.key, good[0]))
                status = 1
            elif not bad:
                print("plant %s: %s still matches its pin with the defect planted" % (name, e.key))
                status = 1
            else:
                print("plant %s: %s matches its pin, and differs with the defect planted (%s)"
                      % (name, e.key, bad[0][:120]))
        return status
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def batching_problems(entries):
    """The BATCHING block is listed, and its server is fed a record at a time."""
    e = [x for x in entries if x.key == BATCHING]
    if len(e) != 1:
        return ["BATCHING names %r, which the list has %d times" % (BATCHING, len(e))]
    if "--feed-records" not in e[0].server:
        return ["%s: its server is not given --feed-records, so its result depends on how the script's "
                "records are batched into the server's reads" % BATCHING]
    return []


def batching_run(entries, echo):
    """Through a relay that hands the server what the client sent together in one write: the block as
    listed must match its pin, and without --feed-records it must differ, BATCHING_PROBE failing."""
    problems = batching_problems(entries)
    if problems:
        print("batching: " + problems[0])
        return 1
    # The probe alone (the relay holds every flight of every conversation, which is slow), its
    # result pinned as a pass.
    e = copy.copy([x for x in entries if x.key == BATCHING][0])
    e.args = e.args + [BATCHING_PROBE]
    e.totals, e.fails, e.because = (1, 1, 0), [], {}
    rc, out, _, died = run_entry(e, echo, relay=True)
    good = compare(e, rc, out, died)
    rc, out, _, died = run_entry(e, echo, relay=True, drop=("--feed-records",))
    bad = compare(e, rc, out, died)
    if good:
        print("batching: %s differs from its pin with its records read together (%s)" % (e.key, good[0]))
        return 1
    if not any(BATCHING_PROBE in d for d in bad):
        print("batching: %s without --feed-records, its records read together, did not fail %r (%s): the relay "
              "did not batch them, and nothing was measured" % (e.key, BATCHING_PROBE, bad[0] if bad else "matched"))
        return 1
    print("batching: %s matches its pin with its records read together, and without --feed-records differs (%s)"
          % (e.key, [d for d in bad if BATCHING_PROBE in d][0][:120]))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--echo", default=os.path.join(ROOT, "build/linux/release/apps/examples/echo"))
    ap.add_argument("--only")
    ap.add_argument("-j", type=int, default=4)
    ap.add_argument("--discover", action="store_true")
    ap.add_argument("--plant")
    ap.add_argument("--batching", action="store_true")
    ap.add_argument("--anchors", action="store_true")
    args = ap.parse_args()
    entries, notrun, problems = read_list()
    if args.anchors:
        problems += floor_problems(entries)
        problems += plant_problems(entries)
        problems += batching_problems(entries)
        problems += images_problems("tlsfuzzer")
        problems += watch_problems()
        for p in problems:
            print("tlsfuzzer: %s" % p, file=sys.stderr)
        if not problems:
            print("tlsfuzzer: %d runs listed, %d scripts not run, each with its reason, the floors as pinned; "
                  "%d plants, each applying exactly once" % (len(entries), len(notrun), len(PLANTS)))
        return 1 if problems else 0
    if problems and not args.discover:
        for p in problems:
            print("tlsfuzzer: %s" % p, file=sys.stderr)
        return 2
    if not os.path.exists(args.echo):
        print("tlsfuzzer: %s was not built (make build/linux/release/apps/examples/echo)" % args.echo, file=sys.stderr)
        return 2
    why = engine_ok()
    if why:
        print("### tlsfuzzer: the reference is not reachable ###\n%s" % why, file=sys.stderr)
        print("The tlsfuzzer gate was NOT run: that is not a pass.", file=sys.stderr)
        return 1
    print("reference: %s in %s (%s)" % (PIN, IMAGE, ENGINE), flush=True)
    listing = image_scripts_problems(entries, notrun)
    for p in listing:
        print("tlsfuzzer: %s" % p, file=sys.stderr)
    if listing and not args.discover:
        return 1
    if args.plant:
        return plant_run(args.plant, entries, args)
    if args.batching:
        return batching_run(entries, args.echo)
    chosen = [e for e in entries if not args.only or args.only in e.key]
    if not chosen:
        print("tlsfuzzer: --only %r matches no script" % args.only, file=sys.stderr)
        return 2

    if args.discover:
        def show(e, rc, out, srv, died, secs):
            totals, failed = parse(out)
            with _lock:
                print("# %s (rc %d, %.0fs)" % (e.key, rc, secs))
                if died is not None:
                    print("#   our server died (exit status %d)" % died)
                if totals is None:
                    print("#   no summary: %s" % out.strip().replace("\n", " ")[-400:])
                    return
                print("totals %d %d %d" % totals[:3])
                for p, m in failed:
                    print("fail %s\t%s" % (p, word_of(m)))
                for w, n in collections.Counter(word_of(m) for _, m in failed).items():
                    examples = [m for _, m in failed if word_of(m) == w]
                    print("#   %s x%d: %s" % (w, n, examples[0][:200]))
                print(flush=True)
        run_all(chosen, args.echo, args.j, show)
        return 0

    failures = []
    stats = {"scripts": 0, "clean": 0, "pinned": 0, "probes": 0, "passed": 0}

    def report(e, rc, out, srv, died, secs):
        diff = compare(e, rc, out, died)
        with _lock:
            stats["scripts"] += 1
            totals, _ = parse(out)
            if totals:
                stats["probes"] += totals[0]
                stats["passed"] += totals[1]
            if diff:
                failures.append((e, diff))
                print("DIFFERS  %-70s %.0fs, longest silence %.0fs" % (e.key, secs, _quiet.get(e.key, 0)),
                      flush=True)
                for d in diff:
                    print("           " + d)
                tail = srv.strip().splitlines()[-15:]
                print("           our server's last %d line(s) of output:" % len(tail))
                for l in tail:
                    print("             | " + l)
            else:
                stats["clean" if not e.fails else "pinned"] += 1
                print("%-8s %-70s %.0fs, longest silence %.0fs"
                      % ("PASS" if not e.fails else "AS-PINNED", e.key, secs, _quiet.get(e.key, 0)), flush=True)
    run_all(chosen, args.echo, args.j, report)
    print()
    print("scripts: %d run, %d with every probe passing, %d failing only as pinned, %d differing"
          % (stats["scripts"], stats["clean"], stats["pinned"], len(failures)))
    print("probes: %d run, %d passed" % (stats["probes"], stats["passed"]))
    if args.only:
        print("\nNOTE: --only ran a subset, so the floors were NOT applied: this is not a pass of the gate.")
    else:
        if stats["clean"] + stats["pinned"] < SCRIPT_FLOOR or stats["passed"] < PROBE_PASS_FLOOR:
            failures.append((None, ["%d scripts matched and %d probes passed: the floors are %d and %d"
                                    % (stats["clean"] + stats["pinned"], stats["passed"], SCRIPT_FLOOR,
                                       PROBE_PASS_FLOOR)]))
    if failures:
        print("\n### tlsfuzzer: %d script(s) differ from their pinned results ###" % len(failures))
        for e, diff in failures:
            print("  %s: %s" % (e.key if e else "floors", diff[0]))
        return 1
    print("\ntlsfuzzer: every script matched its pinned result")
    return 0


if __name__ == "__main__":
    sys.exit(main())
