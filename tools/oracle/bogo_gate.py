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
"""BoringSSL's test runner against tests/bogo/shim.c, every result pinned.

    bogo_gate.py --shim PATH [--only PATTERNS] [-j N] [--discover OUT] [--plant NAME] [--anchors]

The runner (ssl/test/runner, in Go) is not linked or vendored. `tools/fetch.sh
--bogo` fetches it at a pinned commit, hash-checked, with its Go modules
checked against its go.sum, into .cache/bogo (or $GHOTI_TLS_BOGO_CACHE); this
gate compiles it there, offline, and runs it in the pinned Go image
(podman, or $GHOTI_CONTAINER_ENGINE) with the network off. The runner starts
the shim once per test, the shim connects back to it over the loopback, and
the runner plays the peer: a correct one, or one that misbehaves on purpose.
Before anything is built, the cache is checked against the manifest
tools/fetch.sh wrote, so a runner changed after the fetch is refused. The
engine is podman or docker (as the calling user: --userns=keep-id, or
--user); PREFIX must name the prefix the shim's libraries are installed in,
and without it the gate is not run.

What is pinned is tests/bogo/results.txt: the result of every test the runner
has, PASS, FAIL or UNIMPLEMENTED (the shim exits 89 for a test that needs what
the library does not have), and for each FAIL its signature: how it failed
(an unexpected success, a crash, a timeout, the wrong error) and the shim's
own error line, with the library's result and the alerts sent and received,
and its exit status. A test that still fails, but differently, has moved.
The runner's configuration is tests/bogo/config.json, in its own format:
the tests it does not run, each with its reason, the map from the runner's
error names to what the shim prints, and the half-RTT ticket count. tests/bogo/reasons.txt gives the reasons JSON
cannot carry: one for every entry of the error map (`map`), every pinned
failure (`fail`, by glob) and every reason the shim gives for a test it
cannot run (`unimplemented`). A run whose results differ from the pins in any
way - a test that passed failing, a pinned failure passing or failing with
another signature, a test added or gone - fails, naming each test that
moved; so does a passing count below the floor, an unimplemented test
without exactly one reason logged under its name (the runner passes the
name to the shim when given -transcript-dir), and a reason reasons.txt does
not list. A failure pinned for the plaintext alert of RFC 8446 appendix A.1
must name the alert it sent, and that alert must be the one the runner
expects unless its reason says what the runner wants instead.

  --only P       run only the tests matching P (the runner's -test syntax:
                 globs, separated by `;`); the floor is then not applied, and
                 it is not a pass of the gate.
  --discover OUT run every test and write what results.txt would pin to OUT,
                 each failure's error and each unimplemented reason to
                 OUT.errors.json, and the failures grouped by error to
                 stdout (a tool for writing the pins; it checks nothing).
  --plant NAME   build a scratch copy of the tree with a defect planted (see
                 PLANTS), and require each runner test it names to pass
                 unplanted, as pinned, and to fail planted with the shim's
                 own error line, or as a handshake it completed and should
                 have refused: a crash or a shim that never started is not
                 the defect caught.
  --anchors      check the pins' form and that they agree with each other,
                 that the floor is what results.txt pins, that every reason
                 reasons.txt gives is one the shim can give, that the runner
                 pins here are fetch.sh's, and that every plant applies
                 exactly once and is run by `make bogo-plants`. Needs no
                 runner, no engine and no build, so `make test` runs it.
"""

import argparse
import collections
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import interop as base  # noqa: E402
import lifetime  # noqa: E402

ROOT = base.ROOT
ENGINE = base.ENGINE
BOGO = os.path.join(ROOT, "tests", "bogo")
CONFIG = os.path.join(BOGO, "config.json")
REASONS = os.path.join(BOGO, "reasons.txt")
RESULTS = os.path.join(BOGO, "results.txt")
SHIM_SOURCE = os.path.join(BOGO, "shim.c")
CACHE = os.environ.get("GHOTI_TLS_BOGO_CACHE", os.path.join(ROOT, ".cache", "bogo"))
BUILD = os.path.join(ROOT, "build", "bogo")

# The runner: BoringSSL's commit, the SHA-256 of GitHub's archive of it, and
# the Go image its go.mod asks for, by digest. tools/fetch.sh carries the same
# three; --anchors holds them equal.
COMMIT = "28b35f3b3e55ea27a855a513bfe68bace2d56d66"
ARCHIVE_PIN = "de7ee70acb96e5fb2c6beacdfcf94ad0ee285614f6a3e1b03084c598216a56a8"
GO_IMAGE = ("docker.io/library/golang:1.27.4-trixie"
            "@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee")

MAX_WORKERS = 4         # the runner's own concurrency, at most
# The most a container lives, enforced inside it (lifetime.py): far past a
# whole run of the runner, so it ends only a container nothing else will.
LIFETIME = 4 * 3600
PASS_FLOOR = 954          # tests that must pass; --anchors holds it equal to results.txt's count
RESULT_WORDS = ("PASS", "FAIL", "UNIMPLEMENTED")
UNKNOWN_FLAG = "a flag this shim does not know"


# ----------------------------------------------------------------------------- the pins

def read_results(path=RESULTS):
    """({test: result}, {test: failure signature}) from results.txt, and the problems with its form."""
    results, sigs, problems = {}, {}, []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if parts[0] == "FAIL" and len(parts) == 3 and parts[2].strip():
                sigs[parts[1]] = parts[2]
            elif len(parts) != 2 or parts[0] not in ("PASS", "UNIMPLEMENTED"):
                problems.append("results.txt:%d: not `PASS|UNIMPLEMENTED<TAB><test>` or "
                                "`FAIL<TAB><test><TAB><signature>`" % n)
                continue
            if parts[1] in results:
                problems.append("results.txt:%d: %s is pinned twice" % (n, parts[1]))
            results[parts[1]] = parts[0]
    names = [l.split("\t")[1] for l in open(path) if l.strip() and not l.startswith("#") and "\t" in l]
    if names != sorted(names):
        problems.append("results.txt is not sorted by test name")
    return results, sigs, problems


# ------------------------------------------------------------------- failure signatures

def shim_lines(err):
    """The lines the shim wrote to stderr, as the runner's error quotes them."""
    m = re.search(r"\tstderr:\n((?:\t\t.*\n)*)", err)
    return [l.strip() for l in m.group(1).splitlines() if l.strip()] if m else []


def shim_error(err):
    """The shim's own `gtls:` line in a failure, or None (it crashed, did not start, or said nothing)."""
    for l in shim_lines(err):
        if l.startswith("gtls: "):
            return l
    return None


def shim_spoke(err):
    """
    Whether a failure is the shim's own verdict, which is what a plant must
    show: its `gtls:` error line, or an unexpected success, where the shim
    ran the handshake to the end and accepted what the planted defect let
    through (a removed check says nothing; it only stops refusing).
    """
    return shim_error(err) is not None or err.split("\n", 1)[0].strip().startswith("unexpected success")


def normalize(text):
    """What may differ between two runs of the same failure: the runner's temporary file names."""
    text = re.sub(r"/tmp/\S+", "<file>", text or "")
    return re.sub(r"\s+", " ", text).strip()


def signature(err):
    """
    A failure, reduced to what must stay the same from run to run: how the
    test failed (an unexpected success, a crash, the wrong error, a failure
    where success was expected) and the shim's own line, which names the
    library's result and the alerts sent and received (without the step it
    was at, which is timing), and its exit status. The runner's side of the story (its own read error) is left out where
    the shim has spoken, because which error the runner meets first, a
    reset or the alert, depends on timing; where the shim said nothing, it
    is all there is.
    """
    first = err.split("\n", 1)[0].strip()
    if first.startswith("unexpected success"):
        return "unexpected success"
    if first.startswith("test failure"):
        return "test failure"
    if first.startswith("unexpected error output"):
        return "stderr on success: " + normalize(" / ".join(err.splitlines()[1:3]))
    child = re.search(r'\tchild: "([^"]*)"', err)
    child = child.group(1) if child else "?"
    if child.startswith("signal"):
        return "crash: " + child
    kind = "failure" if first.startswith("unexpected failure") else "wrong error"
    line = shim_error(err)
    if line is not None:
        # Where the library failed, the result and the alerts are the failure;
        # the step the shim was at when it saw it (the handshake, a shutdown,
        # a read) depends on how far it had got when the peer's alert arrived,
        # which is timing, so it is left out.
        line = re.sub(r"^gtls: .*? (result=\S+ sent=\S+ received=\S+)$", r"gtls: \1", normalize(line))
        return "%s: %s; %s" % (kind, line, child)
    local = re.search(r'\tlocal: "([^"]*)"\n\tchild', err)
    local = local.group(1) if local else ""
    if "timeout" in local:
        return "%s: timeout; %s" % (kind, child)
    return "%s: the shim said nothing; runner: %s; %s" % (kind, normalize(local), child)


def read_reasons(path=REASONS):
    """{"map": {canonical: reason}, "fail": [(glob, reason)], "unimplemented": [(flag, reason)]}."""
    out = {"map": {}, "fail": [], "unimplemented": []}
    problems = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3 or parts[0] not in out or not parts[1] or not parts[2].strip():
                problems.append("reasons.txt:%d: not `map|fail|unimplemented<TAB><what><TAB><reason>`" % n)
                continue
            kind, what, why = parts
            if kind == "map":
                if what in out["map"]:
                    problems.append("reasons.txt:%d: the error %s has two reasons" % (n, what))
                out["map"][what] = why
            else:
                if (what, why) in out[kind]:
                    problems.append("reasons.txt:%d: a line given twice" % n)
                out[kind].append((what, why))
    return out, problems


def read_config(path=CONFIG):
    with open(path) as f:
        config = json.load(f)
    problems = []
    allowed = {"DisabledTests", "ErrorMap", "HalfRTTTickets"}
    for k in config:
        if k not in allowed:
            problems.append("config.json has %s, which this gate does not expect" % k)
    for glob, why in sorted(config.get("DisabledTests", {}).items()):
        if not isinstance(why, str) or not why.strip():
            problems.append("config.json disables %s without a reason" % glob)
    for canon, subs in sorted(config.get("ErrorMap", {}).items()):
        if not isinstance(subs, list) or not subs or not all(isinstance(s, str) and s for s in subs):
            problems.append("config.json maps %s to %r: a list of strings the shim prints, never empty, "
                            "because an empty list matches any failure" % (canon, subs))
    return config, problems


def fail_reason(name, reasons):
    for glob, why in reasons["fail"]:
        if fnmatch.fnmatchcase(name, glob):
            return why
    return None


A1 = "appendix A.1"


def pins_problems(results, sigs, reasons, config):
    """What must hold among the pins, without running anything."""
    problems = []
    fails = [t for t, r in results.items() if r == "FAIL"]
    for t in sorted(fails):
        if t not in sigs:
            problems.append("%s is pinned as FAIL with no signature" % t)
        why = fail_reason(t, reasons) or ""
        if A1 in why and not re.search(r"sent=(?!none)\w+", sigs.get(t, "")):
            problems.append("%s fails for the plaintext alert of %s, and its signature names no alert sent: "
                            "the alert itself is what must be pinned" % (t, A1))
    for t in sorted(fails):
        if fail_reason(t, reasons) is None:
            problems.append("%s is pinned as FAIL with no `fail` line in reasons.txt to say why" % t)
    for glob, _ in reasons["fail"]:
        if not any(fnmatch.fnmatchcase(t, glob) for t in fails):
            problems.append("reasons.txt explains failures of %s, and no pinned failure matches it" % glob)
    for glob, _ in reasons["fail"]:
        passing = [t for t, r in results.items() if r == "PASS" and fnmatch.fnmatchcase(t, glob)]
        if passing:
            problems.append("reasons.txt's failure glob %s also matches %s, which is pinned as PASS: "
                            "a glob must say why exactly the tests it names fail" % (glob, passing[0]))
    emap = config.get("ErrorMap", {})
    for canon in sorted(set(emap) - set(reasons["map"])):
        problems.append("config.json maps %s with no `map` line in reasons.txt" % canon)
    for canon in sorted(set(reasons["map"]) - set(emap)):
        problems.append("reasons.txt explains the mapping of %s, which config.json does not map" % canon)
    for glob in sorted(config.get("DisabledTests", {})):
        hit = [t for t in results if fnmatch.fnmatchcase(t, glob)]
        if hit:
            problems.append("config.json disables %s, and results.txt pins %s, which it matches" % (glob, hit[0]))
    count = sum(1 for r in results.values() if r == "PASS")
    if count != PASS_FLOOR:
        problems.append("PASS_FLOOR is %d and results.txt pins %d passes: the two must be equal"
                        % (PASS_FLOOR, count))
    return problems


def shim_reasons_problems(reasons):
    """Every `unimplemented` reason must be one the shim gives: a WHY_ definition or a literal in shim.c."""
    with open(SHIM_SOURCE) as f:
        text = f.read()
    literals = set(re.findall(r'"((?:[^"\\]|\\.)*)"', text))
    problems = []
    for flag, why in reasons["unimplemented"]:
        if why not in literals:
            problems.append("reasons.txt gives %s as the reason for %s, and the shim never says it" % (why, flag))
    if any(why == UNKNOWN_FLAG for _, why in reasons["unimplemented"]):
        problems.append("reasons.txt lists %r as a reason: a flag the shim does not know is a gap in the shim, "
                        "to be implemented or declared, never a reason" % UNKNOWN_FLAG)
    return problems


def fetch_pins_problems():
    """The runner pins here and in tools/fetch.sh must be the same three."""
    with open(os.path.join(ROOT, "tools", "fetch.sh")) as f:
        text = f.read()
    problems = []
    for var, mine in (("BOGO_COMMIT", COMMIT), ("BOGO_PIN", ARCHIVE_PIN), ("BOGO_GO_IMAGE", GO_IMAGE)):
        m = re.search(r"^%s=(\S+)$" % var, text, re.M)
        if m is None or m.group(1) != mine:
            problems.append("tools/fetch.sh's %s is %s; this gate pins %s"
                            % (var, m.group(1) if m else "missing", mine))
    return problems


# ------------------------------------------------------------------------------ running

ENGINE_KIND = os.path.basename(ENGINE).split("-")[0]


def engine_problem():
    """None when the runner can be run, else what is missing."""
    if ENGINE_KIND not in ("podman", "docker"):
        return ("the container engine %s is neither podman nor docker, the two this gate knows how to run "
                "as the calling user" % ENGINE)
    if shutil.which(ENGINE) is None:
        return "no container engine (%s)" % ENGINE
    # The cache must be the tree tools/fetch.sh fetched, file for file.
    r = subprocess.run(["bash", os.path.join(ROOT, "tools", "fetch.sh"), "--bogo", "--offline"],
                       capture_output=True, text=True, env=dict(os.environ, GHOTI_TLS_BOGO_CACHE=CACHE))
    if r.returncode != 0:
        return (r.stderr or r.stdout).strip()
    r = subprocess.run([ENGINE, "image", "inspect", GO_IMAGE], capture_output=True)
    if r.returncode != 0:
        return "the Go image %s is not present (%s pull it)" % (GO_IMAGE, ENGINE)
    return None


def podman(mounts, workdir, env, argv):
    """A command in the Go image, with the network off, as the calling user."""
    as_user = (["--userns=keep-id"] if ENGINE_KIND == "podman"
               else ["--user", "%d:%d" % (os.getuid(), os.getgid())])
    opts = ["--network", "none"] + as_user + ["--security-opt", "label=disable", "-w", workdir]
    for path, mode in mounts:
        opts += ["-v", "%s:%s:%s" % (path, path, mode)]
    for k, v in env.items():
        opts += ["-e", "%s=%s" % (k, v)]
    return lifetime.command(ENGINE, GO_IMAGE, argv, LIFETIME, opts)


def build_runner():
    """Compile the runner's test binary from the fetched source, offline. Returns why it failed, or None."""
    os.makedirs(BUILD, exist_ok=True)
    binary = os.path.join(BUILD, "runner.test")
    stamp = os.path.join(BUILD, "runner.stamp")
    want = "%s %s %s" % (COMMIT, ARCHIVE_PIN, GO_IMAGE)
    if os.path.exists(binary) and os.path.exists(stamp) and open(stamp).read().strip() == want:
        return None
    env = {"HOME": "/tmp", "GOFLAGS": "-mod=readonly", "GOPROXY": "off", "GOSUMDB": "off",
           "GOTOOLCHAIN": "local", "GOMODCACHE": os.path.join(CACHE, "gomod"),
           "GOCACHE": os.path.join(BUILD, "gocache")}
    r = subprocess.run(podman([(CACHE, "ro"), (BUILD, "rw")], os.path.join(CACHE, "src"), env,
                              ["go", "test", "-c", "-o", binary, "./ssl/test/runner/"]),
                       capture_output=True, text=True)
    if r.returncode != 0 or not os.path.exists(binary):
        return "the runner did not compile:\n%s" % (r.stderr[-1500:])
    with open(stamp, "w") as f:
        f.write(want + "\n")
    return None


def run_runner(shim, only=None, workers=MAX_WORKERS):
    """Run the runner against @p shim. Returns ({test: result}, {test: error}, [(flag, why)], why-not)."""
    out = tempfile.mkdtemp(prefix="run.", dir=BUILD)
    try:
        log = os.path.join(out, "unimplemented.log")
        js = os.path.join(out, "results.json")
        shim = os.path.abspath(shim)
        prefix = os.environ["PREFIX"]
        mounts = [(BUILD, "rw"), (os.path.dirname(shim), "ro"), (BOGO, "ro"), (os.path.abspath(prefix), "ro")]
        # -transcript-dir makes the runner pass each test's name to the shim
        # (as -write-settings), which the shim puts in each reason it logs.
        argv = ["./runner.test", "-shim-path", shim, "-shim-config", CONFIG,
                "-num-workers", str(max(1, min(workers, MAX_WORKERS))),
                "-allow-unimplemented", "-pipe", "-json-output", js,
                "-transcript-dir", os.path.join(out, "transcripts")]
        if only:
            argv += ["-test", only]
        r = subprocess.run(podman(mounts, BUILD, {"GTLS_BOGO_LOG": log}, argv), capture_output=True, text=True)
        if not os.path.exists(js):
            return None, None, None, ("the runner wrote no results (rc %d):\n%s\n%s"
                                      % (r.returncode, r.stdout[-1200:], r.stderr[-1200:]))
        with open(js) as f:
            doc = json.load(f)
        if doc.get("interrupted"):
            return None, None, None, "the runner was interrupted"
        results, errors = {}, {}
        word = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "UNIMPLEMENTED"}
        for name, t in doc.get("tests", {}).items():
            if t.get("actual") not in word:
                return None, None, None, "the runner reported %r for %s" % (t.get("actual"), name)
            results[name] = word[t["actual"]]
            if t["actual"] == "FAIL":
                errors[name] = t.get("error", "")
        unimpl = []
        if os.path.exists(log):
            with open(log) as f:
                for line in f:
                    parts = line.rstrip("\n").split("\t", 2)
                    unimpl.append(tuple(parts) if len(parts) == 3 else ("", line.rstrip("\n"), ""))
        return results, errors, unimpl, None
    finally:
        shutil.rmtree(out, ignore_errors=True)


def unimplemented_problems(unimpl, reasons, results):
    """
    Every test the runner calls unimplemented has exactly one reason from the
    shim, logged under its name, and no other test has one; and every reason
    is a reasons.txt line for that flag.
    """
    problems = []
    by_test = collections.defaultdict(list)
    for test, flag, why in unimpl:
        by_test[test].append((flag, why))
    if "" in by_test:
        problems.append("the shim logged %d reasons with no test name (was -transcript-dir dropped?)"
                        % len(by_test[""]))
    for t in sorted(t for t, r in results.items() if r == "UNIMPLEMENTED"):
        n = len(by_test.get(t, []))
        if n != 1:
            problems.append("%s is unimplemented with %d reasons logged; it must have exactly one" % (t, n))
    for t in sorted(t for t in by_test if t and results.get(t) != "UNIMPLEMENTED"):
        problems.append("the shim logged a reason for %s, which the runner reports as %s"
                        % (t, results.get(t, "not run")))
    seen = collections.Counter((flag, why) for _, flag, why in unimpl)
    for (flag, why), n in sorted(seen.items()):
        if why == UNKNOWN_FLAG:
            problems.append("the shim does not know the flag %s (%d tests): implement it or declare it" % (flag, n))
            continue
        if not any(fnmatch.fnmatchcase(flag, g) and why == w for g, w in reasons["unimplemented"]):
            problems.append("the shim refused %s (%d tests) with %r, which reasons.txt does not list for it"
                            % (flag, n, why))
    return problems


def first_lines(text, n=6):
    lines = [l for l in text.splitlines() if l.strip()]
    return " / ".join(l.strip() for l in lines[:n])[:400]


# The runner's text for each alert it reads (its alert.go), by the alert's name.
ALERT_TEXT = {
    "close notify": "close_notify", "unexpected message": "unexpected_message",
    "bad record MAC": "bad_record_mac", "record overflow": "record_overflow",
    "handshake failure": "handshake_failure", "bad certificate": "bad_certificate",
    "unsupported certificate": "unsupported_certificate", "revoked certificate": "certificate_revoked",
    "expired certificate": "certificate_expired", "unknown certificate": "certificate_unknown",
    "illegal parameter": "illegal_parameter", "unknown certificate authority": "unknown_ca",
    "access denied": "access_denied", "error decoding message": "decode_error",
    "error decrypting message": "decrypt_error", "protocol version not supported": "protocol_version",
    "insufficient security level": "insufficient_security", "internal error": "internal_error",
    "inappropriate fallback": "inappropriate_fallback", "user canceled": "user_canceled",
    "no renegotiation": "no_renegotiation", "missing extension": "missing_extension",
    "unsupported extension": "unsupported_extension", "unrecognized name": "unrecognized_name",
    "unknown PSK identity": "unknown_psk_identity", "certificate required": "certificate_required",
    "no application protocol": "no_application_protocol",
}


def wanted_alerts(err):
    """The shim lines the runner would have accepted for this failure, from its error text: the
    ErrorMap entries its expected error maps to, or, when it wanted to read an alert itself
    (`local: "remote error: <text>"`), that alert as the shim would name it sent."""
    m = re.search(r"mapped to one of:\n((?:\t\t.*\n)*)", err)
    if m:
        return [l.strip() for l in m.group(1).splitlines() if l.strip()]
    m = re.search(r'\nwant:\n\tlocal: "remote error: ([^"]*)"', err)
    if m and m.group(1) in ALERT_TEXT:
        return ["sent=" + ALERT_TEXT[m.group(1)]]
    return []


def compare(results, errors, pinned, pinned_sigs, reasons, scope=None):
    """The tests whose result, or failure signature, is not the pinned one, as lines naming each."""
    diffs = []
    names = set(results) | (set(pinned) if scope is None else set())
    for t in sorted(names):
        have, want = results.get(t), pinned.get(t)
        if have == want == "FAIL":
            sig = signature(errors.get(t, ""))
            if sig != pinned_sigs.get(t):
                diffs.append("%s: still FAIL, but differently: pinned %r, now %r" % (t, pinned_sigs.get(t), sig))
            why = fail_reason(t, reasons) or ""
            alerts = re.findall(r"sent=\w+", sig)
            accepted = wanted_alerts(errors.get(t, ""))
            if A1 in why and "the runner wants" not in why and not any(
                    a in w for a in alerts for w in accepted):
                diffs.append("%s: fails for the plaintext alert of %s, and the alert it sent (%s) is not the one "
                             "the runner expects (%s)" % (t, A1, ", ".join(alerts) or "none",
                                                          " or ".join(accepted) or "none named"))
            continue
        if have == want:
            continue
        if want is None:
            diffs.append("%s: %s, and results.txt does not pin it (a new test?)" % (t, have))
        elif have is None:
            diffs.append("%s: pinned as %s, and the runner did not run it" % (t, want))
        else:
            line = "%s: pinned as %s, now %s" % (t, want, have)
            if have == "FAIL":
                line += ": " + first_lines(errors.get(t, ""))
            diffs.append(line)
    return diffs


# ------------------------------------------------------------------------------- plants

# name: (an interop.py plant whose edit is made here too, or (file, old, new) of its own;
#        the runner tests that must pass unplanted, as pinned, and fail planted).
PLANTS = {
    # The record nonce no longer carries the sequence number, so every TLS 1.3
    # record after the first under a key is sealed wrong.
    "record-nonce": ("record-nonce", ["KeyUpdate-ToClient", "KeyUpdate-ToServer"]),
    # The server's TLS 1.2 downgrade sentinel (RFC 8446 section 4.1.3) is not written.
    "server-downgrade-sentinel": ("tls12-server-sentinel-written",
                                  ["Downgrade-TLS12-Server-TLS"]),
    # The client stops checking for the TLS 1.2 sentinel.
    "client-downgrade-sentinel": (
        ("src/client/client.c",
         "(sentinel == 2 && (c->context->versions & GTLS_VERSION_TLS13) != 0)",
         "(0)"),
        ["Downgrade-TLS12-Client-TLS"]),
    # The extended master secret's label (RFC 7627 section 4).
    "ems-label": (
        ("src/schedule/schedule12.c",
         'static const char kExtendedMaster[] = "extended master secret";',
         'static const char kExtendedMaster[] = "extended master secreu";'),
        ["ExtendedMasterSecret-TLS12-Client", "ExtendedMasterSecret-TLS12-Server"]),
    # TLS 1.2's server Finished label (RFC 5246 section 7.4.9).
    "tls12-finished-label": (
        ("src/schedule/schedule12.c",
         'static const char kServerFinished[] = "server finished";',
         'static const char kServerFinished[] = "server finishee";'),
        ["ExtendedMasterSecret-TLS12-Client", "ExtendedMasterSecret-TLS12-Server"]),
    # TLS 1.3's finished key label (RFC 8446 section 4.4.4).
    "tls13-finished-label": (
        ("src/schedule/schedule.c",
         'gtls_hkdf_expand_label(hash, base_key, hlen, "finished", NULL, 0,',
         'gtls_hkdf_expand_label(hash, base_key, hlen, "finishee", NULL, 0,'),
        ["KeyUpdate-ToClient", "KeyUpdate-ToServer"]),
    # Client authentication. The client CertificateVerify's context string (RFC 8446 section 4.4.3), which
    # both roles use: the runner's server refuses what the shim signs, and the shim's server what the
    # runner signs.
    "client-cv-label": ("client-cv-label", ["TLS13-Client-ClientAuth-RSA", "TLS13-Server-ClientAuth-RSA"]),
    # A TLS 1.2 client CertificateVerify over a transcript one byte short (RFC 5246 section 7.4.8).
    "tls12-client-cv-transcript": ("tls12-client-cv-transcript",
                                   ["TLS12-Client-ClientAuth-RSA", "TLS12-Client-ClientAuth-ECDSA"]),
    # A server that takes a client chain its checks refused (here, a leaf whose keyUsage does not allow
    # signing).
    "server-takes-refused-chain": ("server-takes-refused-chain",
                                   ["ECDSAKeyUsage-Server-TLS12", "ECDSAKeyUsage-Server-TLS13"]),
    # A required certificate that is missing refused with handshake_failure, not certificate_required
    # (RFC 8446 section 4.4.2.4).
    "require-alert": ("require-alert", ["RequireAnyClientCertificate-TLS13"]),
    # OCSP stapling. A TLS 1.2 CertificateStatus with bytes after its response taken (RFC 6066 section 8).
    "certificate-status-trailing": (
        ("src/msg/msg.c",
         "    result = gtls_reader_bytes(&r, n, &p);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_reader_end(&r);",
         "    result = gtls_reader_bytes(&r, n, &p);\n  }\n  if (0) {\n    result = gtls_reader_end(&r);"),
        ["TrailingMessageData-CertificateStatus-TLS"]),
    # An empty OCSPResponse in a TLS 1.2 CertificateStatus taken (its length is <1..2^24-1>).
    "certificate-status-empty": (
        ("src/msg/msg.c", "  if (result == GTLS_OK && n == 0) {", "  if (0) {"),
        ["RejectEmptyOCSPResponse-TLS-TLS12"]),
    # A TLS 1.2 client that reads whatever follows the Certificate as the CertificateStatus it may send,
    # whatever its type.
    "certificate-status-any-type": (
        ("src/client/client.c",
         "      if (type == GTLS_HS_CERTIFICATE_STATUS && c->status_echoed && !c->status_seen) {",
         "      if (c->status_echoed && !c->status_seen) {"),
        ["WrongMessageType-CertificateStatus-TLS"]),
    # A TLS 1.2 client that takes a ServerHello's status_request with a body (it must be empty).
    "sh-status-request-body": (
        ("src/client/client.c",
         "    result = gtls_msg_parse_sh_status_request(sh->status_request, sh->status_request_len);",
         "    result = GTLS_OK;"),
        ["ExtensionTrailingData-StatusRequest-Client-TLS-TLS12"]),
    # A TLS 1.2 server that acknowledges status_request with nothing to staple, so the client waits for a
    # CertificateStatus that never comes (RFC 6066 section 8).
    "status-ack-without-staple": (
        ("src/server/server.c", "  sp.ack_status_request = staples->der[0] != NULL;", "  sp.ack_status_request = 1;"),
        ["ServerOCSPCallback-Decline-TLS12-TLS-Sync", "ServerOCSPCallback-Decline-TLS12-TLS-Async"]),
}


def plant_edit(name):
    src = PLANTS[name][0]
    if isinstance(src, tuple):
        return src
    rel, old, new, _ = base.PLANTS[src]
    return rel, old, new


def plant_problems(results):
    problems = []
    for n, (src, must) in sorted(PLANTS.items()):
        if not isinstance(src, tuple) and src not in base.PLANTS:
            problems.append("the plant %s names %s, which interop.py no longer has" % (n, src))
            continue
        rel, old, _ = plant_edit(n)
        with open(os.path.join(ROOT, rel)) as f:
            count = f.read().count(old)
        if count != 1:
            problems.append("plant %s: its text occurs %d times in %s (stale plant)" % (n, count, rel))
        if not must:
            problems.append("plant %s names no runner test" % n)
        for m in must:
            if results.get(m) != "PASS":
                problems.append("plant %s names %s, which results.txt pins as %s, not PASS"
                                % (n, m, results.get(m, "nothing")))
    try:
        with open(os.path.join(ROOT, "Makefile")) as f:
            text = f.read()
        rule = text[text.index("\nbogo-plants:"):]
        rule = rule[:rule.index("\n\n")]
        named = set(re.findall(r"[\w-]+", rule))
        for n in PLANTS:
            if n not in named:
                problems.append("the plant %s is not run by `make bogo-plants`" % n)
    except (OSError, ValueError):
        problems.append("could not read the bogo-plants rule from the Makefile")
    return problems


def plant_run(name, pinned, args):
    if name not in PLANTS:
        print("unknown plant %r; the plants are: %s" % (name, ", ".join(sorted(PLANTS))))
        return 2
    rel, old, new = plant_edit(name)
    must = PLANTS[name][1]
    target = os.path.relpath(os.path.abspath(args.shim), ROOT)
    scratch, planted, why = base.build_planted(name, rel, old, new, target=target)
    try:
        if why:
            print(why)
            return 1
        only = ";".join(must)
        good, gerr, _, why = run_runner(args.shim, only, args.j)
        if why is None:
            bad, berr, _, why = run_runner(planted, only, args.j)
        if why is not None:
            print("plant %s: %s" % (name, why))
            return 1
        status = 0
        for t in must:
            if good.get(t) != pinned.get(t):
                print("plant %s: %s is %s BEFORE the plant, not as pinned (%s), so nothing was measured"
                      % (name, t, good.get(t), pinned.get(t)))
                status = 1
            elif bad.get(t) != "FAIL":
                print("plant %s: %s is still %s with the defect planted" % (name, t, bad.get(t)))
                status = 1
            elif not shim_spoke(berr.get(t, "")):
                print("plant %s: %s fails with the defect planted, but neither with the shim's own error line "
                      "nor as a handshake the shim completed and should have refused (a crash, a shim that "
                      "did not start, or one that said nothing), so the defect was not what was caught: %s"
                      % (name, t, signature(berr.get(t, ""))))
                status = 1
            else:
                print("plant %s: %s passes, and fails with the defect planted (%s)"
                      % (name, t, signature(berr.get(t, ""))))
        return status
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# --------------------------------------------------------------------------------- main

def discover(results, errors, unimpl, path):
    with open(path, "w") as f:
        f.write("# What tools/oracle/bogo_gate.py --discover wrote: one line per runner test.\n")
        for t in sorted(results):
            if results[t] == "FAIL":
                f.write("FAIL\t%s\t%s\n" % (t, signature(errors.get(t, ""))))
            else:
                f.write("%s\t%s\n" % (results[t], t))
    with open(path + ".errors.json", "w") as f:
        json.dump({"errors": errors, "unimplemented": unimpl}, f, indent=1, sort_keys=True)
    counts = collections.Counter(results.values())
    print("%d tests: %s" % (len(results), ", ".join("%d %s" % (counts[w], w) for w in RESULT_WORDS)))
    groups = collections.defaultdict(list)
    for t, e in errors.items():
        m = re.search(r"stderr:\n\t\t(.*)", e)
        key = "%s | %s" % (e.split("\n")[0], re.sub(r"\d+", "N", m.group(1))[:110] if m else "")
        groups[key].append(t)
    for key, ts in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print("%5d  %s  e.g. %s" % (len(ts), key, ", ".join(sorted(ts)[:3])))
    for (flag, why), n in collections.Counter((f, w) for _, f, w in unimpl).most_common():
        print("%5d  unimplemented  %s: %s" % (n, flag, why))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shim", help="the built shim; `make check-bogo` passes the Makefile's BOGO_SHIM")
    ap.add_argument("--only")
    ap.add_argument("-j", type=int, default=MAX_WORKERS)
    ap.add_argument("--discover")
    ap.add_argument("--plant")
    ap.add_argument("--anchors", action="store_true")
    args = ap.parse_args()

    results, sigs, problems = read_results()
    reasons, more = read_reasons()
    problems += more
    config, more = read_config()
    problems += more
    problems += pins_problems(results, sigs, reasons, config)
    problems += shim_reasons_problems(reasons)
    problems += fetch_pins_problems()
    problems += plant_problems(results)
    if args.anchors:
        for p in problems:
            print("bogo: %s" % p, file=sys.stderr)
        if not problems:
            counts = collections.Counter(results.values())
            print("bogo: %d runner tests pinned (%s), each failure with its reason, the floor as pinned; "
                  "%d plants, each applying exactly once"
                  % (len(results), ", ".join("%d %s" % (counts[w], w.lower()) for w in RESULT_WORDS), len(PLANTS)))
        return 1 if problems else 0
    if problems and not args.discover:
        for p in problems:
            print("bogo: %s" % p, file=sys.stderr)
        return 2
    if not args.shim:
        print("bogo: no --shim given; run the gate through `make check-bogo`", file=sys.stderr)
        return 2
    if not os.path.exists(args.shim):
        print("bogo: %s was not built (make %s)" % (args.shim, os.path.relpath(os.path.abspath(args.shim), ROOT)),
              file=sys.stderr)
        return 2
    if not os.environ.get("PREFIX"):
        print("### bogo: PREFIX is not set ###\nThe shim links the library and its dependencies from PREFIX, "
              "so it cannot run without it: `make check-bogo PREFIX=...`.", file=sys.stderr)
        print("The bogo gate was NOT run: that is not a pass.", file=sys.stderr)
        return 1
    why = engine_problem() or build_runner()
    if why:
        print("### bogo: the reference is not reachable ###\n%s" % why, file=sys.stderr)
        print("The bogo gate was NOT run: that is not a pass.", file=sys.stderr)
        return 1
    print("reference: BoringSSL's runner at %s in %s (%s)" % (COMMIT, GO_IMAGE, ENGINE), flush=True)
    if args.plant:
        return plant_run(args.plant, results, args)

    have, errors, unimpl, why = run_runner(args.shim, args.only if not args.discover else None, args.j)
    if why:
        print("### bogo: %s ###" % why, file=sys.stderr)
        print("The bogo gate did not finish: that is not a pass.", file=sys.stderr)
        return 1
    if args.discover:
        discover(have, errors, unimpl, args.discover)
        return 0

    failures = compare(have, errors, results, sigs, reasons, scope="only" if args.only else None)
    failures += unimplemented_problems(unimpl, reasons, have)
    counts = collections.Counter(have.values())
    print("runner tests: %d run: %s" % (len(have), ", ".join("%d %s" % (counts[w], w.lower()) for w in RESULT_WORDS)))
    if args.only:
        print("NOTE: --only ran a subset, so the floor was NOT applied: this is not a pass of the gate.")
    elif counts["PASS"] < PASS_FLOOR:
        failures.append("%d tests passed: the floor is %d" % (counts["PASS"], PASS_FLOOR))
    if failures:
        print("\n### bogo: %d difference(s) from the pins ###" % len(failures))
        for f in failures:
            print("  " + f)
        return 1
    print("\nbogo: every test's result is the pinned one")
    return 0


if __name__ == "__main__":
    sys.exit(main())
