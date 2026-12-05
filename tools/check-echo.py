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
"""The behavior of examples/echo.c that the oracle gates lean on, checked
without an oracle.

    check-echo.py ECHO

examples/echo.c is the peer every oracle gate drives, so what it does with
its options is part of what those gates measure. Checked here, each against
the built program on the loopback interface:

  - options that mean nothing for the role, or say two things about how many
    connections to serve, are refused with a usage error rather than ignored
    (--http on a client; --keep-serving with --connections);
  - --http answers a request at its first end, an empty line ended by CRLF or
    by a bare LF, whichever comes first, and answers the rest on its own;
  - --http answers a request whose end straddles the point at which its
    64 KiB buffer fills with no end in it;
  - --keep-serving goes on serving when accept() fails for a lack of
    descriptors, rather than exiting.
"""

import os
import resource
import socket
import ssl
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKI = os.path.join(ROOT, "tests", "data", "pki")
KIND = "p256"
NAME = "www.example.com"
REPLY = b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nok\n"
NOW = str(int(time.time()))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def listening(port, proc, seconds=10):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def server(echo, port, extra, preexec=None):
    return subprocess.Popen([echo, "server", "--time", NOW, "--chain", os.path.join(PKI, KIND + "-leaf.der"),
                             "--key", os.path.join(PKI, KIND + "-leaf.pkcs8"), "--name", NAME] + extra + [str(port)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=preexec)


def ask(port, request, answers):
    """Send `request` over TLS (Python's own) and read until `answers` replies have come back or the
    server stops sending; the replies seen."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with open(os.path.join(PKI, KIND + "-ca.der"), "rb") as f:
        ctx.load_verify_locations(cadata=f.read())
    got = b""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=NAME) as tls:
            tls.sendall(request)
            try:
                while got.count(REPLY) < answers:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                # Anything more the server would send comes now, or not at all.
                tls.settimeout(1.0)
                got += tls.recv(65536)
            except (socket.timeout, ssl.SSLError, OSError):
                pass
    return got.count(REPLY)


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def check_refusals(echo):
    problems = []
    for args in (["client", "--http", "127.0.0.1", "1"], ["server", "--keep-serving", "--connections", "2", "1"]):
        try:
            r = subprocess.run([echo] + args, capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            problems.append("`echo %s` was taken and ran, rather than being refused" % " ".join(args))
            continue
        if r.returncode != 2 or "usage" not in r.stderr:
            problems.append("`echo %s` was not refused with a usage error (exit %d)" % (" ".join(args), r.returncode))
    return problems


def check_http(echo, label, request, answers):
    """One connection to an --http server, which must answer `request` with `answers` replies."""
    port = free_port()
    # --keep-serving, so that the connection that finds it listening, and is refused, does not end it.
    srv = server(echo, port, ["--http", "--keep-serving"])
    try:
        if not listening(port, srv):
            return ["%s: the server did not start listening" % label]
        try:
            n = ask(port, request, answers)
        except (OSError, ssl.SSLError) as x:
            return ["%s: %s" % (label, x)]
        if n != answers:
            return ["%s: %d answer(s), wanted %d" % (label, n, answers)]
        return []
    finally:
        stop(srv)


def check_emfile(echo):
    """With no descriptor left for accept(), --keep-serving must stay up and keep trying."""
    for limit in range(4, 16):
        port = free_port()

        def cap(n=limit):
            resource.setrlimit(resource.RLIMIT_NOFILE, (n, n))
        srv = server(echo, port, ["--keep-serving"], cap)
        try:
            # The lowest limit the server can listen under is the one where accept() has no descriptor.
            deadline = time.time() + 5
            conn = None
            while time.time() < deadline and srv.poll() is None and conn is None:
                try:
                    conn = socket.create_connection(("127.0.0.1", port), timeout=1)
                except OSError:
                    time.sleep(0.05)
            if conn is None:
                continue
            time.sleep(1.0)
            alive = srv.poll() is None
            conn.close()
            if not alive:
                out = srv.stdout.read().decode("utf-8", "replace").strip()
                return ["--keep-serving exited (status %d) when accept() had no descriptor, under a limit of %d: %s"
                        % (srv.returncode, limit, out[-200:])]
            return []
        finally:
            stop(srv)
    return ["no descriptor limit from 4 to 15 let the server listen, so the accept() failure was not provoked"]


def main():
    if len(sys.argv) != 2 or not os.path.exists(sys.argv[1]):
        print("usage: check-echo.py ECHO (the built examples/echo)", file=sys.stderr)
        return 2
    echo = sys.argv[1]
    problems = check_refusals(echo)
    # A bare-LF end before a later CRLF one: two requests, so two answers.
    problems += check_http(echo, "two requests, the first ended by LF", b"GET / HTTP/1.0\n\nGET / HTTP/1.0\r\n\r\n", 2)
    # 65534 bytes, then CRLF: the buffer fills there with no end in it, and the end's second CRLF comes
    # after.
    problems += check_http(echo, "an end that straddles a full buffer", b"A" * 65534 + b"\r\n\r\n", 1)
    problems += check_emfile(echo)
    for p in problems:
        print("check-echo: %s" % p, file=sys.stderr)
    if not problems:
        print("check-echo: usage refusals, --http request ends, and --keep-serving past a failed accept()")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
