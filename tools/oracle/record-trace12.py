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
"""Record an OpenSSL TLS 1.2 handshake, byte for byte, as a known answer.

    record-trace12.py [c02b|c030|cca8 ...]

OpenSSL is not linked. `s_server` and `s_client` run in the container image
the interop gate uses (podman by default, or $GHOTI_CONTAINER_ENGINE), on the
host network, with `-tls1_2`, one cipher suite, `-keylogfile`, and the
credentials in tests/data/pki. The client dials a relay in this script, which
passes every byte on and keeps a copy of each direction. The client sends one
line of application data; `s_server -rev` answers it with one line; the client
then closes.

Each trace is written to tests/data/trace12/<suite>.trace:

    # comment lines: the OpenSSL version, the commands, the date
    suite <code point, hex>
    keylog CLIENT_RANDOM <client random> <master secret>
    c2s <every byte the client sent, hex>
    s2c <every byte the server sent, hex>
    app.c2s <the client's line, hex>
    app.s2c <the server's line, hex>

The traces are recorded once and committed; `make test` reads them and never
runs this script. They are behaviour only: no code of OpenSSL's is read or
used. The test (tests/unit/test_schedule12.cpp) parses the hellos for the
randoms, derives the key block from the keylog's master secret, opens every
encrypted record, seals each again and compares it with the recorded bytes,
and checks both Finished messages against the transcript.
"""

import argparse
import datetime
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

from interop import ENGINE, IMAGE, PIN, PKI, der_to_pem, free_port, wait_listening  # noqa: E402

OUT = os.path.join(ROOT, "tests", "data", "trace12")

# code point -> (OpenSSL cipher name, key kind, server name)
SUITES = {
    "c02b": ("ECDHE-ECDSA-AES128-GCM-SHA256", "p256", "www.example.com"),
    "c030": ("ECDHE-RSA-AES256-GCM-SHA384", "rsa", "rsa.example.com"),
    "cca8": ("ECDHE-RSA-CHACHA20-POLY1305", "rsa", "rsa.example.com"),
}
# The key exchange is X25519. P-256 is offered as well because an ECDSA
# certificate's curve must be one the client lists in supported_groups
# (RFC 8422 section 5.1), or s_server has no usable certificate for the
# ECDSA suite.
GROUPS = "X25519:P-256"
CLIENT_LINE = b"hello from the client\n"


class Relay:
    """Accepts one connection, dials the server, and keeps both directions."""

    def __init__(self, upstream):
        self.upstream = upstream
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.c2s = bytearray()
        self.s2c = bytearray()
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def pump(self, src, dst, keep):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                keep.extend(data)
                dst.sendall(data)
        except OSError as e:
            if self.error is None:
                self.error = "relay: %s" % e
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def run(self):
        self.listener.settimeout(60)
        try:
            client, _ = self.listener.accept()
        except OSError as e:
            self.error = "relay: nothing connected (%s)" % e
            return
        try:
            server = socket.create_connection(("127.0.0.1", self.upstream))
        except OSError as e:
            self.error = "relay: could not reach the server (%s)" % e
            client.close()
            self.listener.close()
            return
        a = threading.Thread(target=self.pump, args=(client, server, self.c2s))
        b = threading.Thread(target=self.pump, args=(server, client, self.s2c))
        a.start()
        b.start()
        a.join()
        b.join()
        client.close()
        server.close()
        self.listener.close()


def shell_quote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def record(code, pems, work):
    cipher, kind, name = SUITES[code]
    port = free_port()
    sname = "gtls-trace12-s-%d" % os.getpid()
    cname = "gtls-trace12-c-%d" % os.getpid()
    mounts = ["-v", "%s:/pki:ro,z" % pems, "-v", "%s:/work:z" % work]
    srv = ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port,
           "-cert", "/pki/%s-leaf.pem" % kind, "-key", "/pki/%s-key.pem" % kind,
           "-tls1_2", "-cipher", cipher, "-groups", GROUPS, "-no_ticket",
           "-naccept", "1", "-rev", "-keylogfile", "/work/server.keylog"]
    srv_out = os.path.join(work, "server.out")
    with open(srv_out, "w") as so:
        server = subprocess.Popen([ENGINE, "run", "--rm", "--name", sname, "--network", "host"]
                                  + mounts + [IMAGE] + srv, stdout=so, stderr=subprocess.STDOUT)
    try:
        if not wait_listening(port, server):
            raise RuntimeError("s_server did not start: " + open(srv_out).read())
        relay = Relay(port)
        cli = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % relay.port,
               "-tls1_2", "-cipher", cipher, "-groups", GROUPS, "-servername", name,
               "-CAfile", "/pki/%s-ca.pem" % kind, "-verify_return_error",
               "-keylogfile", "/work/client.keylog"]
        line = CLIENT_LINE.decode("ascii").rstrip("\n")
        script = "printf '%s\\n'; sleep 1.5" % line
        sh = "(%s) | %s" % (script, " ".join(shell_quote(x) for x in
                                              [ENGINE, "run", "-i", "--rm", "--name", cname,
                                               "--network", "host"] + mounts + [IMAGE] + cli))
        client = subprocess.run(["sh", "-c", sh], capture_output=True, text=True, timeout=60)
        relay.thread.join(timeout=20)
        if relay.thread.is_alive():
            raise RuntimeError("the relay was still passing bytes 20 s after the client ended; "
                               "the capture would be truncated")
        try:
            server.wait(timeout=20)
        except subprocess.TimeoutExpired:
            pass
    finally:
        subprocess.run([ENGINE, "rm", "-f", sname], capture_output=True)
        subprocess.run([ENGINE, "rm", "-f", cname], capture_output=True)
        if server.poll() is None:
            server.kill()
    if relay.error:
        raise RuntimeError(relay.error)
    if client.returncode != 0:
        raise RuntimeError("s_client failed: " + client.stdout + client.stderr)
    keylogs = []
    for side in ("client", "server"):
        with open(os.path.join(work, side + ".keylog")) as f:
            lines = [x.strip() for x in f if x.startswith("CLIENT_RANDOM ")]
        if len(lines) != 1:
            raise RuntimeError("%s keylog has %d CLIENT_RANDOM lines" % (side, len(lines)))
        keylogs.append(lines[0])
    if keylogs[0] != keylogs[1]:
        raise RuntimeError("the two keylogs disagree")
    # s_server -rev reverses the line it read, without its newline, and
    # sends the result with a newline.
    reply = CLIENT_LINE.rstrip(b"\n")[::-1] + b"\n"
    if reply.decode("ascii").rstrip("\n") not in client.stdout:
        raise RuntimeError("s_client never printed the reversed line: " + client.stdout[-500:])
    return {
        "keylog": keylogs[0],
        "c2s": bytes(relay.c2s),
        "s2c": bytes(relay.s2c),
        "app.c2s": CLIENT_LINE,
        "app.s2c": reply,
        "server": srv,
        "client": cli,
        "cipher": cipher,
        "kind": kind,
    }


def openssl_version():
    r = subprocess.run([ENGINE, "run", "--rm", IMAGE, "openssl", "version"],
                       capture_output=True, text=True)
    return r.stdout.strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("suites", nargs="*", default=sorted(SUITES))
    args = ap.parse_args()
    if shutil.which(ENGINE) is None:
        print("record-trace12: no container engine (%s)" % ENGINE, file=sys.stderr)
        return 1
    version = openssl_version()
    if not version.startswith(PIN + " "):
        print("record-trace12: %s has %r, wanted %s" % (IMAGE, version, PIN), file=sys.stderr)
        return 1
    os.makedirs(OUT, exist_ok=True)
    pems = tempfile.mkdtemp(prefix="gtls-trace12-pems.")
    try:
        for kind in ("p256", "rsa"):
            der_to_pem(os.path.join(PKI, kind + "-leaf.der"), "CERTIFICATE", os.path.join(pems, kind + "-leaf.pem"))
            der_to_pem(os.path.join(PKI, kind + "-ca.der"), "CERTIFICATE", os.path.join(pems, kind + "-ca.pem"))
            der_to_pem(os.path.join(PKI, kind + "-leaf.pkcs8"), "PRIVATE KEY", os.path.join(pems, kind + "-key.pem"))
        for code in args.suites:
            if code not in SUITES:
                print("record-trace12: unknown suite %s" % code, file=sys.stderr)
                return 1
            work = tempfile.mkdtemp(prefix="gtls-trace12-work.")
            try:
                t = record(code, pems, work)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            lines = [
                "# TLS 1.2 handshake recorded between OpenSSL's s_client and s_server,",
                "# suite 0x%s (%s), credentials tests/data/pki/%s-leaf, groups %s." % (
                    code.upper(), t["cipher"], t["kind"], GROUPS),
                "# OpenSSL: %s, in %s." % (version, IMAGE),
                "# Recorded %s by tools/oracle/record-trace12.py; do not edit." % (
                    datetime.date.today().isoformat()),
                "# server: %s" % " ".join(t["server"]),
                "# client: %s" % " ".join(t["client"]),
                "suite %s" % code,
                "keylog %s" % t["keylog"],
                "c2s %s" % t["c2s"].hex(),
                "s2c %s" % t["s2c"].hex(),
                "app.c2s %s" % t["app.c2s"].hex(),
                "app.s2c %s" % t["app.s2c"].hex(),
            ]
            path = os.path.join(OUT, code + ".trace")
            with open(path, "w") as f:
                f.write("\n".join(lines) + "\n")
            print("record-trace12: wrote %s (%d bytes client to server, %d server to client)" % (
                os.path.relpath(path, ROOT), len(t["c2s"]), len(t["s2c"])))
    finally:
        shutil.rmtree(pems, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
