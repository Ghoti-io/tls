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
"""Whether the pinned oracles speak status_request_v2 (RFC 6961), in either role.

    probe-status-request-v2.py

The pinned OpenSSL (the image interop.py runs) and GnuTLS (interop_gnutls.py's)
are run against a socket of this script's on loopback, with nothing of this
library in the way:

  as clients, each asked for OCSP stapling (s_client -status, gnutls-cli
  --ocsp), its ClientHello is read and its extensions listed: status_request
  (5) must be there, the control that stapling was asked for at all, and
  status_request_v2 (17) is reported;

  as servers, each holding a staple for its leaf (tests/data/revocation-oracle's
  server-good), it is sent three TLS 1.2 ClientHellos, offering status_request
  alone, status_request_v2 alone, and both, and its ServerHello's extensions and
  whether a CertificateStatus follows are reported. The first is the control:
  the server must acknowledge status_request and staple.

Prints one line per run and ends "speaks status_request_v2: no" for each peer
when neither role ever sent or acknowledged extension 17 and every control
held; exits 1 when a control failed or either peer spoke it.
"""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import interop as base  # noqa: E402
import interop_gnutls as gn  # noqa: E402
import lifetime  # noqa: E402

STATUS_REQUEST = 5
STATUS_REQUEST_V2 = 17


def ext(t, body):
    return struct.pack(">HH", t, len(body)) + body


def client_hello(offer):
    """A TLS 1.2 ClientHello offering the ECDSA and RSA AES-128-GCM suites and the extensions in @p offer."""
    name = base.REV_NAME.encode()
    exts = ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
    exts += ext(10, struct.pack(">HHH", 4, 0x0017, 0x001d))
    exts += ext(11, b"\x01\x00")
    exts += ext(13, struct.pack(">HHHHH", 8, 0x0403, 0x0804, 0x0401, 0x0503))
    exts += ext(23, b"")
    exts += ext(0xff01, b"\x00")
    if STATUS_REQUEST in offer:
        exts += ext(STATUS_REQUEST, b"\x01\x00\x00\x00\x00")   # ocsp, no responder ids, no extensions
    if STATUS_REQUEST_V2 in offer:
        item = b"\x02" + struct.pack(">H", 4) + b"\x00\x00\x00\x00"   # ocsp_multi, the same empty request
        exts += ext(STATUS_REQUEST_V2, struct.pack(">H", len(item)) + item)
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack(">HHH", 4, 0xc02b, 0xc02f) + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def read_handshake(sock, until, seconds=15):
    """The handshake messages read from @p sock, as (type, body), up to one of type @p until, an alert,
    or the end; plaintext records only, which is all a TLS 1.2 server's first flight is."""
    sock.settimeout(seconds)
    data = b""
    msgs = []
    hs = b""
    while True:
        while len(data) >= 5 and len(data) >= 5 + struct.unpack(">H", data[3:5])[0]:
            n = struct.unpack(">H", data[3:5])[0]
            ct, frag, data = data[0], data[5:5 + n], data[5 + n:]
            if ct == 21:
                msgs.append(("alert", frag))
                return msgs
            if ct != 22:
                return msgs
            hs += frag
            while len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                m = int.from_bytes(hs[1:4], "big")
                msgs.append((hs[0], hs[4:4 + m]))
                hs = hs[4 + m:]
                if msgs[-1][0] == until:
                    return msgs
        try:
            b = sock.recv(65536)
        except (socket.timeout, OSError):
            return msgs
        if not b:
            return msgs
        data += b


def hello_extensions(body, server):
    """The extension types of a ClientHello (or, with @p server, a ServerHello) body."""
    at = 2 + 32
    at += 1 + body[at]
    if server:
        at += 2 + 1
    else:
        at += 2 + struct.unpack(">H", body[at:at + 2])[0]
        at += 1 + body[at]
    if at + 2 > len(body):
        return []
    end = at + 2 + struct.unpack(">H", body[at:at + 2])[0]
    at += 2
    types = []
    while at + 4 <= end:
        t, n = struct.unpack(">HH", body[at:at + 4])
        types.append(t)
        at += 4 + n
    return types


def as_client(peer, image, cmd, port):
    """Run @p cmd (a client dialing @p port) and list its ClientHello's extensions."""
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", port))
    lsock.listen(1)
    lsock.settimeout(30)
    name = "gtls-probe-v2-%d" % os.getpid()
    proc = subprocess.Popen(lifetime.command(base.ENGINE, image, cmd, base.LIFETIME, ["--network", "host"], name),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        conn, _ = lsock.accept()
        with conn:
            msgs = read_handshake(conn, 1)
    finally:
        lsock.close()
        subprocess.run([base.ENGINE, "rm", "-f", name], capture_output=True)
        proc.wait()
    hello = [b for t, b in msgs if t == 1]
    if not hello:
        return None
    return hello_extensions(hello[0], False)


def as_server(image, cmd, port, offer):
    """Start @p cmd (a server on @p port), send it a ClientHello offering @p offer, and return its
    ServerHello's extension types and whether a CertificateStatus (22) came, or None."""
    name = "gtls-probe-v2-%d" % os.getpid()
    # -i: stdin stays open, as s_server ends when its input does
    proc = subprocess.Popen(lifetime.command(base.ENGINE, image, cmd, base.LIFETIME,
                                             ["-i", "--network", "host", "-v", "%s:/pki:ro,z" % PEMS], name),
                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not base.wait_listening(port, proc):
            return None
        with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
            s.sendall(client_hello(offer))
            msgs = read_handshake(s, 14)
    finally:
        subprocess.run([base.ENGINE, "rm", "-f", name], capture_output=True)
        proc.wait()
        base.wait_free(port)
    sh = [b for t, b in msgs if t == 2]
    if not sh:
        return None
    return hello_extensions(sh[0], True), any(t == 22 for t, _ in msgs)


PEMS = None


def main():
    global PEMS
    PEMS = tempfile.mkdtemp(prefix="gtls-probe-v2.")
    problems = []
    # The parser's own control: a hello of this script's offering both is read as offering both.
    mine = hello_extensions(client_hello([STATUS_REQUEST, STATUS_REQUEST_V2])[9:], False)
    if STATUS_REQUEST not in mine or STATUS_REQUEST_V2 not in mine:
        problems.append("the probe's parser did not find extensions 5 and 17 in its own hello: %s" % mine)
    try:
        base.make_rev_pems(PEMS)
        port = base.free_port()
        peers = [
            ("OpenSSL", base.IMAGE,
             ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-status", "-servername", base.REV_NAME],
             ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", "/pki/rev-server-good-chain.pem",
              "-key", "/pki/rev-server-good.key", "-status_file", "/pki/rev-server-good.ocsp", "-tls1_2"]),
            ("GnuTLS", gn.IMAGE,
             ["gnutls-cli", "--ocsp", "--insecure", "-p", str(port), "127.0.0.1"],
             ["gnutls-serv", "-p", str(port), "--x509certfile", "/pki/rev-server-good-chain.pem",
              "--x509keyfile", "/pki/rev-server-good.key", "--ocsp-response", "/pki/rev-server-good.ocsp",
              "--ignore-ocsp-response-errors", "--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.2"]),
        ]
        for peer, image, client, server in peers:
            spoke = False
            types = as_client(peer, image, client, port)
            base.wait_free(port)
            print("%s client, stapling asked for: ClientHello extensions %s" % (peer, types))
            if types is None or STATUS_REQUEST not in types:
                problems.append("%s client: no ClientHello with status_request (the control)" % peer)
            elif STATUS_REQUEST_V2 in types:
                spoke = True
            for offer in ([STATUS_REQUEST], [STATUS_REQUEST_V2], [STATUS_REQUEST, STATUS_REQUEST_V2]):
                r = as_server(image, server, port, offer)
                if r is None:
                    print("%s server, offered %s: no ServerHello" % (peer, offer))
                    problems.append("%s server: no ServerHello for %s" % (peer, offer))
                    continue
                types, stapled = r
                print("%s server, offered %s: ServerHello extensions %s, CertificateStatus %s"
                      % (peer, offer, types, "sent" if stapled else "not sent"))
                if offer == [STATUS_REQUEST] and (STATUS_REQUEST not in types or not stapled):
                    problems.append("%s server: did not staple for status_request (the control)" % peer)
                if STATUS_REQUEST_V2 in types or (offer == [STATUS_REQUEST_V2] and stapled):
                    spoke = True
            print("%s speaks status_request_v2: %s" % (peer, "yes" if spoke else "no"))
            if spoke:
                problems.append("%s speaks status_request_v2" % peer)
    finally:
        shutil.rmtree(PEMS, ignore_errors=True)
    for p in problems:
        print("probe: " + p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
