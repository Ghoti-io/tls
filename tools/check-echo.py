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
    (--http on a client; --keep-serving with --connections), and so are the
    client-authentication options that mean nothing as given: a server's mode
    or a post-handshake request on a client, a server's --ca without a mode to
    use it for (or a mode with no --ca), --pha without --post-handshake-auth,
    --pha-path without --pha or --http, and a mode that is not request or
    require;
  - a client's identity (--chain, --key) is sent to a server that requires
    one, and each side's result line names it: the client its identity's
    index, the server the certificate's hash;
  - --pha-path asks for a certificate after the handshake when, and only
    when, a request names the path, and answers that request after the
    client's certificate has come (a client offering post-handshake
    authentication through Python's ssl);
  - --http answers a request at its first end, an empty line ended by CRLF or
    by a bare LF, whichever comes first, and answers the rest on its own;
  - --http answers a request whose end straddles the point at which its
    64 KiB buffer fills with no end in it;
  - --keep-serving goes on serving when accept() fails for a lack of
    descriptors, rather than exiting;
  - the revocation options: --staple without a certificate before it or an
    issuer after it, twice for one certificate, a server's --crl, --ocsp,
    --revocation or --revocation-scope without a client to check,
    --staple-time without a --staple, the same --crl or --ocsp file twice,
    and a mode or scope that is neither of its words, are usage errors; a
    response the status store refuses, and a --staple, --crl or --ocsp file
    that cannot be read, end the program with the reason; an echo server
    stapling a good response to an echo client, in each version, shows on
    both sides' revocation lines; a client's --ocsp decides a good leaf and
    refuses a revoked one with certificate_revoked; a response set at a past
    --staple-time that has since gone stale is withheld; and a TLS 1.3
    client staples its own response to a server that requires a
    certificate, which decides the client's leaf from it.

    check-echo.py --plant NAME ECHO

builds a copy of the tree with a defect planted (PLANTS) and requires the
checks it names to fail against that build and pass against ECHO. Without
--plant, each plant's text is checked to occur exactly once.
"""

import base64
import calendar
import hashlib
import os
import resource
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKI = os.path.join(ROOT, "tests", "data", "pki")
REV = os.path.join(ROOT, "tests", "data", "revocation-oracle")
REV_NAME = "server.revocation.test"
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
    ident = ["--chain", os.path.join(PKI, KIND + "-leaf.der"), "--key", os.path.join(PKI, KIND + "-leaf.pkcs8")]
    srv = ["server"] + ident + ["--name", NAME]
    ca = ["--ca", os.path.join(PKI, "client-ca.der")]
    for args in (["client", "--http", "127.0.0.1", "1"], ["server", "--keep-serving", "--connections", "2", "1"],
                 ["client", "--client-auth", "require", "127.0.0.1", "1"],
                 ["client", "--post-handshake-auth", "--pha", "require", "127.0.0.1", "1"],
                 ["client", "--name", NAME, "127.0.0.1", "1"],
                 srv + ca + ["1"],
                 srv + ["--client-auth", "require", "1"],
                 srv + ca + ["--client-auth", "sometimes", "1"],
                 srv + ca + ["--client-auth", "require", "--pha", "require", "1"],
                 srv + ca + ["--post-handshake-auth", "--pha-path", "/secret", "--http", "1"],
                 srv + ca + ["--post-handshake-auth", "--pha", "require", "--pha-path", "/secret", "1"]):
        try:
            r = subprocess.run([echo] + args, capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            problems.append("`echo %s` was taken and ran, rather than being refused" % " ".join(args))
            continue
        if r.returncode != 2 or "usage" not in r.stderr:
            problems.append("`echo %s` was not refused with a usage error (exit %d)" % (" ".join(args), r.returncode))
    return problems


def ocsp_this_update(path):
    """A good response's thisUpdate, in seconds (the second of its GeneralizedTimes)."""
    with open(path, "rb") as f:
        der = f.read()
    times = []
    at = 0
    while len(times) < 3:
        at = der.index(b"\x18\x0f", at) + 2
        times.append(der[at:at + 15].decode())
        at += 15
    return calendar.timegm(time.strptime(times[1], "%Y%m%d%H%M%SZ"))


def echo_pair(echo, label, server_args, client_args, now=NOW):
    """One echo server (--keep-serving) and one echo client; (problems, client output, server output)."""
    port = free_port()
    srv = subprocess.Popen([echo, "server", "--keep-serving", "--time", now] + server_args + [str(port)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        if not listening(port, srv):
            return ["%s: the server did not start listening" % label], "", ""
        cli = subprocess.run([echo, "client", "--time", now, "--server-name", REV_NAME,
                              "--ca", os.path.join(REV, "root.der")] + client_args + ["127.0.0.1", str(port)],
                             capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return ["%s: the client was still waiting" % label], "", ""
    finally:
        time.sleep(0.2)
        stop(srv)
    return [], cli.stdout + cli.stderr, srv.stdout.read().decode("utf-8", "replace")


def check_revocation_options(echo):
    """The revocation options' refusals, and staples and evidence between two echoes (see the docstring)."""
    problems = []
    leaf, inter = os.path.join(REV, "server-good.der"), os.path.join(REV, "inter.der")
    key = ["--key", os.path.join(REV, "server-good.pkcs8")]
    good = os.path.join(REV, "server-good.ocsp")
    crl = ["--crl", os.path.join(REV, "inter.crl")]
    for args in (["server", "--staple", good, "--chain", leaf] + key + ["1"],
                 ["server", "--chain", leaf, "--staple", good] + key + ["1"],
                 ["server", "--chain", leaf, "--staple", good, "--staple", good, "--chain", inter] + key + ["1"],
                 ["server", "--chain", leaf] + key + crl + ["1"],
                 ["server", "--chain", leaf] + key + ["--ocsp", good, "1"],
                 ["server", "--chain", leaf] + key + ["--revocation", "hard", "1"],
                 ["server", "--chain", leaf] + key + ["--revocation-scope", "leaf", "1"],
                 ["server", "--chain", leaf] + key + ["--staple-time", NOW, "1"],
                 ["client", "--revocation", "sometimes", "127.0.0.1", "1"],
                 ["client", "--revocation-scope", "chain", "127.0.0.1", "1"],
                 ["client"] + crl + crl + ["127.0.0.1", "1"],
                 ["client", "--ocsp", good, "--ocsp", good, "127.0.0.1", "1"]):
        try:
            r = subprocess.run([echo] + args, capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            problems.append("`echo %s` was taken and ran, rather than being refused" % " ".join(args))
            continue
        if r.returncode != 2 or "usage" not in r.stderr:
            problems.append("`echo %s` was not refused with a usage error (exit %d)" % (" ".join(args), r.returncode))
    # A response that says unknown is one the status store refuses, and a file that cannot be read is named.
    missing = os.path.join(REV, "no-such-file")
    for extra, why in (([leaf, "--staple", os.path.join(REV, "server-good-unknown.ocsp"), "--chain", inter],
                        "the status store refused a staple"),
                       ([leaf, "--staple", missing, "--chain", inter], "could not read a staple"),
                       ([leaf, "--client-auth", "require", "--ca", os.path.join(REV, "root.der"), "--crl", missing],
                        "could not read a CRL"),
                       ([leaf, "--client-auth", "require", "--ca", os.path.join(REV, "root.der"), "--ocsp", missing],
                        "could not read an OCSP response")):
        r = subprocess.run([echo, "server", "--time", NOW, "--chain"] + extra + key + ["1"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 1 or why not in r.stderr:
            problems.append("%r: the server did not end with that reason (exit %d): %s"
                            % (why, r.returncode, r.stderr.strip()[-200:]))
    staple = ["--chain", leaf, "--staple", good, "--chain", inter] + key
    hard_leaf = ["--revocation", "hard", "--revocation-scope", "leaf"]
    for versions in ("13", "12"):
        v = ["--versions", versions]
        label = "staple " + versions
        p, cli, srv = echo_pair(echo, label, v + staple, v + hard_leaf)
        problems += p
        want = "rev summary=checked result=0 must_staple=0 path=good:staple:1:0,not-checked:none:0:0,"
        if not p and want not in cli:
            problems.append("%s: the client's revocation line lacks %r: %s" % (label, want, cli.strip()[-300:]))
        want = "staple_asked=1 staple_must=0 staple_missed=0 sent=sent:good,none-held:-"
        if not p and want not in srv:
            problems.append("%s: the server did not report stapling its leaf's response: %s" % (label, srv.strip()[-300:]))
    # --ocsp: the client's evidence store decides the leaf, with no staple.
    plain = ["--chain", leaf, "--chain", inter] + key
    for ocsp, want in (("server-good.ocsp", "path=good:store:0:0,"), ("server-revoked.ocsp", None)):
        label = "--ocsp " + ocsp
        leaf_args = plain if want else ["--chain", os.path.join(REV, "server-revoked.der"), "--chain", inter,
                                        "--key", os.path.join(REV, "server-revoked.pkcs8")]
        p, cli, _ = echo_pair(echo, label, leaf_args, hard_leaf + ["--ocsp", os.path.join(REV, ocsp)])
        problems += p
        if p:
            continue
        if want and want not in cli:
            problems.append("%s: the client did not decide the leaf from its store (%r): %s" % (label, want, cli.strip()[-300:]))
        if not want and ("alert=44" not in cli or "path=revoked:store:0:0," not in cli):
            problems.append("%s: the client did not refuse the revoked leaf with alert 44: %s" % (label, cli.strip()[-300:]))
    # --staple-time: a response set into the store while fresh, at a handshake after it went stale, is withheld.
    stale = os.path.join(REV, "server-good-stale.ocsp")
    at = ocsp_this_update(stale)
    p, cli, srv = echo_pair(echo, "--staple-time", ["--chain", leaf, "--staple", stale, "--chain", inter] + key +
                            ["--staple-time", str(at)], [], now=str(at + 86400))
    problems += p
    if not p and "staple_asked=1 staple_must=0 staple_missed=0 sent=stale:good,none-held:-" not in srv:
        problems.append("--staple-time: the server did not withhold the stale response: %s" % srv.strip()[-300:])
    # A TLS 1.3 client stapling its own status to a server that asks for its certificate.
    client = ["--versions", "13", "--chain", os.path.join(REV, "client-good.der"), "--staple",
              os.path.join(REV, "client-good.ocsp"), "--chain", inter, "--key", os.path.join(REV, "client-good.pkcs8")]
    p, cli, srv = echo_pair(echo, "client staple", ["--versions", "13"] + plain + ["--client-auth", "require", "--ca",
                            os.path.join(REV, "root.der")] + hard_leaf, client)
    problems += p
    if not p and "path=good:staple:1:0," not in srv:
        problems.append("client staple: the server did not decide the client's leaf from its staple: %s"
                        % srv.strip()[-300:])
    if not p and "staple_asked=1 staple_must=0 staple_missed=0 sent=sent:good,none-held:-" not in cli:
        problems.append("client staple: the client did not report stapling its leaf's response: %s" % cli.strip()[-300:])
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


def client_identity_pems(directory):
    """client-leaf and its key as PEM, for Python's ssl."""
    with open(os.path.join(PKI, "client-leaf.der"), "rb") as f:
        cert = ssl.DER_cert_to_PEM_cert(f.read())
    with open(os.path.join(PKI, "client-leaf.pkcs8"), "rb") as f:
        b = base64.b64encode(f.read()).decode()
    key = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + \
        "\n-----END PRIVATE KEY-----\n"
    path = os.path.join(directory, "client.pem")
    with open(path, "w") as f:
        f.write(cert + key)
    return path


def leaf_hash(name):
    with open(os.path.join(PKI, name), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]


def check_client_identity(echo):
    """echo to echo: a server that requires a certificate, and a client that holds client-leaf."""
    port = free_port()
    # --keep-serving, so that the connection that finds it listening does not end it.
    srv = server(echo, port, ["--keep-serving", "--client-auth", "require", "--ca",
                              os.path.join(PKI, "client-ca.der")])
    try:
        if not listening(port, srv):
            return ["client identity: the server did not start listening"]
        cli = subprocess.run([echo, "client", "--time", NOW, "--server-name", NAME,
                              "--ca", os.path.join(PKI, KIND + "-ca.der"),
                              "--chain", os.path.join(PKI, "client-leaf.der"),
                              "--key", os.path.join(PKI, "client-leaf.pkcs8"), "127.0.0.1", str(port)],
                             capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return ["client identity: the client was still waiting"]
    finally:
        time.sleep(0.5)
        stop(srv)
    out = srv.stdout.read().decode("utf-8", "replace")
    problems = []
    if cli.returncode != 0 or " auth=5 id=0 " not in cli.stdout:
        problems.append("client identity: the client did not report sending identity 0: %s"
                        % (cli.stdout + cli.stderr).strip()[-200:])
    want = " auth=5 id=- peer=%s pha=0" % leaf_hash("client-leaf.der")
    if want not in out:
        problems.append("client identity: the server did not report taking client-leaf (%r): %s"
                        % (want, out.strip()[-200:]))
    return problems


def check_pha_path(echo):
    """--pha-path: a request without the path is answered unasked, one with it after the client's
    certificate has come, and one with it from a client with no certificate not at all: the answer
    is held until the client's, which under require ends the connection."""
    port = free_port()
    tmp = tempfile.mkdtemp(prefix="gtls-check-echo.")
    srv = server(echo, port, ["--http", "--keep-serving", "--post-handshake-auth", "--pha", "require",
                              "--pha-path", "/secret", "--ca", os.path.join(PKI, "client-ca.der")])
    problems = []
    try:
        if not listening(port, srv):
            return ["--pha-path: the server did not start listening"]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.post_handshake_auth = True
        ctx.load_cert_chain(client_identity_pems(tmp))
        with open(os.path.join(PKI, KIND + "-ca.der"), "rb") as f:
            ctx.load_verify_locations(cadata=f.read())
        for path in ("/open", "/secret"):
            got = b""
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname=NAME) as tls:
                    tls.sendall(b"GET " + path.encode() + b" HTTP/1.0\r\n\r\n")
                    try:
                        while REPLY not in got:
                            chunk = tls.recv(65536)
                            if not chunk:
                                break
                            got += chunk
                        tls.unwrap()   # close_notify, which the server waits for
                    except (socket.timeout, ssl.SSLError, OSError) as x:
                        problems.append("--pha-path: %s: %s" % (path, x))
            if REPLY not in got:
                problems.append("--pha-path: %s was not answered" % path)
        bare = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        bare.minimum_version = ssl.TLSVersion.TLSv1_3
        bare.post_handshake_auth = True
        with open(os.path.join(PKI, KIND + "-ca.der"), "rb") as f:
            bare.load_verify_locations(cadata=f.read())
        got = b""
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with bare.wrap_socket(raw, server_hostname=NAME) as tls:
                tls.sendall(b"GET /secret HTTP/1.0\r\n\r\n")
                try:
                    while True:
                        chunk = tls.recv(65536)
                        if not chunk:
                            break
                        got += chunk
                except (socket.timeout, ssl.SSLError, OSError):
                    pass   # the server's certificate_required alert ends it
        if REPLY in got:
            problems.append("--pha-path: /secret was answered to a client with no certificate")
    except (OSError, ssl.SSLError) as x:
        problems.append("--pha-path: %s" % x)
    finally:
        # The result lines are written as each connection ends; the server serves on until stopped.
        time.sleep(0.5)
        stop(srv)
        shutil.rmtree(tmp, ignore_errors=True)
    out = srv.stdout.read().decode("utf-8", "replace")
    lines = [l for l in out.splitlines() if l.startswith("ok ")]
    want = [" auth=0 id=- peer=- pha=0", " auth=5 id=- peer=%s pha=1" % leaf_hash("client-leaf.der")]
    if len(lines) != 2 or not all(l.endswith(w) for l, w in zip(lines, want)):
        problems.append("--pha-path: the server reported %r, wanted lines ending %r" % (lines, want))
    if "alert=116 peer_alert=0 auth=6" not in out:
        problems.append("--pha-path: the server did not report refusing the client with no certificate: %r"
                        % out[-300:])
    return problems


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


# A defect, and the label of the check that must then fail: (file, text, its replacement, label).
PLANTS = {
    # A TLS 1.3 client that staples nothing from its status store.
    "client-staple-dropped": ("src/client/clientauth.c", "  if (staple && count != 0) {", "  if (0) {",
                              "client staple"),
}


def plant_run(name, echo):
    """Build the plant, and require its check to fail planted and pass unplanted. Returns the exit status."""
    sys.path.insert(0, os.path.join(ROOT, "tools", "oracle"))
    import interop
    rel, old, new, label = PLANTS[name]
    scratch, planted, why = interop.build_planted(name, rel, old, new)
    try:
        if why:
            print("check-echo: %s" % why, file=sys.stderr)
            return 1
        good = [p for p in check_revocation_options(echo) if p.startswith(label + ":")]
        bad = [p for p in check_revocation_options(planted) if p.startswith(label + ":")]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if good:
        print("check-echo: plant %s: %r fails BEFORE the plant: %s" % (name, label, good[0]), file=sys.stderr)
        return 1
    if not bad:
        print("check-echo: plant %s: %r still passes with the defect planted" % (name, label), file=sys.stderr)
        return 1
    print("check-echo: plant %s: %r passes, and fails with the defect planted (%s)" % (name, label, bad[0][:160]))
    return 0


def plant_anchor_problems():
    problems = []
    for name, (rel, old, _, _) in sorted(PLANTS.items()):
        with open(os.path.join(ROOT, rel)) as f:
            n = f.read().count(old)
        if n != 1:
            problems.append("plant %s: its text occurs %d times in %s (stale plant)" % (name, n, rel))
    return problems


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--plant" and sys.argv[2] in PLANTS and os.path.exists(sys.argv[3]):
        return plant_run(sys.argv[2], sys.argv[3])
    if len(sys.argv) != 2 or not os.path.exists(sys.argv[1]):
        print("usage: check-echo.py [--plant NAME] ECHO (the built examples/echo); plants: %s"
              % ", ".join(sorted(PLANTS)), file=sys.stderr)
        return 2
    echo = sys.argv[1]
    problems = plant_anchor_problems()
    problems += check_refusals(echo)
    # A bare-LF end before a later CRLF one: two requests, so two answers.
    problems += check_http(echo, "two requests, the first ended by LF", b"GET / HTTP/1.0\n\nGET / HTTP/1.0\r\n\r\n", 2)
    # 65534 bytes, then CRLF: the buffer fills there with no end in it, and the end's second CRLF comes
    # after.
    problems += check_http(echo, "an end that straddles a full buffer", b"A" * 65534 + b"\r\n\r\n", 1)
    problems += check_emfile(echo)
    problems += check_client_identity(echo)
    problems += check_pha_path(echo)
    problems += check_revocation_options(echo)
    for p in problems:
        print("check-echo: %s" % p, file=sys.stderr)
    if not problems:
        print("check-echo: usage refusals, --http request ends, --keep-serving past a failed accept(), a client "
              "identity, --pha-path, and the revocation options; %d plant(s) applying exactly once" % len(PLANTS))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
