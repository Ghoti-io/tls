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
"""Interop: this library against GnuTLS, in both roles and both versions, over loopback sockets.

    interop_gnutls.py [--echo PATH] [--only SUBSTRING] [--list] [--plant NAME] [--anchors]

A second population beside the OpenSSL one (interop.py), so that a defect
OpenSSL tolerates, or shares, has a second chance to be seen. GnuTLS is not
linked: `gnutls-serv` and `gnutls-cli` run in a container (podman, or
$GHOTI_CONTAINER_ENGINE) from the image tools/oracle/containers/gnutls builds
(`make oracle-build-gnutls`), on the host network, against examples/echo.c on
credentials from tests/data/pki. Only their command lines and their documented
options are used; each case names the GnuTLS priority string that selects it.

In each direction and in TLS 1.3 and TLS 1.2: every suite the two sides share,
every group, every signature scheme on the key kind it needs, ALPN, the server
name, a HelloRetryRequest (1.3), resumption by ticket (and, for this library's
client, by the session id of a gnutls-serv that issues no tickets), a key
update (1.3), and the refusals: a peer without extended master secret
(%NO_SESSION_HASH), an old version, no common suite, group, scheme or ALPN
protocol, and a name that does not match. A refusal counts in the denominator
with the alert it was given.

Client authentication in both roles and both versions: this library's server
with --client-auth takes a certificate from `gnutls-cli --x509certfile
--x509keyfile` of each key kind, goes on without one under request, and
refuses each certificate it must (none under require, an unknown issuer, past
its dates, another purpose, a key that may not sign, its policy) with its own
alert; this library's client presents each identity to `gnutls-serv
--verify-client-cert` (with --require-client-cert for require), which must
report trusting it, and meets its refusals. A session resumed by ticket
carries the identity, and this library's server asks a `gnutls-cli
--post-handshake-auth` after the handshake (--pha). Where GnuTLS chooses an
alert of its own (decode_error for a missing TLS 1.2 certificate, and
access_denied for every chain it does not trust) the case pins it and says so.

OCSP stapling in both directions and versions (population_revocation):
gnutls-serv --ocsp-response staples a good, a revoked and a stale response to
this library's client, and gnutls-cli --ocsp --save-ocsp asks this library's
server, which staples from its status store, on interop.py's revocation PKI.

Two things GnuTLS can do that this library does not are cases too, with the
refusal they meet: gnutls-serv asks for a client certificate unless told not
to (-a), and gnutls-cli renegotiates when asked (-e). What GnuTLS has no
documented way to make happen is not a case: gnutls-serv has no option to send
a HelloRequest, so this library's client refusing a server's renegotiation is
measured against OpenSSL only (interop.py, client/tls12-refuse-renegotiation).

Differences between the two stacks that are not defects are declared in
DIFFERENCES.gnutls: a disagreement that is not declared fails the run, and so
does a declared one that no longer happens.

  --anchors      check the plants (every one names an interop.py plant whose
                 text applies, or carries its own that applies exactly once),
                 that every case they must break exists, and that the
                 Makefile's interop-gnutls-plants rule runs every plant.
  --plant NAME   build a scratch copy with a defect planted (see PLANTS), and
                 require the cases it must break to fail while the unplanted
                 build passes them.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import interop as base  # noqa: E402  (the OpenSSL harness: its sockets, PEMs, parsing and plants)
import lifetime  # noqa: E402

ROOT = base.ROOT
PKI = base.PKI
ENGINE = base.ENGINE
DIFFERENCES = os.path.join(HERE, "DIFFERENCES.gnutls")
IMAGE = os.environ.get("GHOTI_TLS_GNUTLS_IMAGE", "localhost/ghoti-tls-oracle-gnutls:3.8.9")
PIN = "GnuTLS 3.8.9 nettle 3.10.1"
CASE_TIMEOUT = 40
POPULATION_FLOOR = 235   # cases a full run must have run
PASS_FLOOR = 176         # and how many of them must have interoperated
# GnuTLS 3.8.9 has no ML-DSA, so its population holds the classical identities.
KINDS = {k: base.KINDS[k] for k in base.CLASSICAL}

# Priority strings. Each case's string is one of these with its own additions; the run prints it.
P13 = "NORMAL:-VERS-ALL:+VERS-TLS1.3"
P12 = "NORMAL:-VERS-ALL:+VERS-TLS1.2"
PBOTH = "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2"
P11 = "NORMAL:-VERS-ALL:+VERS-TLS1.1"

SUITES13 = {  # ours -> (GnuTLS cipher, wire code)
    "aes128": ("AES-128-GCM", "1301"),
    "aes256": ("AES-256-GCM", "1302"),
    "chacha": ("CHACHA20-POLY1305", "1303"),
}
SUITES12 = {  # ours -> (GnuTLS key exchange, cipher, wire code, key kind)
    "ecdsa-aes128": ("ECDHE-ECDSA", "AES-128-GCM", "c02b", "p256"),
    "ecdsa-aes256": ("ECDHE-ECDSA", "AES-256-GCM", "c02c", "p256"),
    "ecdsa-chacha": ("ECDHE-ECDSA", "CHACHA20-POLY1305", "cca9", "p256"),
    "rsa-aes128": ("ECDHE-RSA", "AES-128-GCM", "c02f", "rsa"),
    "rsa-aes256": ("ECDHE-RSA", "AES-256-GCM", "c030", "rsa"),
    "rsa-chacha": ("ECDHE-RSA", "CHACHA20-POLY1305", "cca8", "rsa"),
}
GROUPS = {  # ours -> (GnuTLS group, wire code, what GnuTLS prints)
    "x25519": ("GROUP-X25519", "001d", "X25519"),
    "p256": ("GROUP-SECP256R1", "0017", "SECP256R1"),
    "p384": ("GROUP-SECP384R1", "0018", "SECP384R1"),
}
SCHEMES13 = {  # ours -> (GnuTLS signature, key kind, what GnuTLS prints)
    "pss256": ("SIGN-RSA-PSS-RSAE-SHA256", "rsa", "RSA-PSS-RSAE-SHA256"),
    "pss384": ("SIGN-RSA-PSS-RSAE-SHA384", "rsa", "RSA-PSS-RSAE-SHA384"),
    "pss512": ("SIGN-RSA-PSS-RSAE-SHA512", "rsa", "RSA-PSS-RSAE-SHA512"),
    "p256": ("SIGN-ECDSA-SECP256R1-SHA256", "p256", "ECDSA-SECP256R1-SHA256"),
    "p384": ("SIGN-ECDSA-SECP384R1-SHA384", "p384", "ECDSA-SECP384R1-SHA384"),
    "ed25519": ("SIGN-EdDSA-Ed25519", "ed", "EdDSA-Ed25519"),
}
SCHEMES12 = {  # under 1.2 an ECDSA code names the hash alone
    "pkcs256": ("SIGN-RSA-SHA256", "rsa", "RSA-SHA256"),
    "pkcs384": ("SIGN-RSA-SHA384", "rsa", "RSA-SHA384"),
    "pkcs512": ("SIGN-RSA-SHA512", "rsa", "RSA-SHA512"),
    "pss256": ("SIGN-RSA-PSS-RSAE-SHA256", "rsa", "RSA-PSS-RSAE-SHA256"),
    "pss384": ("SIGN-RSA-PSS-RSAE-SHA384", "rsa", "RSA-PSS-RSAE-SHA384"),
    "pss512": ("SIGN-RSA-PSS-RSAE-SHA512", "rsa", "RSA-PSS-RSAE-SHA512"),
    "p256": ("SIGN-ECDSA-SHA256", "p256", "ECDSA-SHA256"),
    "p384": ("SIGN-ECDSA-SHA384", "p384", "ECDSA-SHA384"),
    "ecdsa512": ("SIGN-ECDSA-SHA512", "p256", "ECDSA-SHA512"),
    "ed25519": ("SIGN-EdDSA-Ed25519", "ed", "EdDSA-Ed25519"),
}


class Case:
    def __init__(self, role, name, version, priority, kind="ed", ours=(), theirs=(), expect="ok",
                 suite=None, group=None, scheme=None, alpn="", retried=0, resumed=None, key_update=False,
                 renegotiate=False, our_alert=None, peer_alert=None, theirs_has=(), ours_has=(),
                 cert_request=False, server_name=None, verify_name=None, declared=None, client_id=None,
                 client_auth=None, client_ca=None, pha=False, expect_auth=None, rev_leaf=None, staple=None,
                 rev_has=(), saved=None):
        self.role = role                # "client": our client, gnutls-serv; "server": our server, gnutls-cli
        self.name = "%s/%s" % (role, name)
        self.version = version          # what must be negotiated: "13" or "12"; for a refusal, what is tried
        self.priority = priority        # the GnuTLS priority string that selects the case
        self.kind = kind
        self.ours = list(ours)          # examples/echo options for this case
        self.theirs = list(theirs)      # gnutls-serv or gnutls-cli options beyond the priority string
        self.expect = expect            # "ok" or "refuse"
        self.suite = suite              # a key of SUITES13 or SUITES12 the handshake must use
        self.group = group
        self.scheme = scheme            # a key of SCHEMES13 or SCHEMES12 the server must sign with
        self.alpn = alpn                # the protocol both sides must report ("" for none)
        self.retried = retried
        self.resumed = resumed          # True: a second connection resumes; False: it must not
        self.key_update = key_update
        self.renegotiate = renegotiate  # gnutls-cli -e: renegotiate right after the handshake
        self.our_alert = our_alert      # a refusal: the alert this library sent
        self.peer_alert = peer_alert    # ... or the alert it received
        self.theirs_has = list(theirs_has)
        self.ours_has = list(ours_has)
        self.cert_request = cert_request   # gnutls-serv without -a: it asks for a client certificate
        self.server_name = server_name or KINDS[kind]
        self.verify_name = verify_name     # gnutls-cli --verify-hostname, when not the server name
        self.declared = declared        # why this case differs from what the RFC asks, if it does
        # Client authentication, as in interop.py's Case: the identity the client holds, the server's
        # mode ("request": gnutls-serv without -a; "require": --require-client-cert; this library's
        # --client-auth, or its --pha when `pha`), the anchor the server checks it against, and the
        # status this library's side must report for each connection.
        self.client_id = client_id
        self.client_auth = client_auth
        self.client_ca = client_ca or (base.ca_of(client_id) if client_id else "client")
        self.pha = pha
        self.expect_auth = expect_auth
        # Revocation and OCSP stapling (population_revocation), on interop.py's revocation PKI: the
        # server's leaf there, the OCSP response the server staples (gnutls-serv --ocsp-response, or this
        # library's --staple), what this library's revocation line must hold (as interop.py's Case),
        # and, for gnutls-cli, the response it must have saved (--save-ocsp): a fixture's name, or ""
        # for none.
        self.rev_leaf = rev_leaf
        self.staple = staple
        self.rev_has = [t if isinstance(t, tuple) else (1, t) for t in rev_has]
        self.rev_resume = False
        self.saved = saved
        if rev_leaf:
            self.server_name = base.REV_NAME


def population():
    cases = []
    for role in ("client", "server"):
        cases += population13(role)
        cases += population12(role)
    cases += population_client_auth()
    cases += population_revocation()
    return cases


def population_revocation():
    """OCSP stapling against GnuTLS, in both directions and versions. gnutls-serv --ocsp-response
    staples a good, a revoked and a stale response to this library's client, which must take the
    first and refuse the others with certificate_revoked and bad_certificate_status_response;
    gnutls-cli --ocsp asks this library's server, which staples from its status store, and must
    trust the good response and refuse the revoked one, and the response it saves must be the
    fixture's bytes; and a gnutls-cli that is stapled nothing saves nothing.

    gnutls-serv will not load a revoked or stale response unless told to ignore what it finds
    (--ignore-ocsp-response-errors), so those cases say so. The no-staple case is asked without
    --ocsp: with nothing stapled, gnutls-cli --ocsp looks for a responder to ask (the certificates
    name none, and the harness must never fetch), and refuses the chain when it finds none.

    This library's client also meets an unknown response (loaded with the same flag), a must-staple
    leaf with and without its staple, and the hard mode with the intermediate settled by the root's
    CRL. The server's other outcomes (a stale response withheld, a must-staple leaf with nothing to
    staple) are not cases: gnutls-cli sees them only as no staple, which it can be asked about only
    with --ocsp, and that would fetch; interop.py measures them against s_client -status."""
    cases = []
    for v, pri in (("13", P13), ("12", P12)):
        def c(role, name, **kw):
            kw.setdefault("version", v)
            kw.setdefault("priority", pri)
            kw.setdefault("rev_leaf", "server-good")
            kw["ours"] = (["--versions", "12"] if v == "12" else []) + list(kw.get("ours", []))
            cases.append(Case(role, "tls%s-rev-%s" % (v, name), **kw))
        ignore = ["--ignore-ocsp-response-errors"]
        c("client", "staple-good", staple="server-good", rev_has=["path=good:staple:1:0,"])
        c("client", "staple-revoked", rev_leaf="server-revoked", staple="server-revoked", theirs=ignore,
          expect="refuse", our_alert=44, rev_has=["path=revoked:staple:1:0,"])
        c("client", "staple-stale", staple="server-good-stale", theirs=ignore, expect="refuse", our_alert=113,
          rev_has=["summary=bad-staple", "path=bad-staple:staple:1:1,"])
        c("client", "staple-unknown", staple="server-good-unknown", theirs=ignore, expect="refuse", our_alert=113,
          rev_has=["summary=bad-staple", "path=bad-staple:staple:1:1,"])
        # RFC 7633: a must-staple leaf with no staple is refused, and taken with one.
        c("client", "must-staple-missing", rev_leaf="server-must-staple", expect="refuse", our_alert=113,
          rev_has=["must_staple=1"])
        c("client", "must-staple-stapled", rev_leaf="server-must-staple", staple="server-must-staple",
          rev_has=["must_staple=1", "path=good:staple:1:0,"])
        # Hard mode, every certificate decided: the leaf by its staple, the intermediate by the root's CRL.
        c("client", "hard-staple-and-crl", staple="server-good",
          ours=["--revocation", "hard", "--crl", os.path.join(base.REV, "root.crl")],
          rev_has=["summary=checked", "path=good:staple:1:0,good:store:0:0,not-checked:none:0:0"])
        c("server", "staple-good", staple="server-good", theirs=["--ocsp"], saved="server-good",
          theirs_has=["Certificate Status: good"], rev_has=["staple_asked=1", "sent=sent:good,none-held:-"])
        # GnuTLS refuses the chain its staple revokes with bad_certificate (OpenSSL with
        # certificate_revoked): its choice of alert; that it refused, and why, is the evidence.
        c("server", "staple-revoked", rev_leaf="server-revoked", staple="server-revoked", theirs=["--ocsp"],
          saved="server-revoked", expect="refuse", peer_alert=42,
          theirs_has=["The certificate was revoked via OCSP"], rev_has=["sent=sent:revoked,none-held:-"])
        c("server", "staple-none", saved="", rev_has=["staple_asked=1", "sent=no-store:-,no-store:-"])
    return cases


def population_client_auth():
    """Client authentication against GnuTLS, in both roles and both versions: each key kind as the
    client's identity, request and require, no identity, each reason a server refuses a certificate,
    resumption carrying the identity, and post-handshake authentication (gnutls-cli
    --post-handshake-auth against this library's server; gnutls-serv has no way to ask after the
    handshake, so this library's client answering is measured against OpenSSL alone)."""
    cases = []
    A = base.AUTH_AUTHENTICATED
    for v, pri in (("13", P13), ("12", P12)):
        def c(role, name, **kw):
            kw.setdefault("version", v)
            kw.setdefault("priority", pri)
            if v == "12":
                kw["ours"] = ["--versions", "12"] + list(kw.get("ours", []))
            cases.append(Case(role, "tls%s-clientauth-%s" % (v, name), **kw))
        # This library's server; gnutls-cli presents the identity (--x509certfile, --x509keyfile).
        for ident in list(KINDS) + ["client"]:
            c("server", "require-%s" % ident, client_auth="require", client_id=ident, expect_auth=A)
        c("server", "request-ed", client_auth="request", client_id="ed", expect_auth=A)
        c("server", "request-declined", client_auth="request", expect_auth=base.AUTH_DECLINED)
        c("server", "refuse-require-declined", client_auth="require", expect="refuse",
          our_alert=116 if v == "13" else 40, expect_auth=base.AUTH_REFUSED)
        c("server", "refuse-unknown-ca", client_auth="require", client_id="ed", client_ca="p256",
          expect="refuse", our_alert=48, expect_auth=base.AUTH_REFUSED)
        c("server", "refuse-expired", client_auth="require", client_id="client-expired", expect="refuse",
          our_alert=45, expect_auth=base.AUTH_REFUSED)
        c("server", "refuse-purpose", client_auth="require", client_id="client-serverauth", expect="refuse",
          our_alert=43, expect_auth=base.AUTH_REFUSED)
        if v == "13":
            # Under TLS 1.2 gnutls-cli will not sign with a key its certificate's keyUsage forbids to
            # sign ("Key usage violation"), and ends its own handshake with internal_error before this
            # server sees a CertificateVerify, so the case would measure GnuTLS (OpenSSL's client sends
            # it, and interop.py has the case in both versions).
            c("server", "refuse-key-usage", client_auth="require", client_id="client-nosign", expect="refuse",
              our_alert=43, expect_auth=base.AUTH_REFUSED)
        c("server", "refuse-policy", client_auth="request", client_id="client", ours=["--refuse-peer"],
          expect="refuse", our_alert=49, expect_auth=base.AUTH_REFUSED)
        c("server", "resume-require", client_auth="require", client_id="ed", resumed=True, expect_auth=[A, A])
        # This library's client; gnutls-serv asks (without -a), and with --require-client-cert insists.
        for ident in list(KINDS) + ["client"]:
            c("client", "require-%s" % ident, client_auth="require", client_id=ident, expect_auth=A)
        c("client", "request-ed", client_auth="request", client_id="ed", expect_auth=A)
        c("client", "request-no-identity", client_auth="request",
          expect_auth=base.AUTH_DECLINED_NONE_CONFIGURED)
        # GnuTLS ends a TLS 1.2 handshake whose required certificate is missing with decode_error, not
        # handshake_failure; gnutls-cli is answered the same way, so it is GnuTLS's choice.
        c("client", "refuse-require-no-identity", client_auth="require", expect="refuse",
          peer_alert=116 if v == "13" else 50, expect_auth=base.AUTH_DECLINED_NONE_CONFIGURED)
        # gnutls-serv --verify-client-cert ends a handshake whose client chain it does not trust with
        # access_denied, whatever the reason (an unknown issuer, past its dates), and says only "Error in
        # the certificate" of it; that it refused is the evidence, the alert is GnuTLS's choice.
        c("client", "refuse-unknown-ca", client_auth="require", client_id="ed", client_ca="p256",
          expect="refuse", peer_alert=49, theirs_has=["Error in the certificate"])
        c("client", "refuse-expired", client_auth="require", client_id="client-expired", expect="refuse",
          peer_alert=49, theirs_has=["Error in the certificate"])
        c("client", "resume-require", client_auth="require", client_id="ed", resumed=True, expect_auth=[A, A])
    for ident in ("ed", "rsa"):
        cases.append(Case("server", "tls13-pha-require-%s" % ident, "13", P13, pha=True, client_id=ident,
                          expect_auth=A))
    cases.append(Case("server", "tls13-pha-request-declined", "13", P13, pha=True, client_auth="request",
                      expect_auth=base.AUTH_DECLINED))
    cases.append(Case("server", "tls13-refuse-pha-require-declined", "13", P13, pha=True, expect="refuse",
                      our_alert=116, expect_auth=base.AUTH_REFUSED))
    return cases


def population13(role):
    cases = []

    def c(name, priority=P13, **kw):
        kw.setdefault("version", "13")
        cases.append(Case(role, "tls13-" + name, priority=priority, **kw))
    for kind in KINDS:
        c("default-%s" % kind, kind=kind)
    for s, (cipher, _) in SUITES13.items():
        c("suite-%s" % s, P13 + ":-CIPHER-ALL:+" + cipher, suite=s)
    # This library's client sends its first group's key share, so a group case names that group alone
    # (the retry cases below are the ones that make the server ask again).
    for g, (group, _, _) in GROUPS.items():
        c("group-%s" % g, P13 + ":-GROUP-ALL:+" + group, group=g, ours=["--groups", g])
    for s, (sign, kind, _) in SCHEMES13.items():
        c("scheme-%s" % s, P13 + ":-SIGN-ALL:+" + sign, kind=kind, scheme=s)
    # A HelloRetryRequest: the client's first key share is for a group the server does not take.
    if role == "client":
        for g in ("p256", "p384"):
            c("retry-%s" % g, P13 + ":-GROUP-ALL:+" + GROUPS[g][0], group=g, retried=1,
              ours=["--groups", "x25519," + g])
    else:
        for g in ("p256", "p384"):
            c("retry-%s" % g, P13 + ":-GROUP-ALL:+GROUP-X25519:+" + GROUPS[g][0], group=g, retried=1,
              theirs=["--single-key-share"], ours=["--groups", g])
    if role == "client":
        c("retry-chacha-p384", P13 + ":-CIPHER-ALL:+CHACHA20-POLY1305:-GROUP-ALL:+GROUP-SECP384R1",
          suite="chacha", group="p384", retried=1, ours=["--groups", "x25519,p384"])
    else:
        c("retry-chacha-p384", P13 + ":-CIPHER-ALL:+CHACHA20-POLY1305:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP384R1",
          suite="chacha", group="p384", retried=1, ours=["--groups", "p384"], theirs=["--single-key-share"])
    c("alpn-h2", alpn="h2", ours=["--alpn", "h2", "--alpn", "http/1.1"], theirs=["--alpn", "h2", "--alpn", "http/1.1"])
    c("alpn-second", alpn="http/1.1", ours=["--alpn", "http/1.1"], theirs=["--alpn", "h2", "--alpn", "http/1.1"])
    if role == "client":
        # Without --alpn-fatal gnutls-serv carries on without a protocol (RFC 7301 section 3.2 lets it).
        c("alpn-none-in-common", alpn="", ours=["--alpn", "h2"], theirs=["--alpn", "spdy/3"])
        c("alpn-silent-server", alpn="", ours=["--alpn", "h2"])
    else:
        c("alpn-silent-client", alpn="", theirs=["--alpn", "h2"])
    c("key-update", key_update=True)
    c("resume", resumed=True)
    c("resume-chacha-p384", P13 + ":-CIPHER-ALL:+CHACHA20-POLY1305:-GROUP-ALL:+GROUP-SECP384R1", suite="chacha",
      group="p384", resumed=True, ours=["--groups", "p384"])
    c("resume-alpn", alpn="h2", resumed=True, ours=["--alpn", "h2"], theirs=["--alpn", "h2"])
    if role == "client":
        c("resume-retry-p256", P13 + ":-GROUP-ALL:+GROUP-SECP256R1", group="p256", retried=1, resumed=True,
          ours=["--groups", "x25519,p256"])
    else:
        c("resume-retry-p256", P13 + ":-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1", group="p256", retried=1,
          resumed=True, ours=["--groups", "p256"], theirs=["--single-key-share"])
    c("everything-rsa-aes256-p384", P13 + ":-CIPHER-ALL:+AES-256-GCM:-GROUP-ALL:+GROUP-SECP384R1:-SIGN-ALL:+"
      "SIGN-RSA-PSS-RSAE-SHA384", kind="rsa", suite="aes256", group="p384", scheme="pss384", alpn="h2",
      ours=["--alpn", "h2", "--groups", "p384"], theirs=["--alpn", "h2"], key_update=True)
    # The refusals.
    if role == "client":
        # A 1.2-only gnutls-serv finds no suite it can use in a hello that offers TLS 1.3's alone, and
        # answers handshake_failure as RFC 5246 section 7.4.1.3 has it (OpenSSL's s_server reads
        # supported_versions and answers protocol_version; either refuses).
        c("refuse-tls12-only-server", P12, expect="refuse", peer_alert=40,
          theirs_has=["No supported cipher suites"])
        c("refuse-no-common-group", P13 + ":-GROUP-ALL:+GROUP-SECP521R1", expect="refuse", peer_alert=40)
        c("refuse-no-common-suite", P13 + ":-CIPHER-ALL:+AES-128-CCM", expect="refuse", peer_alert=40)
        c("refuse-no-common-scheme", kind="rsa", ours=["--sigalgs", "ed25519,p256"], expect="refuse", peer_alert=40)
        c("refuse-alpn-no-overlap", ours=["--alpn", "h2"], theirs=["--alpn", "spdy/3", "--alpn-fatal"],
          expect="refuse", peer_alert=120)
        c("refuse-wrong-name", server_name="other.example.com", expect="refuse", our_alert=42)
        c("refuse-sni-fatal", theirs=["--sni-hostname", "other.example.com", "--sni-hostname-fatal"],
          expect="refuse", peer_alert=112)
        # gnutls-serv without -a asks for a client certificate and goes on without one; a client with
        # no identity answers with an empty Certificate (RFC 8446 section 4.4.2).
        c("certificate-request-declined", cert_request=True)
    else:
        c("refuse-tls12-only-client", P12, expect="refuse", our_alert=70)
        c("refuse-no-common-group", P13 + ":-GROUP-ALL:+GROUP-SECP521R1", expect="refuse", our_alert=40)
        c("refuse-no-common-suite", P13 + ":-CIPHER-ALL:+AES-128-CCM", expect="refuse", our_alert=40)
        c("refuse-no-common-scheme", P13 + ":-SIGN-ALL:+SIGN-RSA-PSS-RSAE-SHA256", kind="ed", expect="refuse",
          our_alert=40)
        c("refuse-alpn-no-overlap", ours=["--alpn", "h2"], theirs=["--alpn", "spdy/3"], expect="refuse",
          our_alert=120)
        c("refuse-wrong-name", verify_name="other.example.com", expect="refuse", peer_alert=42)
    return cases


def population12(role):
    cases = []

    def c(name, priority=P12, **kw):
        kw.setdefault("version", "12")
        ours = list(kw.pop("ours", []))
        if "--versions" not in ours:
            ours = ["--versions", "12"] + ours
        cases.append(Case(role, "tls12-" + name, priority=priority, ours=ours, **kw))
    for kind in KINDS:
        c("default-%s" % kind, kind=kind)
        # Both versions on this side, 1.2 alone on GnuTLS's.
        c("dual-%s" % kind, kind=kind, ours=["--versions", "13,12"])
    for s, (kx, cipher, _, kind) in SUITES12.items():
        c("suite-%s" % s, P12 + ":-KX-ALL:+" + kx + ":-CIPHER-ALL:+" + cipher, kind=kind, suite=s)
    for g, (group, _, _) in GROUPS.items():
        c("group-%s" % g, P12 + ":-GROUP-ALL:+" + group, group=g)
    for s, (sign, kind, _) in SCHEMES12.items():
        # ecdsa_secp521r1_sha512 under TLS 1.2 is ECDSA with SHA-512 on any curve; this library lists
        # it, and signs with it, only when told to with TLS 1.2 alone (echo.c --sigalgs).
        c("scheme-%s" % s, P12 + ":-SIGN-ALL:+" + sign, kind=kind, scheme=s,
          ours=["--sigalgs", s] if s == "ecdsa512" else [])
    c("alpn-h2", alpn="h2", ours=["--alpn", "h2", "--alpn", "http/1.1"], theirs=["--alpn", "h2", "--alpn", "http/1.1"])
    c("alpn-second", alpn="http/1.1", ours=["--alpn", "http/1.1"], theirs=["--alpn", "h2", "--alpn", "http/1.1"])
    c("everything-rsa-chacha-p384", P12 + ":-KX-ALL:+ECDHE-RSA:-CIPHER-ALL:+CHACHA20-POLY1305:-GROUP-ALL:+"
      "GROUP-SECP384R1:-SIGN-ALL:+SIGN-RSA-PSS-RSAE-SHA384", kind="rsa", suite="rsa-chacha", group="p384",
      scheme="pss384", alpn="h2", ours=["--alpn", "h2"], theirs=["--alpn", "h2"])
    # A 1.2-only side and a side with both: the TLS 1.2 downgrade sentinel (RFC 8446 section 4.1.3) is
    # in the server's random exactly when the server could have done 1.3, and a client that offered 1.3
    # refuses it. GnuTLS checks it as a client with both versions.
    if role == "client":
        c("only-to-a-dual-server", PBOTH)
    else:
        c("only-to-a-dual-client", PBOTH)
    c("resume", resumed=True)
    c("resume-ecdsa-chacha", P12 + ":-KX-ALL:+ECDHE-ECDSA:-CIPHER-ALL:+CHACHA20-POLY1305", kind="p256",
      suite="ecdsa-chacha", resumed=True)
    c("resume-alpn", alpn="h2", resumed=True, ours=["--alpn", "h2"], theirs=["--alpn", "h2"])
    c("resume-dual", resumed=True, ours=["--versions", "13,12"])
    if role == "client":
        # A gnutls-serv that issues no tickets resumes by the session id it keeps (RFC 5246 section 7.3).
        c("resume-by-id", resumed=True, theirs=["--noticket"])
    else:
        # A gnutls-cli that asks for no tickets: this server keeps no session-id cache, so nothing resumes,
        # and the second handshake is a full one.
        c("resume-none-without-tickets", P12 + ":%NO_TICKETS", resumed=False)
    # The refusals.
    if role == "client":
        c("refuse-no-ems", P12 + ":%NO_SESSION_HASH", expect="refuse", our_alert=40)
        c("refuse-tls11-server", P11, expect="refuse", peer_alert=40,
          theirs_has=["No supported cipher suites"])
        c("refuse-tls11-server-dual", P11, ours=["--versions", "13,12"], expect="refuse", peer_alert=40,
          theirs_has=["No supported cipher suites"])
        c("refuse-no-common-suite", P12 + ":-KX-ALL:+ECDHE-RSA:-CIPHER-ALL:+AES-128-CBC:-MAC-ALL:+SHA256",
          kind="rsa", expect="refuse", peer_alert=40)
        c("refuse-no-common-group", P12 + ":-GROUP-ALL:+GROUP-SECP521R1", expect="refuse", peer_alert=40)
        c("refuse-no-common-scheme", P12 + ":-SIGN-ALL:+SIGN-RSA-SHA1:%VERIFY_ALLOW_SIGN_WITH_SHA1", kind="rsa",
          expect="refuse", peer_alert=40)
        c("refuse-alpn-no-overlap", ours=["--alpn", "h2"], theirs=["--alpn", "spdy/3", "--alpn-fatal"],
          expect="refuse", peer_alert=120)
        c("refuse-wrong-name", server_name="other.example.com", expect="refuse", our_alert=42)
        # The same under TLS 1.2: an empty Certificate (RFC 5246 section 7.4.6), and no CertificateVerify.
        c("certificate-request-declined", cert_request=True)
        c("refuse-tls13-only-client", P12, ours=["--versions", "13"], expect="refuse", peer_alert=40,
          theirs_has=["No supported cipher suites"])
    else:
        c("refuse-no-ems", P12 + ":%NO_SESSION_HASH", expect="refuse", our_alert=40)
        c("refuse-tls11-client", P11, expect="refuse", our_alert=70)
        c("refuse-no-common-suite", P12 + ":-KX-ALL:+ECDHE-RSA:-CIPHER-ALL:+AES-128-CBC:-MAC-ALL:+SHA256",
          kind="rsa", expect="refuse", our_alert=40)
        c("refuse-no-common-group", P12 + ":-GROUP-ALL:+GROUP-SECP521R1", expect="refuse", our_alert=40)
        c("refuse-sha1-sigalgs", P12 + ":-SIGN-ALL:+SIGN-RSA-SHA1:+SIGN-ECDSA-SHA1:%VERIFY_ALLOW_SIGN_WITH_SHA1",
          kind="rsa", expect="refuse", our_alert=40)
        c("refuse-alpn-no-overlap", ours=["--alpn", "h2"], theirs=["--alpn", "spdy/3"], expect="refuse",
          our_alert=120)
        c("refuse-wrong-name", verify_name="other.example.com", expect="refuse", peer_alert=42)
        # gnutls-cli -e renegotiates at once: each ClientHello after the handshake is answered with a
        # warning no_renegotiation (RFC 5746 section 4.2), up to max_renegotiations, past which the
        # connection fails with unexpected_message.
        c("refuse-renegotiation", renegotiate=True, expect="refuse", our_alert=10,
          theirs_has=["No renegotiation is allowed"])
        c("refuse-tls13-only-server", P12, ours=["--versions", "13"], expect="refuse", our_alert=70)
    return cases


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


# ----------------------------------------------------------------------------- environment

def engine_ok():
    if shutil.which(ENGINE) is None:
        return "no container engine (%s)" % ENGINE
    r = subprocess.run(lifetime.command(ENGINE, IMAGE, ["gnutls-version"], base.LIFETIME),
                       capture_output=True, text=True)
    if r.returncode != 0 or r.stdout.strip() != PIN:
        return ("the reference did not report %r (it said %r, rc %d, stderr %r). Build the image with `make "
                "oracle-build-gnutls`." % (PIN, r.stdout.strip(), r.returncode, r.stderr.strip()[:200]))
    return None


_counter = [0]


def container_name():
    _counter[0] += 1
    return "gtls-gnutls-%d-%d" % (os.getpid(), _counter[0])


class Outcome:
    def __init__(self, ok, detail, ours_text="", theirs=""):
        self.ok = ok
        self.detail = detail
        self.ours_text = ours_text
        self.theirs = theirs
        self.every = []   # this library's result line for each connection


def run_rev_case(case, echo, pems):
    """A case of population_revocation."""
    port = base.free_port()
    name = container_name()
    mount = "%s:/pki:ro,z" % pems
    now = str(int(time.time()))
    if case.staple == "server-good-stale":
        # A day after the stale response's thisUpdate, so it is stale however recently it was made.
        now = str(base.ocsp_this_update(os.path.join(base.REV, case.staple + ".ocsp")) + 86400)
    rev = base.REV
    if case.role == "client":
        srv = ["gnutls-serv", "--echo", "-p", str(port), "--x509certfile", "/pki/rev-%s-chain.pem" % case.rev_leaf,
               "--x509keyfile", "/pki/rev-%s.key" % case.rev_leaf, "--priority", case.priority, "-a"]
        if case.staple:
            srv += ["--ocsp-response", "/pki/rev-%s.ocsp" % case.staple]
        srv += case.theirs
        fd, path = tempfile.mkstemp(prefix="gtls-gnutls-serv.")
        os.close(fd)
        try:
            so, se = base.open_streams(path)
            with so, se:
                proc = subprocess.Popen(lifetime.command(ENGINE, IMAGE, srv, base.LIFETIME,
                                                         ["--network", "host", "-v", mount], name),
                                        stdout=so, stderr=se)
            try:
                if not base.wait_listening(port, proc):
                    return Outcome(False, "gnutls-serv did not start listening")
                ours = [echo, "client", "--server-name", base.REV_NAME, "--time", now,
                        "--ca", os.path.join(rev, "root.der")] + case.ours + ["127.0.0.1", str(port)]
                try:
                    r = subprocess.run(ours, capture_output=True, text=True, timeout=CASE_TIMEOUT)
                    ours_text, rc = r.stdout + r.stderr, r.returncode
                except subprocess.TimeoutExpired:
                    ours_text, rc = "(our client was still waiting)", 1
            finally:
                subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            theirs = base.read_streams(path)
        finally:
            for p in (path, path + ".err"):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        o = Outcome(rc == 0, "" if rc == 0 else ours_text.replace("\n", " ").strip(), ours_text, theirs)
        o.every = [base.parse_ours(ours_text, i) for i in range(len(re.findall(r"^ok suite=", ours_text, re.M)))]
        return o

    # gnutls-cli dials; this library serves, stapling from its status store.
    work = tempfile.mkdtemp(prefix="gtls-gnutls-work.")
    ours = [echo, "server", "--time", now, "--chain", os.path.join(rev, case.rev_leaf + ".der")]
    if case.staple:
        ours += ["--staple", os.path.join(rev, case.staple + ".ocsp")]
    ours += ["--chain", os.path.join(rev, "inter.der"), "--key", os.path.join(rev, case.rev_leaf + ".pkcs8")]
    ours += case.ours + [str(port)]
    ours_proc = subprocess.Popen(ours, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err, theirs = "", "", ""
    try:
        if not base.wait_listening(port, ours_proc):
            out, err = ours_proc.communicate(timeout=5) if ours_proc.poll() is not None else ("", "")
            return Outcome(False, "our server did not start listening: " + (out + err).replace("\n", " "))
        cli = ["gnutls-cli", "-V", "-p", str(port), "--x509cafile", "/pki/rev-root.pem",
               "--sni-hostname", base.REV_NAME, "--verify-hostname", base.REV_NAME, "--priority", case.priority,
               "--save-ocsp", "/work/saved.der"] + case.theirs + ["127.0.0.1"]
        typist = base.Typist(lifetime.command(ENGINE, IMAGE, cli, base.LIFETIME,
                                              ["-i", "--network", "host", "-v", mount, "-v", "%s:/work:z" % work],
                                              name))
        pat = re.compile(r"Simple Client Mode:[\s\S]*Received\[\d+\]: hello")
        base.type_and_wait(typist, [("hello", lambda t: pat.search(t) is not None)])
        theirs = typist.finish()
        try:
            out, err = ours_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            ours_proc.kill()
            out, err = ours_proc.communicate()
            err += "\n(our server was still waiting)"
        saved_path = os.path.join(work, "saved.der")
        saved = open(saved_path, "rb").read() if os.path.exists(saved_path) else b""
    finally:
        subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
        if ours_proc.poll() is None:
            ours_proc.kill()
            ours_proc.wait()
        shutil.rmtree(work, ignore_errors=True)
    ours_text = out + err
    if ours_proc.returncode != 0:
        o = Outcome(False, ours_text.replace("\n", " ").strip() + " | gnutls: " + theirs.replace("\n", " ")[-300:],
                    ours_text, theirs)
    else:
        o = Outcome(True, "", ours_text, theirs)
        o.every = [base.parse_ours(out, i) for i in range(len(re.findall(r"^ok suite=", out, re.M)))]
        if "Received[5]: hello" not in theirs and "Received[6]: hello" not in theirs:
            o.ok = False
            o.detail = "the echo did not come back to gnutls-cli: " + theirs.replace("\n", " ")[-300:]
    o.saved = saved
    return o


def check_saved(case, o):
    """The response gnutls-cli saved (--save-ocsp) must be the fixture's bytes, or nothing."""
    if case.saved is None:
        return []
    want = b""
    if case.saved:
        with open(os.path.join(base.REV, case.saved + ".ocsp"), "rb") as f:
            want = f.read()
    got = getattr(o, "saved", b"")
    if got != want:
        return ["gnutls-cli saved %d bytes of OCSP response, wanted %s" % (
            len(got), "the %d bytes of %s.ocsp" % (len(want), case.saved) if want else "none")]
    return []


def run_case(case, echo, pems):
    if case.rev_leaf:
        return run_rev_case(case, echo, pems)
    port = base.free_port()
    name = container_name()
    mount = "%s:/pki:ro,z" % pems
    now = str(int(time.time()))
    if case.role == "client":
        srv = ["gnutls-serv", "--echo", "-p", str(port), "--x509certfile", "/pki/%s-leaf.pem" % case.kind,
               "--x509keyfile", "/pki/%s-key.pem" % case.kind, "--priority", case.priority]
        if not case.cert_request and not case.client_auth:
            srv += ["-a"]
        if case.client_auth:
            # --verify-client-cert ends a handshake whose client chain does not verify against
            # --x509cafile; --require-client-cert ends one without a chain.
            srv += ["--x509cafile", "/pki/%s-ca.pem" % case.client_ca, "--verify-client-cert"]
            if case.client_auth == "require":
                srv += ["--require-client-cert"]
        srv += case.theirs
        fd, path = tempfile.mkstemp(prefix="gtls-gnutls-serv.")
        os.close(fd)
        try:
            so, se = base.open_streams(path)
            with so, se:
                proc = subprocess.Popen(lifetime.command(ENGINE, IMAGE, srv, base.LIFETIME,
                                                         ["--network", "host", "-v", mount], name),
                                        stdout=so, stderr=se)
            try:
                if not base.wait_listening(port, proc):
                    return Outcome(False, "gnutls-serv did not start listening")
                ours = [echo, "client", "--server-name", case.server_name, "--time", now,
                        "--ca", os.path.join(PKI, case.kind + "-ca.der")]
                if case.key_update:
                    ours += ["--key-update", "--expect", "hello\nhello"]
                if case.resumed is not None:
                    ours += ["--resume"]
                ours += base.ours_auth_args(case) + case.ours + ["127.0.0.1", str(port)]
                try:
                    r = subprocess.run(ours, capture_output=True, text=True, timeout=CASE_TIMEOUT)
                    ours_text, rc = r.stdout + r.stderr, r.returncode
                except subprocess.TimeoutExpired:
                    ours_text, rc = "(our client was still waiting)", 1
            finally:
                subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            theirs = base.read_streams(path)
        finally:
            for p in (path, path + ".err"):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        o = Outcome(rc == 0, "" if rc == 0 else ours_text.replace("\n", " ").strip(), ours_text, theirs)
        o.every = [base.parse_ours(ours_text, i) for i in range(len(re.findall(r"^ok suite=", ours_text, re.M)))]
        return o

    # gnutls-cli dials; this library serves.
    ours = [echo, "server", "--time", now, "--chain", os.path.join(PKI, case.kind + "-leaf.der"),
            "--key", os.path.join(PKI, case.kind + "-leaf.pkcs8"), "--name", KINDS[case.kind]]
    if case.resumed is not None:
        ours += ["--tickets", "1", "--connections", "2"]
    ours += base.ours_auth_args(case) + case.ours + [str(port)]
    ours_proc = subprocess.Popen(ours, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    typist = None
    out, err, theirs = "", "", ""
    try:
        if not base.wait_listening(port, ours_proc):
            out, err = ours_proc.communicate(timeout=5) if ours_proc.poll() is not None else ("", "")
            return Outcome(False, "our server did not start listening: " + (out + err).replace("\n", " "))
        cli = ["gnutls-cli", "-V", "-p", str(port), "--x509cafile", "/pki/%s-ca.pem" % case.kind,
               "--sni-hostname", case.server_name, "--verify-hostname", case.verify_name or case.server_name,
               "--priority", case.priority]
        if case.resumed is not None:
            cli += ["-r"] + (["--waitresumption"] if case.version == "13" else [])
        if case.key_update:
            cli += ["--inline-commands"]
        if case.renegotiate:
            cli += ["-e"]
        if case.client_id:
            cli += ["--x509certfile", "/pki/%s-leaf.pem" % case.client_id,
                    "--x509keyfile", "/pki/%s-key.pem" % case.client_id]
        if case.pha:
            cli += ["--post-handshake-auth"]
        cli += case.theirs + ["127.0.0.1"]
        typist = base.Typist(lifetime.command(ENGINE, IMAGE, cli, base.LIFETIME,
                                              ["-i", "--network", "host", "-v", mount], name))

        def received(word):
            pat = re.compile(r"Simple Client Mode:[\s\S]*Received\[\d+\]: %s" % re.escape(word))
            return lambda t: pat.search(t) is not None
        steps = [("hello", received("hello"))]
        if case.key_update:
            # ^rekey^ updates the key on both peers (gnutls-cli's documented inline command).
            steps += [("^rekey^", base.text_seen("Rekey was completed")), ("again", received("again"))]
        base.type_and_wait(typist, steps)
        theirs = typist.finish()
        try:
            out, err = ours_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            ours_proc.kill()
            out, err = ours_proc.communicate()
            err += "\n(our server was still waiting)"
    finally:
        subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
        if ours_proc.poll() is None:
            ours_proc.kill()
            ours_proc.wait()
    ours_text = out + err
    if ours_proc.returncode != 0:
        return Outcome(False, ours_text.replace("\n", " ").strip() + " | gnutls: " + theirs.replace("\n", " ")[-300:],
                       ours_text, theirs)
    o = Outcome(True, "", ours_text, theirs)
    o.every = [base.parse_ours(out, i) for i in range(len(re.findall(r"^ok suite=", out, re.M)))]
    if "Received[5]: hello" not in theirs and "Received[6]: hello" not in theirs:
        o.ok = False
        o.detail = "the echo did not come back to gnutls-cli: " + theirs.replace("\n", " ")[-300:]
    return o


# ----------------------------------------------------------------------------------- judging

def said(theirs, label):
    """Every value GnuTLS printed after `- <label>: `."""
    return re.findall(r"^- %s: ?(.*?)\s*$" % re.escape(label), theirs, re.M)


def check_negotiated(case, o, errors):
    every = o.every
    want_conns = 2 if case.resumed is not None else 1
    if len(every) != want_conns or any(e is None for e in every):
        errors.append("our side printed %d result lines, wanted %d" % (len(every), want_conns))
        return
    first = every[0]
    theirs = o.theirs
    version = "0304" if case.version == "13" else "0303"
    for k, e in enumerate(every):
        if e.get("version") != version:
            errors.append("connection %d: version %s, wanted %s" % (k + 1, e.get("version"), version))
    versions = said(theirs, "Version")
    if not versions or any(v != ("TLS1.3" if case.version == "13" else "TLS1.2") for v in versions):
        errors.append("GnuTLS reported versions %s" % versions)
    # The suite: ours by its code, GnuTLS's by its cipher (and, under 1.2, the key exchange).
    ciphers = said(theirs, "Cipher")
    if case.version == "13":
        named = [s for s, (_, code) in SUITES13.items() if code == first["suite"]]
        if not named:
            errors.append("TLS 1.3 suite %s is not one of the three" % first["suite"])
        elif ciphers[:1] != [SUITES13[named[0]][0]]:
            errors.append("we chose %s and GnuTLS reported cipher %s" % (named[0], ciphers[:1]))
        if case.suite and first["suite"] != SUITES13[case.suite][1]:
            errors.append("suite %s, wanted %s" % (first["suite"], SUITES13[case.suite][1]))
    else:
        named = [s for s, v in SUITES12.items() if v[2] == first["suite"]]
        if not named:
            errors.append("TLS 1.2 suite %s is not one of the six" % first["suite"])
        else:
            kx, cipher = SUITES12[named[0]][0], SUITES12[named[0]][1]
            if ciphers[:1] != [cipher]:
                errors.append("we chose %s and GnuTLS reported cipher %s" % (named[0], ciphers[:1]))
            kxs = said(theirs, "Key Exchange")
            if kxs[:1] != [kx]:
                errors.append("we chose %s and GnuTLS reported key exchange %s" % (named[0], kxs[:1]))
        if case.suite and first["suite"] != SUITES12[case.suite][2]:
            errors.append("suite %s, wanted %s" % (first["suite"], SUITES12[case.suite][2]))
    # The group: GnuTLS names it in the description of a full handshake.
    desc = re.findall(r"^- Description: \(TLS1\.[23]-X\.509\)-\(ECDHE-([A-Z0-9]+)\)", theirs, re.M)
    named = [g for g, (_, code, _) in GROUPS.items() if code == first["group"]]
    if not named:
        errors.append("group %s is not one of the three" % first["group"])
    elif desc[:1] != [GROUPS[named[0]][2]]:
        errors.append("we chose group %s and GnuTLS described %s" % (named[0], desc[:1]))
    if case.group and first["group"] != GROUPS[case.group][1]:
        errors.append("group %s, wanted %s" % (first["group"], GROUPS[case.group][1]))
    if first["retried"] != case.retried:
        errors.append("retried=%d, wanted %d" % (first["retried"], case.retried))
    # The server's signature, as GnuTLS names it.
    sigs = said(theirs, "Server Signature")
    if case.scheme:
        table = SCHEMES13 if case.version == "13" else SCHEMES12
        if sigs[:1] != [table[case.scheme][2]]:
            errors.append("GnuTLS reported a %s signature, wanted %s" % (sigs[:1], table[case.scheme][2]))
    elif not sigs:
        errors.append("GnuTLS reported no server signature")
    # ALPN: ours, and GnuTLS's "Application protocol".
    for k, e in enumerate(every):
        if e["alpn"] != case.alpn:
            errors.append("connection %d: ALPN %r, wanted %r" % (k + 1, e["alpn"], case.alpn))
    protos = said(theirs, "Application protocol")
    if (protos[:1] if case.alpn else protos) != ([case.alpn] if case.alpn else []):
        errors.append("GnuTLS reported ALPN %s, wanted %r" % (protos, case.alpn))
    # Extended master secret is in every 1.2 handshake this library makes.
    if case.version == "12":
        opts = said(theirs, "Options")
        if not opts or any("extended master secret" not in x for x in opts):
            errors.append("GnuTLS did not report extended master secret: %s" % opts)


def check_resumption(case, o, errors):
    every = o.every
    if len(every) != 2 or any(e is None or "resumed" not in e for e in every):
        return   # check_negotiated has said so
    if every[0]["resumed"] != 0:
        errors.append("the first connection says it was resumed")
    want = 1 if case.resumed else 0
    if every[1]["resumed"] != want:
        errors.append("the second connection resumed=%d, wanted %d" % (every[1]["resumed"], want))
    if case.role == "client":
        if every[1]["offered"] != 1:
            errors.append("our client did not offer the session")
        n = o.theirs.count("*** This is a resumed session")
        if n != want:
            errors.append("gnutls-serv reports %d resumed sessions, wanted %d" % (n, want))
    else:
        # gnutls-cli says "This is a resumed session" when it was, and of a second handshake that was
        # a full one, only that it completed.
        if ("*** This is a resumed session" in o.theirs) != bool(want):
            errors.append("gnutls-cli %s the session was resumed" % ("did not say" if want else "said"))
        if o.theirs.count("Handshake was completed") != 2:
            errors.append("gnutls-cli did not complete both handshakes")


def client_verified(theirs, subject):
    """gnutls-serv, with --verify-client-cert, prints the client's chain and its verdict on it; a chain
    it does not trust ends the handshake."""
    return re.search(r"Subject: CN=%s\b" % re.escape(subject), theirs) is not None and \
        "- Status: The certificate is trusted." in theirs


def judge(case, o):
    """('pass'|'refused'|'fail', detail)."""
    if case.expect == "refuse":
        if o.ok:
            return "fail", "was expected to be refused and was accepted"
        sent, got = base.alerts_of(o.ours_text)
        if case.our_alert is not None and sent != case.our_alert:
            return "fail", "this side sent alert %s, wanted %s: %s" % (sent, case.our_alert, o.detail[:200])
        if case.peer_alert is not None and got != case.peer_alert:
            return "fail", "this side was sent alert %s, wanted %s: %s" % (got, case.peer_alert, o.detail[:200])
        if case.our_alert is None and case.peer_alert is None:
            return "fail", "a refusal with no alert declared for it"
        for text in case.theirs_has:
            if text not in o.theirs:
                return "fail", "GnuTLS's output does not contain %r: %s" % (text, o.theirs.replace("\n", " ")[-200:])
        for text in case.ours_has:
            if text not in o.ours_text:
                return "fail", "our output does not contain %r: %s" % (text, o.detail[:200])
        rev_errors = base.check_rev(case, o) + check_saved(case, o)
        if rev_errors:
            return "fail", "; ".join(rev_errors)
        if case.expect_auth is not None:
            m = re.search(r"peer_alert=\d+ auth=(\d+)", o.ours_text)
            if not m or int(m.group(1)) != case.expect_auth:
                return "fail", "this side reported client authentication %s, wanted %d: %s" % (
                    m.group(1) if m else "nothing", case.expect_auth, o.detail[:200])
        return "refused", "alert sent %s, received %s" % (sent, got)
    if not o.ok:
        return "fail", o.detail[:400]
    errors = []
    check_negotiated(case, o, errors)
    if case.resumed is not None:
        check_resumption(case, o, errors)
    if case.key_update:
        if case.role == "server" and "Rekey was completed" not in o.theirs:
            errors.append("gnutls-cli did not complete its key update")
        if case.role == "client" and o.theirs.count("received cmd: hello") != 2:
            errors.append("gnutls-serv did not receive the line under both keys")
    for text in case.theirs_has:
        if text not in o.theirs:
            errors.append("GnuTLS's output does not contain %r" % text)
    if case.expect_auth is not None:
        base.check_client_auth(case, o, errors, verified=client_verified)
    errors += base.check_rev(case, o) + check_saved(case, o)
    if errors:
        return "fail", "; ".join(errors)
    return "pass", ""


def read_differences():
    names = {}
    with open(DIFFERENCES) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            names[parts[0]] = parts[1] if len(parts) > 1 else ""
    return names


# ------------------------------------------------------------------------------------ plants

# name: (an interop.py plant whose edit is made here too, or (file, old, new) of its own;
#        the GnuTLS cases, by exact name, it must break). One or more per direction and version.
PLANTS = {
    "record-nonce": ("record-nonce", ["client/tls13-default-ed", "server/tls13-default-ed",
                                      "client/tls12-suite-rsa-chacha", "server/tls12-suite-rsa-chacha"]),
    "client-finished": ("client-finished", ["client/tls13-default-ed", "client/tls13-default-rsa"]),
    "server-cv-label": ("server-cv-label", ["server/tls13-default-ed", "server/tls13-default-p256"]),
    "key-update-label": ("key-update-label", ["client/tls13-key-update", "server/tls13-key-update"]),
    "alpn-failure": ("alpn-failure", ["server/tls13-refuse-alpn-no-overlap", "server/tls12-refuse-alpn-no-overlap"]),
    "no-common-scheme": ("no-common-scheme", ["server/tls13-refuse-no-common-scheme"]),
    "supported-versions": ("supported-versions", ["server/tls13-refuse-tls12-only-client"]),
    "resume-binder-transcript": ("resume-binder-transcript", ["server/tls13-resume", "server/tls13-resume-alpn",
                                                              "server/tls13-resume-retry-p256"]),
    "resume-client-binder": ("resume-client-binder", ["client/tls13-resume", "client/tls13-resume-alpn"]),
    "resume-client-binder-retry": ("resume-client-binder-retry", ["client/tls13-resume-retry-p256"]),
    "tls12-client-finished": ("tls12-client-finished", ["client/tls12-default-ed", "client/tls12-default-rsa"]),
    "tls12-ske-signed-randoms": ("tls12-ske-signed-randoms", ["client/tls12-default-p256", "client/tls12-default-rsa"]),
    "tls12-ems-required": ("tls12-ems-required", ["client/tls12-refuse-no-ems"]),
    "tls12-sentinel-only-client": ("tls12-sentinel-only-client", ["client/tls12-only-to-a-dual-server"]),
    "tls12-client-resume-master": ("tls12-client-resume-master", ["client/tls12-resume", "client/tls12-resume-by-id",
                                                                  "client/tls12-resume-alpn"]),
    "tls12-server-finished": ("tls12-server-finished", ["server/tls12-default-ed", "server/tls12-default-rsa"]),
    "tls12-server-ske-signed-randoms": ("tls12-server-ske-signed-randoms", ["server/tls12-default-p256",
                                                                            "server/tls12-default-rsa"]),
    "tls12-server-ems-required": ("tls12-server-ems-required", ["server/tls12-refuse-no-ems"]),
    "tls12-server-no-renegotiation": ("tls12-server-no-renegotiation", ["server/tls12-refuse-renegotiation"]),
    "tls12-server-sentinel-only-dual": ("tls12-server-sentinel-only-dual", ["server/tls12-only-to-a-dual-client"]),
    "tls12-server-resume-master": ("tls12-server-resume-master", ["server/tls12-resume", "server/tls12-resume-alpn",
                                                                  "server/tls12-resume-dual"]),
    "client-cv-label": ("client-cv-label", ["client/tls13-clientauth-require-ed", "server/tls13-clientauth-require-ed",
                                            "server/tls13-pha-require-ed"]),
    "tls12-client-cv-transcript": ("tls12-client-cv-transcript", ["client/tls12-clientauth-require-ed",
                                                                  "client/tls12-clientauth-require-rsa"]),
    "server-takes-refused-chain": ("server-takes-refused-chain", ["server/tls13-clientauth-refuse-unknown-ca",
                                                                  "server/tls12-clientauth-refuse-expired",
                                                                  "server/tls13-clientauth-refuse-key-usage",
                                                                  "server/tls12-clientauth-refuse-purpose"]),
    "require-alert": ("require-alert", ["server/tls13-clientauth-refuse-require-declined",
                                        "server/tls13-refuse-pha-require-declined"]),
    "server-resumed-identity": ("server-resumed-identity", ["server/tls13-clientauth-resume-require"]),
    "tls12-server-resumed-identity": ("tls12-server-resumed-identity", ["server/tls12-clientauth-resume-require"]),
    "client-resumed-identity": ("client-resumed-identity", ["client/tls13-clientauth-resume-require",
                                                            "client/tls12-clientauth-resume-require"]),
    "pha-server-transcript": ("pha-server-transcript", ["server/tls13-pha-require-ed", "server/tls13-pha-require-rsa"]),
    # Revocation and OCSP stapling (population_revocation).
    "staples-not-read": ("staples-not-read", ["client/tls13-rev-staple-good", "client/tls12-rev-staple-good",
                                              "client/tls13-rev-must-staple-stapled",
                                              "client/tls12-rev-must-staple-stapled"]),
    "client-accepts-revoked": ("client-accepts-revoked", ["client/tls13-rev-staple-revoked",
                                                          "client/tls12-rev-staple-revoked"]),
    "bad-staple-accepted": ("bad-staple-accepted", ["client/tls13-rev-staple-stale", "client/tls12-rev-staple-stale",
                                                    "client/tls13-rev-staple-unknown", "client/tls12-rev-staple-unknown"]),
    "must-staple-not-enforced": ("must-staple-not-enforced", ["client/tls13-rev-must-staple-missing",
                                                              "client/tls12-rev-must-staple-missing"]),
    "evidence-store-not-read": ("evidence-store-not-read", ["client/tls13-rev-hard-staple-and-crl",
                                                            "client/tls12-rev-hard-staple-and-crl"]),
    "staple-reported-not-sent": ("staple-reported-not-sent", ["server/tls13-rev-staple-good",
                                                              "server/tls12-rev-staple-good"]),
    "revoked-staple-withheld": ("revoked-staple-withheld", ["server/tls13-rev-staple-revoked",
                                                            "server/tls12-rev-staple-revoked"]),
    "tls12-no-certificate-status": ("tls12-no-certificate-status", ["server/tls12-rev-staple-good"]),
    "no-store-misreported": ("no-store-misreported", ["server/tls13-rev-staple-none", "server/tls12-rev-staple-none"]),
}


def plant_edit(name):
    """(file, old, new) of a plant."""
    src = PLANTS[name][0]
    if isinstance(src, tuple):
        return src
    rel, old, new, _ = base.PLANTS[src]
    return rel, old, new


def plant_problems(cases):
    problems = []
    names = {c.name for c in cases}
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
            if m not in names:
                problems.append("plant %s must break %s, which is not in the population" % (n, m))
    # One or more per direction and version.
    for role in ("client", "server"):
        for v in ("tls13-", "tls12-"):
            if not any(m.startswith("%s/%s" % (role, v)) for _, must in PLANTS.values() for m in must):
                problems.append("no plant breaks a %s %s case" % (role, v.rstrip("-")))
    try:
        with open(os.path.join(ROOT, "Makefile")) as f:
            text = f.read()
        rule = text[text.index("\ninterop-gnutls-plants:"):]
        rule = rule[:rule.index("\n\n")]
        for n in PLANTS:
            if n not in re.findall(r"[\w-]+", rule):
                problems.append("the plant %s is not run by `make interop-gnutls-plants`" % n)
    except (OSError, ValueError):
        problems.append("could not read the interop-gnutls-plants rule from the Makefile")
    return problems


def plant_run(name, args):
    if name not in PLANTS:
        print("unknown plant %r; the plants are: %s" % (name, ", ".join(sorted(PLANTS))))
        return 2
    rel, old, new = plant_edit(name)
    must = PLANTS[name][1]
    scratch, planted, why = base.build_planted(name, rel, old, new)
    pems = tempfile.mkdtemp(prefix="gtls-gnutls-pems.")
    try:
        if why:
            print(why)
            return 1
        base.make_pems(pems)
        wanted = [c for c in population() if c.name in must]
        if len(wanted) != len(must):
            print("plant %s: a case it must break is not in the population" % name)
            return 1
        status = 0
        for c in wanted:
            good = judge(c, run_case(c, args.echo, pems))
            bad = judge(c, run_case(c, planted, pems))
            if good[0] not in ("pass", "refused"):
                print("plant %s: %s fails BEFORE the plant (%s), so nothing was measured" % (name, c.name, good[1]))
                status = 1
            elif bad[0] != "fail":
                print("plant %s: %s still %s with the defect planted" % (name, c.name, bad[0].upper()))
                status = 1
            else:
                print("plant %s: %s passes, and fails with the defect planted (%s)" % (name, c.name, bad[1][:100]))
        return status
    finally:
        shutil.rmtree(pems, ignore_errors=True)
        shutil.rmtree(scratch, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--echo", default=os.path.join(ROOT, "build/linux/release/apps/examples/echo"))
    ap.add_argument("--only")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--plant")
    ap.add_argument("--anchors", action="store_true")
    args = ap.parse_args()
    cases = population()
    if args.anchors:
        problems = plant_problems(cases)
        declared = read_differences()
        problems += images_problems("gnutls")
        # The floors are what the population pins, so that a case taken out fails here and not only
        # when the gate runs: every case, and every case expected to interoperate.
        ok = sum(1 for c in cases if c.expect == "ok")
        if len(cases) != POPULATION_FLOOR or ok != PASS_FLOOR:
            problems.append("the population has %d cases, %d of them expected to interoperate; the floors are %d "
                            "and %d (a case was taken out, or a floor was not raised with a new one)"
                            % (len(cases), ok, POPULATION_FLOOR, PASS_FLOOR))
        in_code = {c.declared for c in cases if c.declared}
        for n in sorted(in_code - set(declared)):
            problems.append("difference %s is declared by a case but not in DIFFERENCES.gnutls" % n)
        for n in sorted(set(declared) - in_code):
            problems.append("difference %s is in DIFFERENCES.gnutls but no case declares it" % n)
        for p in problems:
            print("interop-gnutls: %s" % p, file=sys.stderr)
        if not problems:
            print("interop-gnutls: %d cases and %d expected to interoperate, as the floors pin; %d plants, each "
                  "applying exactly once" % (len(cases), PASS_FLOOR, len(PLANTS)))
        return 1 if problems else 0
    if args.list:
        for c in cases:
            print("%-44s %-7s %s" % (c.name, c.expect, c.priority))
        return 0
    if not os.path.exists(args.echo):
        print("interop-gnutls: %s was not built (make build/linux/release/apps/examples/echo)" % args.echo,
              file=sys.stderr)
        return 2
    why = engine_ok()
    if why:
        print("### interop-gnutls: the reference is not reachable ###\n%s" % why, file=sys.stderr)
        print("The GnuTLS interop gate was NOT run: that is not a pass.", file=sys.stderr)
        return 1
    print("reference: %s in %s (%s)" % (PIN, IMAGE, ENGINE), flush=True)
    if args.plant:
        return plant_run(args.plant, args)
    if args.only and not [c for c in cases if args.only in c.name]:
        print("interop-gnutls: --only %r matches no case" % args.only, file=sys.stderr)
        return 2
    declared = read_differences()
    in_code = {c.declared for c in cases if c.declared}
    problems = plant_problems(cases)
    for n in sorted(in_code - set(declared)):
        problems.append("difference %s is declared by a case but not in DIFFERENCES.gnutls" % n)
    for n in sorted(set(declared) - in_code):
        problems.append("difference %s is in DIFFERENCES.gnutls but no case declares it: a list that describes "
                        "nothing" % n)
    pems = tempfile.mkdtemp(prefix="gtls-gnutls-pems.")
    base.make_pems(pems)
    totals = {"client": [0, 0, 0, 0], "server": [0, 0, 0, 0]}  # cases, passed, refused, failed
    seen_declared = set()
    try:
        for c in cases:
            if args.only and args.only not in c.name:
                continue
            started = time.time()
            try:
                outcome = run_case(c, args.echo, pems)
            except subprocess.TimeoutExpired:
                outcome = Outcome(False, "timed out")
            except Exception as x:   # one case's harness failing is that case's failure, not the run's
                outcome = Outcome(False, "the harness raised %s: %s" % (type(x).__name__, x))
            verdict, detail = judge(c, outcome)
            t = totals[c.role]
            t[0] += 1
            if verdict == "pass":
                t[1] += 1
            elif verdict == "refused":
                t[2] += 1
            else:
                t[3] += 1
                problems.append("%s: %s" % (c.name, detail))
            if verdict != "fail" and c.declared:
                seen_declared.add(c.declared)
            print("%-8s %-44s %.1fs %s" % (verdict.upper(), c.name, time.time() - started,
                                           ("(" + detail + ")") if detail else ""), flush=True)
    finally:
        shutil.rmtree(pems, ignore_errors=True)
    if args.only:
        print("\nNOTE: --only ran a subset, so the population and pass floors and the declared-difference "
              "check were NOT applied: this is not a pass of the gate.")
    else:
        total = totals["client"][0] + totals["server"][0]
        passed = totals["client"][1] + totals["server"][1]
        if total < POPULATION_FLOOR or passed < PASS_FLOOR:
            problems.append("only %d cases ran and %d interoperated: the floors are %d and %d, so a population "
                            "that shrank is not a pass" % (total, passed, POPULATION_FLOOR, PASS_FLOOR))
        for n in sorted(in_code - seen_declared):
            problems.append("%s: a declared difference that no longer happens" % n)
    print()
    print("%-34s %5s %6s %7s %6s" % ("direction", "cases", "passed", "refused", "failed"))
    for role, label in (("client", "this client, gnutls-serv"), ("server", "this server, gnutls-cli")):
        t = totals[role]
        print("%-34s %5d %6d %7d %6d" % (label, t[0], t[1], t[2], t[3]))
    if problems:
        print("\n### interop-gnutls: %d problem(s) ###" % len(problems))
        for p in problems:
            print("  " + p)
        return 1
    print("\ninterop-gnutls: every case interoperated or was refused for its declared reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())
