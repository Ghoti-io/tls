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
"""Interop: this library against OpenSSL, in both roles, over loopback sockets.

    interop.py [--echo PATH] [--only SUBSTRING] [--list] [--plant NAME]

OpenSSL is not linked. It runs in a container (podman by default, or
$GHOTI_CONTAINER_ENGINE) from the image the `certificate` oracle builds
(localhost/ghoti-certificate-oracle-openssl:3.5.7, `make oracle-build` in
libs/certificate), on the host network, with `s_server` against this
library's client and `s_client` against its server. The program on this
side is examples/echo.c, so every case is a real handshake, a line of
application data echoed back, and a close_notify, on credentials from
tests/data/pki.

A population, not a sample: one case per suite, group, signature scheme,
ALPN selection, HelloRetryRequest, key update and compatibility setting, in
each direction, and a set of cases that must be refused (an old version, no
common scheme, a name that does not match, no ALPN overlap). A refusal is
counted in the denominator with the reason it was given.

TLS 1.2 is in the population for this library's client, against
`s_server -tls1_2`: each of the six suites, each group, each signature scheme
on the key kind it needs, a client with both versions enabled meeting a
server with 1.2 alone, ALPN and the server_name acknowledgement; and the
refusals: a server without extended master secret (-no_ems), a server with
TLS 1.1 at most, a server that renegotiates, no common scheme or suite, a
name that does not match and an unknown anchor. A client with TLS 1.3 alone
still refuses a 1.2 server (refuse-tls12-only).

TLS 1.2 is in the population for this library's server too, against
`s_client -tls1_2`: each suite, each group, each signature scheme on its key
kind, a server with both versions meeting a 1.2-only client and a 1.2-only
server meeting a client with both (no sentinel, which that client would
refuse), ALPN, and the
identity the client's name picks; and the refusals: a client without
extended master secret (-no_ems), a client with TLS 1.1 at most, a client
offering SHA-1 signatures alone, no common suite, a name that does not match,
no ALPN overlap, and a client that renegotiates. Each that completes also
reads the server's random from `s_client -msg`, since a client with 1.2 alone
does not check the sentinel: the sentinel is there exactly when the server
enables 1.3. A server with TLS 1.3 alone
still refuses a 1.2 client (server/refuse-tls12-only).

Resumption is in the population in both roles. This library's server issues
tickets and a first `s_client` saves its session (-sess_out); a second connection
offers it (-sess_in) and must reuse it. This library's client keeps the tickets
an `s_server` sends and offers one on a second connection, which the server
must reuse. Each suite, each group and a HelloRetryRequest, and ALPN; and the
cases in which the second connection must NOT be resumed and must still
complete (a server whose key changed, a clock too far from the client's, an
ALPN protocol not offered again, a server that is a different process) count
in the denominator as full handshakes, with the evidence that the ticket was
offered and not taken. Under TLS 1.2 too (RFC 5077, RFC 5246 section 7.3):
this library's client resumes an `s_server -tls1_2` by its ticket, and by its
session id when it sends no ticket (-no_ticket), for each suite, with ALPN and
with both versions enabled, and falls back to a full handshake with a server
that is another process; this library's server issues one ticket in the full
handshake and resumes an `s_client -tls1_2` that offers it, for each suite,
with ALPN and with both versions enabled, and gives the full handshake to a
ticket under a key it no longer has, a renamed key, a ticket older than its
lifetime, another ALPN protocol or no server_name, and no session at all to a
client that asks for no ticket.

Client authentication is in the population in both roles and both versions.
This library's server, with --client-auth require or request, takes a
certificate from `s_client -cert -key` of each key kind and of client-ca's
clientAuth leaf, goes on without one under request, and refuses each kind it
must, with its alert: none under require (certificate_required in TLS 1.3,
handshake_failure in 1.2), an unknown issuer (unknown_ca), a leaf past its
dates (certificate_expired), a leaf for another purpose or whose key may not
sign (unsupported_certificate), and one its policy callback refuses
(access_denied). Its result line names the certificate it took, which must be
the one s_client was given. This library's client presents each identity to
an `s_server -Verify` (require) or `-verify` (request) with -CAfile and
-verify_return_error, which must report verifying it, goes on with none under
request, and meets each refusal s_server gives (certificate_required or
handshake_failure, unknown_ca, certificate_expired, unsupported_certificate).
A session resumed by ticket carries the identity in both roles and versions.
Post-handshake authentication (TLS 1.3): this library's server asks an
`s_client -enable_pha` once the handshake is done (--pha), takes a
certificate, goes on without one under request, refuses none under require,
and does not ask a client that did not offer it; this library's client answers
an s_server that asks when "c" is typed.

Revocation and OCSP stapling are in the population in both roles and both
versions, on the revocation PKI tests/data/revocation-oracle (made by
tools/oracle/make-revocation-pki.sh): staples good, revoked, stale and unknown
from `s_server -status_file` to this library's client, in the soft and the
hard mode and the path and leaf scopes; must-staple; revoked servers, clients
and intermediates that only a CRL reveals, refused by this library and by
OpenSSL (-crl_check_all) alike; and `s_client -status` against this library's
server stapling from its status store (see population_revocation). Each case
also reads examples/echo's revocation line. Differences
between the two stacks that are not defects are declared in DIFFERENCES: a
disagreement that is not declared fails the run, and a declared one that no
longer happens fails it too.

  --anchors      check that every plant's text is in the tree exactly once
                 (needs no reference and no build; `make test` runs it).
  --plant NAME   build a scratch copy with a defect planted (see PLANTS),
                 and require the cases it must break to fail while the
                 unplanted build passes them. A gate that has never been
                 seen to fail may be measuring nothing.
"""

import argparse
import base64
import calendar
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import lifetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PKI = os.path.join(ROOT, "tests", "data", "pki")
# The revocation PKI (tools/oracle/make-revocation-pki.sh; its SOURCE says what each file is).
REV = os.path.join(ROOT, "tests", "data", "revocation-oracle")
REV_NAME = "server.revocation.test"
DIFFERENCES = os.path.join(HERE, "DIFFERENCES")

ENGINE = os.environ.get("GHOTI_CONTAINER_ENGINE", "podman")
IMAGE = os.environ.get("GHOTI_TLS_ORACLE_IMAGE",
                       "localhost/ghoti-certificate-oracle-openssl:3.5.7")
PIN = "OpenSSL 3.5.7"
CASE_TIMEOUT = 40
# The most any container lives, enforced inside it (lifetime.py): far past the
# longest a case keeps one, so it ends only a container nothing else will.
LIFETIME = 600
POPULATION_FLOOR = 413   # cases a full run must have run
PASS_FLOOR = 336         # and how many of them must have interoperated
EARLY_TEXT = "early data from the client\n"   # what early data carries in the early cases
EARLY_ALLOWANCE = 1000

KINDS = {
    "ed": "ed.example.com",
    "p256": "www.example.com",
    "p384": "p384.example.com",
    "rsa": "rsa.example.com",
    "mldsa44": "mldsa44.example.com",
    "mldsa65": "mldsa65.example.com",
    "mldsa87": "mldsa87.example.com",
}
# The ML-DSA identities (draft-ietf-tls-mldsa), which TLS 1.2 cannot use: the 1.2 populations take
# the others, and say by a case of their own that a 1.2 peer gets nothing from these.
PQ = ("mldsa44", "mldsa65", "mldsa87")
CLASSICAL = tuple(k for k in KINDS if k not in PQ)
# Chains whose CAs signed with SLH-DSA (tools/make-slhdsa-pki.sh): each leaf is P-256, the
# intermediate's signature is 17 KB and the root's 49 KB, and both ends of ours need their limits
# raised (--large-certificates). The name each identity carries, and what is sent after its leaf.
SLHDSA_NAMES = {"slhdsa": "www.example.com", "slhdsa-client": "client.example.com"}
SLHDSA_INTER = "slhdsa-inter"
# The client identities made for client authentication (tests/data/pki/SOURCE), each a P-256 leaf of
# client-ca naming client.example.com: one a server must take, and one each it must refuse for its
# purpose (extendedKeyUsage serverAuth alone), its key usage (no digitalSignature) and its dates.
CLIENT_FIXTURES = ["client", "client-serverauth", "client-nosign", "client-expired"]
# GTLS_ClientAuthStatus, as examples/echo prints it.
AUTH_NOT_REQUESTED, AUTH_DECLINED, AUTH_DECLINED_NONE_CONFIGURED, AUTH_AUTHENTICATED, AUTH_REFUSED = 0, 1, 2, 5, 6


def ca_of(identity):
    """The stem of the CA that issued a client identity."""
    return "client" if identity.startswith("client") else identity


def name_of(kind):
    return SLHDSA_NAMES.get(kind) or KINDS[kind]


def subject_of(identity):
    return "client.example.com" if identity.startswith("client") else name_of(identity)


def peer_hash(identity):
    """What examples/echo prints for a peer's certificate: the first 16 hex of its SHA-256."""
    with open(os.path.join(PKI, identity + "-leaf.der"), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]


def ours_auth_args(case):
    """examples/echo's options for the case's client authentication, in its role."""
    a = []
    if case.role == "client":
        if case.client_id:
            a += ["--chain", os.path.join(PKI, case.client_id + "-leaf.der"),
                  "--key", os.path.join(PKI, case.client_id + "-leaf.pkcs8")]
        if case.pha:
            a += ["--post-handshake-auth"]
        return a
    if case.client_auth and not case.pha:
        a += ["--client-auth", case.client_auth]
    if case.pha:
        a += ["--post-handshake-auth", "--pha", case.client_auth or "require"]
    if case.client_auth or case.pha:
        a += ["--ca", os.path.join(PKI, case.client_ca + "-ca.der")]
    return a


def theirs_auth_args(case):
    """OpenSSL's options for the case's client authentication: s_server's or s_client's."""
    a = []
    if case.role == "client":
        if case.client_auth:
            a += ["-Verify" if case.client_auth == "require" else "-verify", "1"]
        if case.client_auth or case.pha:
            a += ["-CAfile", "/pki/%s-ca.pem" % case.client_ca, "-verify_return_error"]
        return a
    if case.client_id:
        a += ["-cert", "/pki/%s-leaf.pem" % case.client_id, "-key", "/pki/%s-key.pem" % case.client_id]
        if case.client_id in SLHDSA_NAMES:
            a += ["-cert_chain", "/pki/%s.pem" % SLHDSA_INTER]
    if case.pha:
        a += ["-enable_pha"]
    return a


SUITES = {  # ours -> (OpenSSL name, wire code)
    "aes128": ("TLS_AES_128_GCM_SHA256", "1301"),
    "aes256": ("TLS_AES_256_GCM_SHA384", "1302"),
    "chacha": ("TLS_CHACHA20_POLY1305_SHA256", "1303"),
}
GROUPS = {
    "x25519": ("X25519", "001d", ("X25519",)),
    "p256": ("P-256", "0017", ("prime256v1", "secp256r1", "P-256")),
    "p384": ("P-384", "0018", ("secp384r1", "P-384")),
    # RFC 10024's hybrids, TLS 1.3 alone: the 1.2 populations leave them out.
    "x25519mlkem768": ("X25519MLKEM768", "11ec", ("X25519MLKEM768",)),
    "p256mlkem768": ("SecP256r1MLKEM768", "11eb", ("SecP256r1MLKEM768",)),
    "p384mlkem1024": ("SecP384r1MLKEM1024", "11ed", ("SecP384r1MLKEM1024",)),
}
HYBRIDS = ("x25519mlkem768", "p256mlkem768", "p384mlkem1024")
SCHEMES = {  # ours -> (OpenSSL name, key kind)
    "pss256": ("rsa_pss_rsae_sha256", "rsa"),
    "pss384": ("rsa_pss_rsae_sha384", "rsa"),
    "pss512": ("rsa_pss_rsae_sha512", "rsa"),
    "p256": ("ecdsa_secp256r1_sha256", "p256"),
    "p384": ("ecdsa_secp384r1_sha384", "p384"),
    "ed25519": ("ed25519", "ed"),
    "mldsa44": ("mldsa44", "mldsa44"),
    "mldsa65": ("mldsa65", "mldsa65"),
    "mldsa87": ("mldsa87", "mldsa87"),
}
# TLS 1.2, this library's client against `s_server -tls1_2`.
SUITES12 = {  # ours -> (OpenSSL name, wire code, the key kind it needs)
    "ecdsa-aes128": ("ECDHE-ECDSA-AES128-GCM-SHA256", "c02b", "p256"),
    "ecdsa-aes256": ("ECDHE-ECDSA-AES256-GCM-SHA384", "c02c", "p256"),
    "ecdsa-chacha": ("ECDHE-ECDSA-CHACHA20-POLY1305", "cca9", "p256"),
    "rsa-aes128": ("ECDHE-RSA-AES128-GCM-SHA256", "c02f", "rsa"),
    "rsa-aes256": ("ECDHE-RSA-AES256-GCM-SHA384", "c030", "rsa"),
    "rsa-chacha": ("ECDHE-RSA-CHACHA20-POLY1305", "cca8", "rsa"),
}
SCHEMES12 = {  # ours -> (OpenSSL name, key kind); under 1.2 an ECDSA code names the hash only
    "pkcs256": ("rsa_pkcs1_sha256", "rsa"),
    "pkcs384": ("rsa_pkcs1_sha384", "rsa"),
    "pkcs512": ("rsa_pkcs1_sha512", "rsa"),
    "pss256": ("rsa_pss_rsae_sha256", "rsa"),
    "pss384": ("rsa_pss_rsae_sha384", "rsa"),
    "pss512": ("rsa_pss_rsae_sha512", "rsa"),
    "p256": ("ECDSA+SHA256", "p256"),
    "p384": ("ECDSA+SHA384", "p384"),
    "ecdsa512": ("ECDSA+SHA512", "p256"),
    "ed25519": ("ed25519", "ed"),
}

# What s_client reports as the "Peer signature type" of a TLS 1.2 ServerKeyExchange: the registry's
# name for the code.
REPORTED12 = {
    "pkcs256": "rsa_pkcs1_sha256", "pkcs384": "rsa_pkcs1_sha384", "pkcs512": "rsa_pkcs1_sha512",
    "pss256": "rsa_pss_rsae_sha256", "pss384": "rsa_pss_rsae_sha384", "pss512": "rsa_pss_rsae_sha512",
    "p256": "ecdsa_secp256r1_sha256", "p384": "ecdsa_secp384r1_sha384", "ecdsa512": "ecdsa_secp521r1_sha512",
    "ed25519": "ed25519",
}


class Case:
    def __init__(self, role, name, kind="ed", suite=None, group=None, groups=None,
                 scheme=None, alpn_ours=(), alpn_theirs=(), expect_alpn="",
                 retried=0, key_update=False, compat=False, tls12=False,
                 server_name=None, expect="ok", refusal=None, declared=None,
                 no_anchor=False, theirs_sigalgs=None, ours_sigalgs=None,
                 our_alert=None, peer_alert=None, theirs_extra=(), ours_extra=(),
                 theirs_has=(), identities=None, resume=None, theirs_lacks=(), psk_count=1,
                 resumption=None, expect_resumed=True, advance=0, second_alpn=None, second_name=None,
                 rekey=False, new_server=False, rename=False, unplanted=None,
                 early=None, replay=False, hits=None, versions=None, suite12=None, theirs_input=(),
                 expect_sni=None, expect_sentinel=None, no_session=False, client_id=None, client_auth=None,
                 client_ca=None, pha=False, expect_auth=None, rev_leaf=None, rev_issuer="inter", staple=None,
                 staple_time=False, status=True, rev_client=None, rev_has=(), rev_resume=False,
                 expect_group=None):
        self.role = role              # "client": our client, their s_server; "server": the reverse
        self.name = "%s/%s" % (role, name)
        self.kind = kind
        self.suite = suite
        self.group = group
        self.groups = groups          # what our side offers or accepts
        # The group this library must report when the case sets no group (so both sides keep their
        # defaults): what the two stacks' default policies settle on.
        self.expect_group = expect_group
        self.scheme = scheme
        self.alpn_ours = list(alpn_ours)
        self.alpn_theirs = list(alpn_theirs)
        self.expect_alpn = expect_alpn
        self.retried = retried
        self.key_update = key_update
        self.compat = compat
        # True: OpenSSL with TLS 1.2 alone (-tls1_2). "both", for this library's
        # server: s_client with 1.2 and 1.3, neither flag.
        self.tls12 = tls12
        self.server_name = server_name or name_of(kind)
        self.expect = expect          # "ok" or "refuse"
        self.refusal = refusal        # a regex the refusal must match
        self.declared = declared      # why this case differs from the RFC's answer, if it does
        self.no_anchor = no_anchor
        self.theirs_sigalgs = theirs_sigalgs
        self.ours_sigalgs = ours_sigalgs
        # What a refusal must say on this side: the alert this library sent
        # (its own result), or the alert it received. Not a regex on a string.
        self.our_alert = our_alert
        self.peer_alert = peer_alert
        self.theirs_extra = list(theirs_extra)
        self.ours_extra = list(ours_extra)
        self.theirs_has = list(theirs_has)     # text the peer's output must contain
        self.identities = identities           # kinds this library's server holds, default first
        # "ticket": s_client offers a session ticket a first connection to
        # an OpenSSL s_server gave it (-sess_in); "early": and early data too
        # (-early_data). This library's server issues no tickets and accepts
        # no early data, so it must answer with a full handshake.
        self.resume = resume
        self.theirs_lacks = list(theirs_lacks)  # text the peer's output must not contain
        # How many messages of OpenSSL's trace carry its psk extension: the
        # ClientHello, and the second one after a HelloRetryRequest when OpenSSL
        # keeps the PSK in it. A ServerHello that selected one would add a message.
        self.psk_count = psk_count
        # A real resumption (see the docstring): "yes" when the second
        # connection must reuse the first's ticket, "no" when it must be a full
        # handshake that still completes, with how the ticket is made not to
        # qualify: a key that changed (rekey), a server clock `advance` seconds
        # ahead, a server that is another process (new-server, client role),
        # an ALPN list for the second connection (second_alpn), a name for it
        # (second_name).
        self.resumption = resumption
        self.expect_resumed = expect_resumed
        self.advance = advance
        self.second_alpn = second_alpn
        self.second_name = second_name
        self.rekey = rekey
        self.new_server = new_server
        self.rename = rename            # the server's key keeps its bytes and takes a new name
        self.unplanted = unplanted      # why no interop plant can break this case, if none can
        # Early data (0-RTT), a resumption whose second connection also sends
        # data ahead of the server's answer: "accepted" or "rejected", for the
        # last connection. `replay` adds a third connection that offers the
        # first's ticket again, so the second is the first use of it (accepted)
        # and the third a replay (rejected; the ticket is still good).
        self.early = early
        self.replay = replay
        self.hits = hits                # the session cache hits OpenSSL's s_server must count, when not the default
        # The versions this library's client enables ("12", "13,12"; None for its default, 1.3 alone),
        # the TLS 1.2 suite it offers alone, what is typed into s_server once the handshake is done
        # (each a line, after a pause), and whether the server must have acknowledged the name.
        self.versions = versions
        self.suite12 = suite12
        self.theirs_input = list(theirs_input)   # (line, what s_server prints before it is typed)
        self.expect_sni = expect_sni
        # This library's server under 1.2: True when the last eight bytes of its random must be the
        # TLS 1.2 downgrade sentinel, False when they must not be, read from `s_client -msg`.
        self.expect_sentinel = expect_sentinel
        # This library's server under 1.2, to an s_client that asks for no tickets: the first connection
        # leaves s_client no session to save (no ticket, and an empty session id), so the second offers
        # none, and that no session was saved is checked.
        self.no_session = no_session
        # Client authentication. `client_id` is the identity the client holds (a key kind, or one of
        # CLIENT_FIXTURES): this library's client in the client role, s_client's -cert/-key in the
        # server role. `client_auth` is the server's mode, "request" or "require" (s_server -verify or
        # -Verify; this library's --client-auth, or its --pha when `pha`), and `client_ca` the anchor the server checks the client's
        # certificate against (by default the identity's own CA). `pha`: the server asks after the
        # handshake instead (RFC 8446 section 4.6.2). `expect_auth` is the status this library's side
        # must report (GTLS_ClientAuthStatus as a number), for each connection; None leaves it unread.
        self.client_id = client_id
        self.client_auth = client_auth
        self.client_ca = client_ca or (ca_of(client_id) if client_id else "client")
        self.pha = pha
        self.expect_auth = expect_auth
        # Revocation and stapling (tests/data/revocation-oracle; population_revocation). `rev_leaf` is the
        # server's leaf there and `rev_issuer` the CA that issued it, which the chain carries; `staple`
        # the OCSP response the server staples (s_server -status_file, or this library's --staple);
        # `staple_time` sets this library's store at the staple's own thisUpdate (--staple-time), so a
        # response that is stale now is still taken, and then withheld; `status` is whether s_client
        # asks for a staple (-status); `rev_client` the client's leaf, which the server checks;
        # `rev_has` what this library's revocation line (examples/echo's `rev`) must contain, for
        # each connection; `rev_resume`: this library's server serves two connections, and s_client
        # offers the first's session on the second.
        self.rev_leaf = rev_leaf
        self.rev_issuer = rev_issuer
        self.staple = staple
        self.staple_time = staple_time
        self.status = status
        self.rev_client = rev_client
        # Each a text for the first connection's line, or (k, text) for connection k (from 1).
        self.rev_has = [t if isinstance(t, tuple) else (1, t) for t in rev_has]
        self.rev_resume = rev_resume
        if rev_leaf:
            self.server_name = REV_NAME


def population():
    cases = []
    for role in ("client", "server"):
        for kind in KINDS:
            # Both stacks put X25519MLKEM768 first by default, and both send a share for it.
            cases.append(Case(role, "default-%s" % kind, kind=kind, expect_group="x25519mlkem768"))
        for s in SUITES:
            cases.append(Case(role, "suite-%s" % s, suite=s))
        for g in GROUPS:
            cases.append(Case(role, "group-%s" % g, group=g))
        for s, (_, kind) in SCHEMES.items():
            cases.append(Case(role, "scheme-%s" % s, kind=kind, scheme=s))
        for g in ("p256", "p384") + HYBRIDS:
            cases.append(Case(role, "retry-%s" % g, group=g, groups=["x25519", g], retried=1))
        cases.append(Case(role, "retry-aes256", group="p256", groups=["x25519", "p256"],
                          suite="aes256", retried=1))
        # The default group policy against a peer that lists X25519MLKEM768 behind X25519.
        if role == "client":
            # s_server prefers X25519, the default client's second share: no retry. The two are
            # separate tuples ("/"): within one tuple OpenSSL 3.5 takes the client's order.
            cases.append(Case(role, "default-to-x25519-first", theirs_extra=["-groups", "X25519/X25519MLKEM768"],
                              expect_group="x25519"))
        else:
            # s_client shares X25519 alone; the default server ranks the hybrid first and retries for it.
            cases.append(Case(role, "default-retries-for-hybrid", theirs_extra=["-groups", "X25519:X25519MLKEM768"],
                              retried=1, expect_group="x25519mlkem768"))
        cases.append(Case(role, "alpn-h2", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"],
                          expect_alpn="h2"))
        cases.append(Case(role, "alpn-second", alpn_ours=["http/1.1"], alpn_theirs=["h2", "http/1.1"],
                          expect_alpn="http/1.1"))
        if role == "client":
            # signature_algorithms_cert: the p256 chain's CA signs with ECDSA P-256 SHA-256. Listed,
            # the path passes; with only P-384's code listed (under 1.3 it names the curve) s_server
            # finds no chain to send and refuses (see the TLS 1.2 cases).
            cases.append(Case(role, "sigalgs-cert-listed", kind="p256",
                              ours_extra=["--sigalgs-cert", "p256,ed25519"]))
            cases.append(Case(role, "refuse-sigalgs-cert-unlisted", kind="p256",
                              ours_extra=["--sigalgs-cert", "p384,ed25519"], expect="refuse", peer_alert=40,
                              theirs_has=["no suitable signature algorithm"]))
        if role == "client":   # OpenSSL's server list wins over ours
            cases.append(Case(role, "alpn-server-order", alpn_ours=["http/1.1", "h2"],
                              alpn_theirs=["h2", "http/1.1"], expect_alpn="h2"))
        else:                  # and this library's server list wins over OpenSSL's client's
            cases.append(Case(role, "alpn-server-order", alpn_ours=["h2", "http/1.1"],
                              alpn_theirs=["http/1.1", "h2"], expect_alpn="h2"))
        cases.append(Case(role, "alpn-silent-client" if role == "server" else "alpn-silent-server",
                          alpn_ours=[] if role == "server" else ["h2"],
                          alpn_theirs=["h2"] if role == "server" else [],
                          expect_alpn=""))
        cases.append(Case(role, "key-update", key_update=True,
                          theirs_has=["KEYUPDATE"] if role == "server" else []))
        cases.append(Case(role, "compat", compat=True))
        cases.append(Case(role, "everything-chacha-p384-retry", kind="p384", suite="chacha",
                          group="p384", groups=["x25519", "p384"], retried=1, scheme="p384",
                          alpn_ours=["h2"], alpn_theirs=["h2"], expect_alpn="h2", key_update=True))
        # The refusals, each with the alert this side sent or was sent.
        if role == "client":
            cases.append(Case(role, "refuse-tls12-only", tls12=True, expect="refuse", peer_alert=70))
            cases.append(Case(role, "refuse-no-common-scheme", theirs_sigalgs="rsa_pss_rsae_sha256",
                              ours_sigalgs="ed25519", kind="ed", expect="refuse", peer_alert=40))
        else:
            cases.append(Case(role, "refuse-tls12-only", tls12=True, expect="refuse", our_alert=70))
            cases.append(Case(role, "refuse-no-common-scheme", theirs_sigalgs="rsa_pss_rsae_sha256",
                              ours_sigalgs="ed25519", kind="ed", expect="refuse", our_alert=40))
    cases += population12()
    cases += population_slhdsa()
    cases += population_client_auth()
    cases += population_revocation()
    cases.append(Case("client", "refuse-wrong-name", server_name="other.example.com", expect="refuse",
                      our_alert=42))
    cases.append(Case("client", "refuse-unknown-anchor", no_anchor=True, expect="refuse", our_alert=48))
    cases.append(Case("server", "refuse-wrong-name", expect="refuse",
                      theirs_extra=["-verify_hostname", "other.example.com"], peer_alert=42))
    cases.append(Case("server", "refuse-alpn-no-overlap", alpn_ours=["h2"], alpn_theirs=["spdy/3"],
                      expect="refuse", our_alert=120))
    # Which of the server's identities the client's name picks, seen by the
    # certificate OpenSSL verifies the name against.
    for name, kind, ids in (("sni-first", "ed", ["ed", "rsa"]), ("sni-second", "rsa", ["ed", "rsa"]),
                            ("sni-third", "p256", ["ed", "rsa", "p256"])):
        cases.append(Case("server", name, kind=kind, identities=ids))
    cases.append(Case("server", "sni-default", kind="ed", server_name="unknown.example.org",
                      identities=["ed", "rsa"]))
    cases.append(Case("client", "refuse-alpn-no-overlap", alpn_ours=["h2"], alpn_theirs=["spdy/3"],
                      expect="refuse", peer_alert=120))
    # A client that offers a session ticket (pre_shared_key) and early data to
    # a server that issues neither: RFC 8446 section 4.2.11 says to fall back
    # to a full handshake, and the early-data records are skipped (4.2.10).
    # The evidence that the offer was made is OpenSSL's own trace of its
    # ClientHello; that it was not taken is "New" and not "Reused".
    full = ["New, TLSv1.3"]
    cases.append(Case("server", "psk-ticket-fallback", resume="ticket",
                      theirs_has=["extension_type=psk(41)"] + full,
                      theirs_lacks=["Reused, TLSv1.3"]))
    cases.append(Case("server", "early-data-fallback", resume="early",
                      theirs_has=["extension_type=psk(41)", "extension_type=early_data",
                                  "Early data was rejected"] + full,
                      theirs_lacks=["Reused, TLSv1.3", "early data from the client"]))
    cases.append(Case("server", "early-data-fallback-retry", resume="early", group="p256",
                      groups=["x25519", "p256"], retried=1,
                      theirs_has=["extension_type=psk(41)", "extension_type=early_data", "Early data was rejected"] + full,
                      theirs_lacks=["Reused, TLSv1.3"]))
    # A retry in which OpenSSL keeps the PSK in the second ClientHello (the
    # ticket is for SHA-384, so only a SHA-384 suite can use it again; with
    # AES-128 OpenSSL drops it, which is why the case above sees one psk), so
    # the server meets a refreshed pre_shared_key and no early_data.
    cases.append(Case("server", "early-data-fallback-refresh", resume="early", group="p256",
                      groups=["x25519", "p256"], retried=1, suite="aes256", psk_count=2,
                      theirs_has=["extension_type=psk(41)", "extension_type=early_data",
                                  "Early data was rejected"] + full,
                      theirs_lacks=["Reused, TLSv1.3"]))
    # Resumption, in both roles: the second connection reuses the first's ticket.
    for role in ("client", "server"):
        for s in SUITES:
            cases.append(Case(role, "resume-suite-%s" % s, suite=s, resumption="yes"))
        for g in GROUPS:
            cases.append(Case(role, "resume-group-%s" % g, group=g, resumption="yes"))
        cases.append(Case(role, "resume-retry-p256", group="p256", groups=["x25519", "p256"], retried=1,
                          resumption="yes"))
        cases.append(Case(role, "resume-retry-p384-aes256", group="p384", groups=["x25519", "p384"], suite="aes256",
                          retried=1, resumption="yes"))
        cases.append(Case(role, "resume-alpn", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"],
                          expect_alpn="h2", resumption="yes"))
    # ... and where it must not, and the handshake must still complete in full.
    cases.append(Case("server", "resume-refused-rekey", resumption="no", expect_resumed=False, rekey=True,
                      unplanted="a ticket under a key the server no longer has is refused by the key lookup and "
                                "by the AEAD alike, so removing either leaves the other; tools/controls.sh plants "
                                "the unit tests"))
    cases.append(Case("server", "resume-refused-key-name", resumption="no", expect_resumed=False, rename=True))
    cases.append(Case("server", "resume-refused-clock", resumption="no", expect_resumed=False, advance=100))
    cases.append(Case("server", "resume-refused-alpn", resumption="no", expect_resumed=False,
                      alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"], second_alpn=["http/1.1"],
                      expect_alpn="http/1.1"))
    cases.append(Case("server", "resume-refused-name", resumption="no", expect_resumed=False, second_name=""))
    cases.append(Case("client", "resume-refused-new-server", resumption="no", expect_resumed=False,
                      new_server=True))
    # Early data, in both roles: the second connection sends bytes ahead of
    # the server's answer. It must be accepted, or refused with the handshake
    # still completing (and, in the client's case, the bytes sent again as
    # ordinary data). The evidence is OpenSSL's own: "Early data was accepted"
    # or "rejected" from s_client, and the early data an s_server received.
    for role in ("client", "server"):
        for s in SUITES:
            cases.append(Case(role, "early-suite-%s" % s, suite=s, resumption="yes", early="accepted"))
        for g in GROUPS:
            cases.append(Case(role, "early-group-%s" % g, group=g, resumption="yes", early="accepted"))
        cases.append(Case(role, "early-alpn", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"],
                          expect_alpn="h2", resumption="yes", early="accepted"))
        cases.append(Case(role, "early-compat", compat=True, resumption="yes", early="accepted"))
        if role == "server":
            cases.append(Case(role, "early-retry", group="p256", groups=["x25519", "p256"], retried=1,
                              resumption="yes", early="rejected"))
        else:
            # OpenSSL's server takes a ticket out of its cache when it sees early data offered with it, so
            # the second ClientHello of a retry finds none and the handshake is a full one.
            cases.append(Case(role, "early-retry", group="p256", groups=["x25519", "p256"], retried=1,
                              resumption="no", expect_resumed=False, early="rejected", hits=1))
        cases.append(Case(role, "early-replay", resumption="yes", early="rejected", replay=True))
    cases.append(Case("client", "early-refused-new-server", resumption="no", expect_resumed=False,
                      new_server=True, early="rejected"))
    cases.append(Case("server", "early-refused-callback", resumption="yes", early="rejected",
                      ours_extra=["--replay", "reject"]))
    cases.append(Case("server", "early-refused-alpn", resumption="yes", early="rejected",
                      alpn_ours=["http/1.1", "h2"], alpn_theirs=["h2"], second_alpn=["http/1.1", "h2"],
                      expect_alpn="http/1.1"))
    cases.append(Case("server", "early-refused-clock", resumption="no", expect_resumed=False, advance=100,
                      early="rejected"))
    cases.append(Case("server", "early-refused-rekey", resumption="no", expect_resumed=False, rekey=True,
                      early="rejected",
                      unplanted="a ticket under a key the server no longer has is refused by the key lookup and by "
                                "the AEAD alike (see resume-refused-rekey)"))
    return cases


def population12():
    """This library's client with TLS 1.2 enabled, against `s_server -tls1_2`."""
    cases = []

    def c12(name, **kw):
        kw.setdefault("versions", "12")
        kw.setdefault("tls12", True)   # s_server -tls1_2
        cases.append(Case("client", "tls12-" + name, **kw))
    for kind in CLASSICAL:
        c12("default-%s" % kind, kind=kind)
        # Both versions enabled, a server that has only 1.2: the case refuse-tls12-only refuses
        # for a client with 1.3 alone, and this one completes in 1.2.
        c12("dual-%s" % kind, kind=kind, versions="13,12")
    for s, (_, _, kind) in SUITES12.items():
        c12("suite-%s" % s, kind=kind, suite12=s)
    for g in GROUPS:
        if g not in HYBRIDS:
            c12("group-%s" % g, group=g)
    for s, (ossl, kind) in SCHEMES12.items():
        c12("scheme-%s" % s, kind=kind, scheme=s, theirs_sigalgs=ossl)
    # Under 1.2 the ECDSA code is the hash alone, so a P-384 key signs with ecdsa_secp256r1_sha256.
    c12("scheme-p256-on-p384-key", kind="p384", scheme="p256", theirs_sigalgs="ECDSA+SHA256")
    c12("alpn-h2", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"], expect_alpn="h2")
    c12("alpn-server-order", alpn_ours=["http/1.1", "h2"], alpn_theirs=["h2", "http/1.1"], expect_alpn="h2")
    c12("alpn-silent-server", alpn_ours=["h2"], expect_alpn="")
    c12("everything-rsa-chacha-p384", kind="rsa", suite12="rsa-chacha", group="p384", scheme="pss384",
        theirs_sigalgs="rsa_pss_rsae_sha384", alpn_ours=["h2"], alpn_theirs=["h2"], expect_alpn="h2")
    # The name: s_server acknowledges it only when it has a second identity to choose by it.
    c12("sni-silent", kind="rsa", expect_sni=0)
    c12("sni-acknowledged", kind="rsa", expect_sni=1,
        theirs_extra=["-servername", KINDS["rsa"], "-cert2", "/pki/rsa-leaf.pem", "-key2", "/pki/rsa-key.pem"])
    # A 1.2-only client and a server with both versions: s_server answers 1.2 with the TLS 1.2
    # downgrade sentinel in its random (RFC 8446 section 4.1.3), which a client that offered 1.2
    # alone takes as what it is.
    c12("only-to-a-dual-server", tls12=False)
    c12("only-to-a-dual-server-rsa", kind="rsa", tls12=False)
    # signature_algorithms_cert under 1.2: the rsa chain's CA signs with PKCS#1 SHA-256.
    # Unlisted, s_server refuses first: it reads signature_algorithms_cert when it picks its chain and
    # has none to offer ("no suitable signature algorithm"), so this client's own refusal of such a
    # path is reached only in the unit tests. The case shows OpenSSL read the extension as sent.
    c12("sigalgs-cert-listed", kind="rsa", ours_extra=["--sigalgs-cert", "pkcs256"])
    c12("refuse-sigalgs-cert-unlisted", kind="rsa", ours_extra=["--sigalgs-cert", "pss256,pkcs384"],
        expect="refuse", peer_alert=40, theirs_has=["no suitable signature algorithm"])
    # A name the server has no identity for: s_server warns unrecognized_name (RFC 6066 section 3), in
    # the clear after its ServerHello, at the warning level unless told -servername_fatal, and carries
    # on with its default identity. Under 1.2 the warning is ignored and the handshake completes.
    c12("sni-mismatch-warning", kind="rsa", expect_sni=0,
        theirs_extra=["-servername", "other.example.com", "-cert2", "/pki/rsa-leaf.pem",
                      "-key2", "/pki/rsa-key.pem"])
    # The refusals, each with the alert this side sent or was sent.
    c12("refuse-no-ems", theirs_extra=["-no_ems"], expect="refuse", our_alert=40)
    # A server with TLS 1.1 at most. It refuses first, so no 1.1 ServerHello reaches the client (its
    # refusal of one is in the unit tests): a 1.2-only hello offers no suite 1.1 can use, and a hello
    # that also offers 1.3 lists no version the server has.
    c12("refuse-tls11-server", tls12=False, theirs_extra=["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"],
        expect="refuse", peer_alert=40, theirs_has=["no shared cipher"])
    c12("refuse-tls11-server-dual", versions="13,12", tls12=False,
        theirs_extra=["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"], expect="refuse", peer_alert=70,
        theirs_has=["unsupported protocol"])
    # A server that renegotiates ("r" typed into s_server sends a HelloRequest): the client answers with
    # a warning no_renegotiation (RFC 5246 section 7.2.2), which OpenSSL reports, and OpenSSL then ends
    # the connection with handshake_failure, which RFC 5246 section 7.4.1.1 leaves to the server.
    c12("refuse-renegotiation", theirs_input=[("r", "CIPHER is"), ("olleh", "no renegotiation")], expect="refuse", our_alert=0, peer_alert=40,
        theirs_has=["no renegotiation"])
    c12("refuse-no-common-scheme", kind="rsa", scheme="ed25519", expect="refuse", peer_alert=40)
    c12("refuse-no-common-suite", kind="rsa", suite12="ecdsa-aes128", expect="refuse", peer_alert=40)
    c12("refuse-wrong-name", server_name="other.example.com", expect="refuse", our_alert=42)
    c12("refuse-unknown-anchor", no_anchor=True, expect="refuse", our_alert=48)
    # Resumption under 1.2 (RFC 5077, RFC 5246 section 7.3): the client keeps the ticket s_server sends,
    # or, from a server that sends none (-no_ticket), the session id it issued, and offers it on the
    # second connection, which s_server must resume (its session cache hits count the resumptions).
    for s, (_, _, kind) in SUITES12.items():
        c12("resume-suite-%s" % s, kind=kind, suite12=s, resumption="yes")
    c12("resume-by-id", theirs_extra=["-no_ticket"], resumption="yes")
    c12("resume-alpn", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"], expect_alpn="h2",
        resumption="yes")
    # A client with both versions keeps a 1.2 session and offers it again, its ticket beside 1.3.
    c12("resume-dual", versions="13,12", resumption="yes")
    # ... and where it must not: a server that is another process, with ticket keys and a cache of its own.
    c12("resume-refused-new-server", resumption="no", expect_resumed=False, new_server=True)
    c12("resume-refused-new-server-by-id", theirs_extra=["-no_ticket"], resumption="no", expect_resumed=False,
        new_server=True)
    return cases + population12_server()


def population_slhdsa():
    """Chains signed with SLH-DSA in both versions: each side verifies the other's server chain.
    A client's such chain cannot authenticate, because no signature list names its signatures: this
    library's server refuses s_client's, which OpenSSL withholds under 1.3 and sends under 1.2."""
    cases = []
    large = ["--large-certificates"]
    for v in ("13", "12"):
        extra = {"versions": "12", "tls12": True} if v == "12" else {}
        for role in ("client", "server"):
            cases.append(Case(role, "slhdsa-chain-tls%s" % v, kind="slhdsa", ours_extra=large, **extra))
        cases.append(Case("server", "refuse-slhdsa-client-chain-tls%s" % v, client_auth="require",
                          client_id="slhdsa-client", client_ca="slhdsa", expect="refuse",
                          our_alert=43 if v == "12" else 116, expect_auth=AUTH_REFUSED,
                          ours_extra=large, **extra))
    # SLH-DSA's handshake schemes (draft-reddy-tls-slhdsa) listed beside a classical one. OpenSSL
    # has no TLS code point for them, so what it can show is that it passes over them: in our
    # ClientHello against s_server, and in our CertificateRequest to s_client.
    listed = large + ["--sigalgs", "slhdsa-sha2-128s,slhdsa-shake-256f,ed25519"]
    cases.append(Case("client", "slhdsa-schemes-offered", ours_extra=listed))
    cases.append(Case("server", "slhdsa-schemes-requested", client_auth="require", client_id="ed",
                      client_ca="ed", expect_auth=AUTH_AUTHENTICATED, ours_extra=listed))
    return cases


def population_client_auth():
    """Client authentication, in both roles and both versions (RFC 8446 sections 4.3.2, 4.4.2 and
    4.6.2; RFC 5246 section 7.4.4): each key kind as the client's identity, a server that requests
    and one that requires, a client with no identity, each reason a server refuses a certificate,
    resumption carrying the identity, and post-handshake authentication."""
    cases = []
    A = AUTH_AUTHENTICATED
    for v in ("13", "12"):
        prefix = "clientauth-" if v == "13" else "tls12-clientauth-"
        req_none_alert = 116 if v == "13" else 40   # certificate_required; handshake_failure

        def c(role, name, **kw):
            if v == "12":
                kw.setdefault("versions", "12")
                kw.setdefault("tls12", True)
            cases.append(Case(role, prefix + name, **kw))
        # This library's server; s_client presents the identity.
        for ident in list(KINDS if v == "13" else CLASSICAL) + ["client"]:
            c("server", "require-%s" % ident, client_auth="require", client_id=ident, expect_auth=A)
        c("server", "request-ed", client_auth="request", client_id="ed", expect_auth=A)
        c("server", "request-declined", client_auth="request", expect_auth=AUTH_DECLINED)
        c("server", "refuse-require-declined", client_auth="require", expect="refuse",
          our_alert=req_none_alert, expect_auth=AUTH_REFUSED)
        c("server", "refuse-unknown-ca", client_auth="require", client_id="ed", client_ca="p256",
          expect="refuse", our_alert=48, expect_auth=AUTH_REFUSED)
        c("server", "refuse-expired", client_auth="require", client_id="client-expired", expect="refuse",
          our_alert=45, expect_auth=AUTH_REFUSED)
        c("server", "refuse-purpose", client_auth="require", client_id="client-serverauth", expect="refuse",
          our_alert=43, expect_auth=AUTH_REFUSED)
        c("server", "refuse-key-usage", client_auth="require", client_id="client-nosign", expect="refuse",
          our_alert=43, expect_auth=AUTH_REFUSED)
        c("server", "refuse-policy", client_auth="request", client_id="client", ours_extra=["--refuse-peer"],
          expect="refuse", our_alert=49, expect_auth=AUTH_REFUSED)
        c("server", "resume-require", client_auth="require", client_id="ed", resumption="yes",
          expect_auth=[A, A])
        # This library's client holds the identity; s_server asks for it (-verify, -Verify).
        for ident in list(KINDS if v == "13" else CLASSICAL) + ["client"]:
            c("client", "require-%s" % ident, client_auth="require", client_id=ident, expect_auth=A)
        c("client", "request-ed", client_auth="request", client_id="ed", expect_auth=A)
        c("client", "request-no-identity", client_auth="request", expect_auth=AUTH_DECLINED_NONE_CONFIGURED)
        c("client", "not-requested", client_id="ed", expect_auth=AUTH_NOT_REQUESTED)
        c("client", "refuse-require-no-identity", client_auth="require", expect="refuse",
          peer_alert=req_none_alert, expect_auth=AUTH_DECLINED_NONE_CONFIGURED)
        c("client", "refuse-unknown-ca", client_auth="require", client_id="ed", client_ca="p256",
          expect="refuse", peer_alert=48)
        c("client", "refuse-expired", client_auth="require", client_id="client-expired", expect="refuse",
          peer_alert=45)
        c("client", "refuse-purpose", client_auth="require", client_id="client-serverauth", expect="refuse",
          peer_alert=43)
        c("client", "resume-require", client_auth="require", client_id="ed", resumption="yes",
          expect_auth=[A, A])
    # Post-handshake authentication (TLS 1.3 alone). This library's server asks once the handshake is
    # done (--pha), of an s_client that offered it (-enable_pha).
    for ident in ("ed", "rsa"):
        cases.append(Case("server", "pha-require-%s" % ident, pha=True, client_auth=None, client_id=ident,
                          expect_auth=A))
    cases.append(Case("server", "pha-request-declined", pha=True, client_auth="request",
                      expect_auth=AUTH_DECLINED))
    cases.append(Case("server", "refuse-pha-require-declined", pha=True, client_auth=None, expect="refuse",
                      our_alert=116, expect_auth=AUTH_REFUSED))
    # A client that did not offer it is not asked: the request is refused locally, not sent.
    cases.append(Case("server", "pha-not-offered", client_id="ed",
                      ours_extra=["--post-handshake-auth", "--pha", "require",
                                  "--ca", os.path.join(PKI, "ed-ca.der")],
                      expect_auth=AUTH_NOT_REQUESTED))
    # s_server asks when "c" is typed (it sends a CertificateRequest under the application keys, and
    # verifies what comes back), once our client's line has arrived; the echo is typed once the client's
    # certificate has been verified.
    for ident in ("ed", "p256"):
        cases.append(Case("client", "pha-%s" % ident, pha=True, client_id=ident, expect_auth=A,
                          theirs_input=[("c", "hello"), ("olleh", "depth=0")]))
    return cases


# Why no plant in this library can break a case: OpenSSL's verdict on a chain this side presents, from
# the CRLs OpenSSL holds. This side's revocation code takes no part in it; the case shows that the
# fixtures revoke what they say they revoke, for a second implementation.
OPENSSL_JUDGES = ("OpenSSL judges the chain this side presents, by the CRLs it holds; this library's revocation "
                  "code takes no part in it")


def population_revocation():
    """Revocation and OCSP stapling, in both roles and both versions (RFC 6066 section 8, RFC 6960,
    RFC 7633, RFC 8446 section 4.4.2.1), on the revocation PKI (tests/data/revocation-oracle).

    This library's client meets an `s_server -status_file` that staples a good, a revoked, a stale or
    an unknown response, or nothing, under the soft and the hard mode, and the path scope and the
    leaf scope; a must-staple leaf with a staple and without one; a revoked server and a revoked
    intermediate that only a CRL in its evidence store reveals; a good and a revoked leaf that only an
    OCSP response in its evidence store (--ocsp) decides; and an `s_server -crl_check_all` that
    must refuse it presenting a revoked client certificate. This library's server, with a status
    store, meets `s_client -status`, which must show the good staple and the revoked one, and none
    when the store's response is stale, when it did not ask, and on a TLS 1.2 resumption; an
    `s_client -crl_check_all` that must refuse a revoked server and a revoked intermediate; and a
    client presenting a revoked certificate, which this server must refuse with the CRL in its store.

    An OpenSSL client cannot staple its own status in a TLS 1.3 Certificate (s_client has no option
    for it), so a client's staple is not in this population: DIFFERENCES says so."""
    cases = []
    root_crl = os.path.join(REV, "root.crl")
    inter_crl = os.path.join(REV, "inter.crl")
    for v in ("13", "12"):
        prefix = "rev-" if v == "13" else "tls12-rev-"

        def c(role, name, **kw):
            kw.setdefault("rev_leaf", "server-good")
            if v == "12":
                kw.setdefault("versions", "12")
                kw.setdefault("tls12", True)
            cases.append(Case(role, prefix + name, **kw))
        # This library's client; s_server staples what it is given (-status_file).
        c("client", "staple-good", staple="server-good",
          rev_has=["summary=partly", "path=good:staple:1:0,unchecked:none:0:0,not-checked:none:0:0"])
        c("client", "staple-revoked", rev_leaf="server-revoked", staple="server-revoked", expect="refuse",
          our_alert=44, theirs_has=["SSL alert number 44"], rev_has=["path=revoked:staple:1:0,"])
        c("client", "staple-stale", staple="server-good-stale", expect="refuse", our_alert=113,
          theirs_has=["SSL alert number 113"],
          rev_has=["summary=bad-staple", "path=bad-staple:staple:1:1,"])
        c("client", "staple-unknown", staple="server-good-unknown", expect="refuse", our_alert=113,
          theirs_has=["SSL alert number 113"],
          rev_has=["summary=bad-staple", "path=bad-staple:staple:1:1,"])
        # A response about another certificate is no staple for this one.
        c("client", "staple-other-certificate", staple="server-revoked", expect="refuse", our_alert=113,
          rev_has=["summary=bad-staple", "path=bad-staple:staple:1:1,"])
        c("client", "no-staple-soft", rev_has=["summary=partly", "path=unchecked:none:0:0,unchecked:none:0:0,"])
        c("client", "no-staple-hard", ours_extra=["--revocation", "hard"], expect="refuse", our_alert=46,
          theirs_has=["SSL alert number 46"], rev_has=["summary=partly", "path=unchecked:none:0:0,"])
        # Hard mode with every certificate decided: the leaf by its staple, the intermediate by the root's CRL.
        c("client", "hard-staple-and-crl", staple="server-good",
          ours_extra=["--revocation", "hard", "--crl", root_crl],
          rev_has=["summary=checked", "path=good:staple:1:0,good:store:0:0,not-checked:none:0:0"])
        # ... and with the leaf alone in scope, the staple is enough.
        c("client", "hard-leaf-scope", staple="server-good",
          ours_extra=["--revocation", "hard", "--revocation-scope", "leaf"],
          rev_has=["summary=checked", "path=good:staple:1:0,not-checked:none:0:0,not-checked:none:0:0"])
        c("client", "hard-intermediate-unchecked", staple="server-good", ours_extra=["--revocation", "hard"],
          expect="refuse", our_alert=46, rev_has=["path=good:staple:1:0,unchecked:none:0:0,"])
        # RFC 7633: a must-staple leaf without a staple is refused in every mode, and taken with one.
        c("client", "must-staple-missing", rev_leaf="server-must-staple", expect="refuse", our_alert=113,
          theirs_has=["SSL alert number 113"], rev_has=["must_staple=1"])
        c("client", "must-staple-stapled", rev_leaf="server-must-staple", staple="server-must-staple",
          rev_has=["must_staple=1", "path=good:staple:1:0,"])
        # Revoked, as only the store's CRLs say.
        c("client", "crl-revoked-server", rev_leaf="server-revoked", ours_extra=["--crl", inter_crl],
          expect="refuse", our_alert=44, theirs_has=["SSL alert number 44"],
          rev_has=["path=revoked:store:0:0,"])
        c("client", "crl-good-server", ours_extra=["--crl", inter_crl, "--crl", root_crl],
          rev_has=["summary=checked", "path=good:store:0:0,good:store:0:0,not-checked:none:0:0"])
        c("client", "crl-revoked-intermediate", rev_leaf="server-under-revoked", rev_issuer="inter-revoked",
          ours_extra=["--crl", root_crl], expect="refuse", our_alert=44, theirs_has=["SSL alert number 44"],
          rev_has=["path=unchecked:none:0:0,revoked:store:0:0,"])
        # Decided by an OCSP response in the store, with nothing stapled (hard mode, the leaf alone).
        c("client", "ocsp-store-good", ours_extra=["--revocation", "hard", "--revocation-scope", "leaf", "--ocsp",
                                                   os.path.join(REV, "server-good.ocsp")],
          rev_has=["summary=checked", "path=good:store:0:0,"])
        c("client", "ocsp-store-revoked", rev_leaf="server-revoked",
          ours_extra=["--revocation", "hard", "--revocation-scope", "leaf", "--ocsp",
                      os.path.join(REV, "server-revoked.ocsp")],
          expect="refuse", our_alert=44, theirs_has=["SSL alert number 44"], rev_has=["path=revoked:store:0:0,"])
        # s_server checks this client's certificate against the CRLs (-crl_check_all): a revoked one is
        # refused, a good one taken.
        c("client", "client-revoked-refused", rev_client="client-revoked", expect="refuse", peer_alert=44,
          unplanted=OPENSSL_JUDGES)
        c("client", "client-good-taken", rev_client="client-good", rev_has=["summary=partly"])
        # This library's server, with a status store; s_client -status shows what was stapled.
        c("server", "staple-good", staple="server-good", theirs_has=["Cert Status: good"],
          rev_has=["staple_asked=1", "sent=sent:good,none-held:-"])
        c("server", "staple-revoked", rev_leaf="server-revoked", staple="server-revoked",
          theirs_has=["Cert Status: revoked"], rev_has=["staple_asked=1", "sent=sent:revoked,none-held:-"])
        c("server", "staple-stale-withheld", staple="server-good-stale", staple_time=True,
          theirs_has=["OCSP response: no response sent"], theirs_lacks=["Cert Status:"],
          rev_has=["staple_asked=1", "sent=stale:good,none-held:-"])
        c("server", "staple-not-asked", staple="server-good", status=False, theirs_lacks=["OCSP response"],
          rev_has=["staple_asked=0", "sent=not-asked:good,none-held:-"])
        c("server", "staple-no-store", theirs_has=["OCSP response: no response sent"],
          rev_has=["staple_asked=1", "sent=no-store:-,no-store:-"])
        # A must-staple leaf with nothing fresh to staple: the handshake goes on, and the miss is reported.
        c("server", "must-staple-missed", rev_leaf="server-must-staple",
          theirs_has=["OCSP response: no response sent"],
          rev_has=["staple_must=1", "staple_missed=1", "sent=no-store:-,no-store:-"])
        c("server", "must-staple-sent", rev_leaf="server-must-staple", staple="server-must-staple",
          theirs_has=["Cert Status: good"], rev_has=["staple_must=1", "staple_missed=0", "sent=sent:good,"])
        # s_client checks this server's path against the CRLs (-crl_check_all).
        c("server", "crl-revoked-server-refused", rev_leaf="server-revoked", theirs_extra=["-crl_check_all"],
          expect="refuse", peer_alert=44, unplanted=OPENSSL_JUDGES)
        c("server", "crl-revoked-intermediate-refused", rev_leaf="server-under-revoked", rev_issuer="inter-revoked",
          theirs_extra=["-crl_check_all"], expect="refuse", peer_alert=44, unplanted=OPENSSL_JUDGES)
        c("server", "crl-good-server-taken", theirs_extra=["-crl_check_all"], staple="server-good",
          theirs_has=["Cert Status: good"])
        # This server checks the client's chain against the CRL in its store.
        c("server", "client-revoked-refused", rev_client="client-revoked", ours_extra=["--crl", inter_crl],
          expect="refuse", our_alert=44, rev_has=["path=revoked:store:0:0,"])
        c("server", "client-good-taken", rev_client="client-good", ours_extra=["--crl", inter_crl],
          rev_has=["path=good:store:0:0,"])
    # A TLS 1.2 resumption carries no Certificate, so nothing is stapled to it (RFC 6066 section 8): the
    # first connection staples, and s_client sees no response on the second.
    cases.append(Case("server", "tls12-rev-resume-no-staple", rev_leaf="server-good", staple="server-good",
                      versions="12", tls12=True, rev_resume=True,
                      rev_has=[(1, "staple_asked=1"), (1, "sent=sent:good,none-held:-"), (2, "sent=-")]))
    return cases


def population12_server():
    """This library's server with TLS 1.2 enabled, against `s_client -tls1_2`."""
    cases = []

    def s12(name, **kw):
        kw.setdefault("versions", "12")
        kw.setdefault("tls12", True)   # s_client -tls1_2
        if kw.get("expect", "ok") == "ok":
            # OpenSSL checks the sentinel only when it offered 1.3, so its random is read instead.
            kw.setdefault("expect_sentinel", "13" in kw["versions"].split(","))
        cases.append(Case("server", "tls12-" + name, **kw))
    for kind in CLASSICAL:
        s12("default-%s" % kind, kind=kind)
        # A server with both versions and a client with 1.2 alone: 1.2, with the downgrade sentinel in
        # the server's random, which a client that offered 1.2 alone takes as what it is.
        s12("dual-%s" % kind, kind=kind, versions="13,12")
    for s, (_, _, kind) in SUITES12.items():
        s12("suite-%s" % s, kind=kind, suite12=s)
    for g in GROUPS:
        if g not in HYBRIDS:
            s12("group-%s" % g, group=g)
    for s, (ossl, kind) in SCHEMES12.items():
        s12("scheme-%s" % s, kind=kind, scheme=s, theirs_sigalgs=ossl)
    # Under 1.2 the ECDSA code is the hash alone, so a P-384 key signs with ecdsa_secp256r1_sha256.
    s12("scheme-p256-on-p384-key", kind="p384", scheme="p256", theirs_sigalgs="ECDSA+SHA256")
    # A 1.2-only server and a client with both versions: no sentinel, since this server cannot do 1.3,
    # and a client that offered 1.3 would refuse one (RFC 8446 section 4.1.3).
    s12("only-to-a-dual-client", tls12="both")
    s12("only-to-a-dual-client-rsa", kind="rsa", tls12="both")
    s12("alpn-h2", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"], expect_alpn="h2")
    s12("alpn-server-order", alpn_ours=["h2", "http/1.1"], alpn_theirs=["http/1.1", "h2"], expect_alpn="h2")
    s12("alpn-silent-client", alpn_theirs=["h2"], expect_alpn="")
    s12("everything-rsa-chacha-p384", kind="rsa", suite12="rsa-chacha", group="p384", scheme="pss384",
        theirs_sigalgs="rsa_pss_rsae_sha384", alpn_ours=["h2"], alpn_theirs=["h2"], expect_alpn="h2")
    # Which identity the client's name picks, seen by the certificate OpenSSL verifies the name against.
    for name, kind, ids in (("sni-first", "ed", ["ed", "rsa"]), ("sni-second", "rsa", ["ed", "rsa"]),
                            ("sni-third", "p256", ["ed", "rsa", "p256"])):
        s12(name, kind=kind, identities=ids, expect_sni=1)
    s12("sni-default", kind="ed", server_name="unknown.example.org", identities=["ed", "rsa"], expect_sni=0)
    # The refusals, each with the alert this side sent or was sent.
    s12("refuse-no-ems", theirs_extra=["-no_ems"], expect="refuse", our_alert=40)
    # A client with TLS 1.1 at most: no supported_versions, and a legacy_version below 1.2 (RFC 8996).
    s12("refuse-tls11-client", tls12=False, theirs_extra=["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"],
        expect="refuse", our_alert=70)
    # A client offering only SHA-1 signatures: nothing this server signs with (RFC 9155).
    s12("refuse-sha1-sigalgs", kind="rsa",
        theirs_extra=["-sigalgs", "RSA+SHA1:ECDSA+SHA1", "-cipher", "DEFAULT@SECLEVEL=0"],
        expect="refuse", our_alert=40)
    s12("refuse-no-common-suite", kind="rsa", theirs_extra=["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"],
        expect="refuse", our_alert=40)
    s12("refuse-wrong-name", theirs_extra=["-verify_hostname", "other.example.com"], expect="refuse",
        peer_alert=42)
    s12("refuse-alpn-no-overlap", alpn_ours=["h2"], alpn_theirs=["spdy/3"], expect="refuse", our_alert=120)
    # A client that renegotiates ("R" typed into s_client sends a ClientHello under the keys): the server
    # answers with a warning no_renegotiation (RFC 5746 section 4.2), and OpenSSL ends the connection.
    s12("refuse-renegotiation", theirs_input=[("R", "RENEGOTIATING")], expect="refuse", our_alert=0,
        peer_alert=40, theirs_has=["no renegotiation"])
    # Resumption under 1.2: this server issues one ticket in each full handshake, a first s_client saves
    # its session (-sess_out), and a second offers the ticket (-sess_in), which must resume. The
    # random is not read here (the trace is -trace, not -msg).
    def r12(name, **kw):
        kw.setdefault("expect_sentinel", None)
        s12(name, **kw)
    for s, (_, _, kind) in SUITES12.items():
        r12("resume-suite-%s" % s, kind=kind, suite12=s, resumption="yes")
    r12("resume-alpn", alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"], expect_alpn="h2",
        resumption="yes")
    # A server with both versions resumes a 1.2-only client in 1.2.
    r12("resume-dual", versions="13,12", resumption="yes")
    # ... and where it must not, with the handshake still completing in full and a new ticket in it.
    r12("resume-refused-rekey", resumption="no", expect_resumed=False, rekey=True,
        unplanted="a ticket under a key the server no longer has is refused by the key lookup and by "
                  "the AEAD alike (see resume-refused-rekey)")
    r12("resume-refused-key-name", resumption="no", expect_resumed=False, rename=True)
    r12("resume-refused-clock", resumption="no", expect_resumed=False, advance=100,
        ours_extra=["--ticket-lifetime", "60"])
    r12("resume-refused-alpn", resumption="no", expect_resumed=False,
        alpn_ours=["h2", "http/1.1"], alpn_theirs=["h2", "http/1.1"], second_alpn=["http/1.1"],
        expect_alpn="http/1.1")
    r12("resume-refused-name", resumption="no", expect_resumed=False, second_name="")
    # A client that asks for no ticket gets none, and the server's session id is empty: nothing to offer.
    r12("resume-none-without-tickets", resumption="no", expect_resumed=False, theirs_extra=["-no_ticket"],
        no_session=True)
    return cases


# ----------------------------------------------------------------------------- environment

def engine_ok():
    if shutil.which(ENGINE) is None:
        return "no container engine (%s)" % ENGINE
    r = subprocess.run(lifetime.command(ENGINE, IMAGE, ["openssl-version"], LIFETIME),
                       capture_output=True, text=True)
    if r.returncode != 0 or r.stdout.strip() != PIN:
        return ("the reference did not report %r: rc %d, stdout %r, stderr %r. Build the image with `make "
                "oracle-build` in libs/certificate." % (PIN, r.returncode, r.stdout.strip(), r.stderr.strip()[:200]))
    return None


def der_to_pem(path, label, out):
    with open(path, "rb") as f:
        der = f.read()
    b64 = base64.encodebytes(der).decode("ascii")
    with open(out, "w") as f:
        f.write("-----BEGIN %s-----\n%s-----END %s-----\n" % (label, b64, label))


REV_CERTS = ["root", "inter", "inter-revoked", "server-good", "server-revoked", "server-must-staple",
             "server-under-revoked", "client-good", "client-revoked"]
REV_KEYS = ["server-good", "server-revoked", "server-must-staple", "server-under-revoked", "client-good",
            "client-revoked"]
REV_CRLS = ["root", "inter", "inter-revoked"]


def make_rev_pems(directory):
    """The revocation PKI as OpenSSL reads it: rev-NAME.pem and rev-NAME.key, each response as
    rev-NAME.ocsp (DER, as -status_file takes it), and rev-ca-crls.pem, the root with every CRL, which
    -CAfile loads whole, so that -crl_check_all finds a list for every certificate of a path."""
    for n in REV_CERTS:
        der_to_pem(os.path.join(REV, n + ".der"), "CERTIFICATE", os.path.join(directory, "rev-%s.pem" % n))
    for n in REV_KEYS:
        der_to_pem(os.path.join(REV, n + ".pkcs8"), "PRIVATE KEY", os.path.join(directory, "rev-%s.key" % n))
    for f in os.listdir(REV):
        if f.endswith(".ocsp"):
            shutil.copy(os.path.join(REV, f), os.path.join(directory, "rev-" + f))
    # A server's leaf and the CA that issued it, in one file, for a server that takes its chain so.
    for leaf, issuer in (("server-good", "inter"), ("server-revoked", "inter"), ("server-must-staple", "inter"),
                         ("server-under-revoked", "inter-revoked")):
        with open(os.path.join(directory, "rev-%s-chain.pem" % leaf), "w") as out:
            for n in (leaf, issuer):
                with open(os.path.join(directory, "rev-%s.pem" % n)) as f:
                    out.write(f.read())
    bundle = os.path.join(directory, "rev-ca-crls.pem")
    der_to_pem(os.path.join(REV, "root.der"), "CERTIFICATE", bundle)
    for n in REV_CRLS:
        der_to_pem(os.path.join(REV, n + ".crl"), "X509 CRL", bundle + ".part")
        with open(bundle, "a") as out, open(bundle + ".part") as part:
            out.write(part.read())
        os.remove(bundle + ".part")


def ocsp_this_update(path):
    """The thisUpdate of a response about one certificate that says good, in seconds: of the
    GeneralizedTimes it holds (producedAt, thisUpdate, nextUpdate), the second."""
    with open(path, "rb") as f:
        der = f.read()
    times = re.findall(rb"\x18\x0f(\d{14})Z", der)
    if len(times) != 3:
        raise ValueError("%s: %d GeneralizedTimes, wanted producedAt, thisUpdate and nextUpdate"
                         % (path, len(times)))
    return calendar.timegm(time.strptime(times[1].decode(), "%Y%m%d%H%M%S"))


def make_pems(directory):
    make_rev_pems(directory)
    for kind in list(KINDS) + CLIENT_FIXTURES:
        der_to_pem(os.path.join(PKI, kind + "-leaf.der"), "CERTIFICATE", os.path.join(directory, kind + "-leaf.pem"))
        der_to_pem(os.path.join(PKI, kind + "-leaf.pkcs8"), "PRIVATE KEY", os.path.join(directory, kind + "-key.pem"))
    for kind in list(KINDS) + ["client"]:
        der_to_pem(os.path.join(PKI, kind + "-ca.der"), "CERTIFICATE", os.path.join(directory, kind + "-ca.pem"))
    for kind in SLHDSA_NAMES:
        der_to_pem(os.path.join(PKI, kind + "-leaf.der"), "CERTIFICATE", os.path.join(directory, kind + "-leaf.pem"))
        der_to_pem(os.path.join(PKI, kind + "-leaf.pkcs8"), "PRIVATE KEY", os.path.join(directory, kind + "-key.pem"))
    for name in (SLHDSA_INTER, "slhdsa-ca"):
        der_to_pem(os.path.join(PKI, name + ".der"), "CERTIFICATE", os.path.join(directory, name + ".pem"))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_free(port, seconds=10):
    """True once nothing holds the port: the next server cannot bind while the last one's container is going."""
    end = time.time() + seconds
    while time.time() < end:
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.1)
        finally:
            probe.close()
    return False


def wait_listening(port, proc, seconds=25):
    """True once something listens on the port. Asked by trying to bind it:
    a connection would be taken for the one the server is waiting for."""
    end = time.time() + seconds
    while time.time() < end:
        if proc.poll() is not None:
            return False
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return True
        finally:
            probe.close()
        time.sleep(0.1)
    return False


STEP_TIMEOUT = 15   # the most one typed line waits for what it waits for
POLL = 0.1          # how often a wait looks again when no output has come


def joined(out, err):
    """A program's standard output, then its standard error: each whole, never one inside the other.
    For a transcript only, once the program has ended: the line break put after
    an unfinished last line of stdout is not the program's, so a wait never
    looks at this (Typist.wait_for gives each stream to its predicate apart)."""
    if out and err and not out.endswith("\n"):
        out += "\n"
    return out + err


def open_streams(path):
    """Two files for a process's output: @p path for stdout, @p path.err for
    stderr. Never one file for both: the container runtime forwards each
    stream in chunks of its own, so with both in one place a line of one lands
    inside a line of the other (s_client's "Early data was rejected", cut by
    its certificate verifier's "depth=1 ..." on stderr, was not found)."""
    return open(path, "w"), open(path + ".err", "w")


def read_streams(path):
    """What open_streams(@p path) collected, joined."""
    def read(p):
        try:
            with open(p, errors="replace") as f:
                return f.read()
        except OSError:
            return ""
    return joined(read(path), read(path + ".err"))


class Typist:
    """A process (an OpenSSL program in the container) whose stdin this harness
    types into and whose output it watches. Each line goes in once what it waits
    for has shown in the output, or the process has ended, or STEP_TIMEOUT has
    passed: never after a fixed delay, which a loaded machine outruns (a
    container that took longer than the delay to start had its input closed
    before its handshake was done). Its stdout and stderr are read apart and
    shown as stdout then stderr (see open_streams); what a step waits for is
    looked for in each stream on its own, never across the two, so neither
    the order the streams are shown in nor a line still being written can
    make it hold. A wait looks again every POLL seconds as well as when
    output comes, for a condition outside the output (a file the program
    writes after the last thing it prints)."""

    def __init__(self, cmd):
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
        self.out = bytearray()
        self.err = bytearray()
        self.open_streams = 2
        self.eof = False
        self.cv = threading.Condition()
        self.readers = [threading.Thread(target=self._read, args=(self.proc.stdout, self.out), daemon=True),
                        threading.Thread(target=self._read, args=(self.proc.stderr, self.err), daemon=True)]
        for r in self.readers:
            r.start()

    def _read(self, pipe, buf):
        fd = pipe.fileno()
        while True:
            try:
                b = os.read(fd, 65536)
            except OSError:
                b = b""
            with self.cv:
                if not b:
                    self.open_streams -= 1
                    self.eof = self.open_streams == 0
                    self.cv.notify_all()
                    return
                buf += b
                self.cv.notify_all()

    def _text(self):
        return joined(self.out.decode("utf-8", "replace"), self.err.decode("utf-8", "replace"))

    def text(self):
        with self.cv:
            return self._text()

    def wait_for(self, ready, seconds=STEP_TIMEOUT):
        """True once ready(stdout) or ready(stderr) holds, each as written so far;
        False when the process ended or the time ran out first."""
        end = time.time() + seconds
        with self.cv:
            while True:
                if ready(self.out.decode("utf-8", "replace")) or ready(self.err.decode("utf-8", "replace")):
                    return True
                left = end - time.time()
                if self.eof or left <= 0:
                    return False
                self.cv.wait(min(left, POLL))

    def type(self, line):
        try:
            self.proc.stdin.write((line + "\n").encode())
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False   # it has gone; what it said is in its output

    def finish(self, seconds=CASE_TIMEOUT):
        """Close its input, wait for it to end (killing it past @p seconds), and return all it said."""
        try:
            self.proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        try:
            self.proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for r in self.readers:
            r.join(timeout=10)
        return self.text()


def typist_problems():
    """The two properties of Typist the gates lean on, checked against a local
    shell (no engine): a line one stream writes in pieces is read whole while
    the other stream writes between the pieces, and a wait for a file the
    program writes after its last output ends when the file appears, not at
    STEP_TIMEOUT."""
    problems = []
    t = Typist(["sh", "-c", "printf 'Early data was reje'; sleep 0.2; printf 'depth=1 CN=CA\\n' >&2; "
                "sleep 0.2; printf 'cted\\n'"])
    text = t.finish(10)
    if "Early data was rejected" not in text or "depth=1 CN=CA" not in text:
        problems.append("Typist: a line written in pieces was not read whole beside the other stream: %r" % text)
    d = tempfile.mkdtemp(prefix="gtls-typist.")
    try:
        flag = os.path.join(d, "saved")
        t = Typist(["sh", "-c", "echo up; sleep 0.3; touch '%s'; exec sleep 5" % flag])
        started = time.time()
        seen = t.wait_for(lambda _: os.path.exists(flag), seconds=4)
        took = time.time() - started
        t.proc.kill()
        t.finish(10)
        if not seen or took > 2:
            problems.append("Typist: a wait for a file written after the last output took %.1fs (seen %s)"
                            % (took, seen))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    # A line still being written on stdout, beside output on stderr, is not seen as a whole line.
    t = Typist(["sh", "-c", "printf 'hello' ; printf 'depth=0\\n' >&2; sleep 0.6; printf ' world\\n'"])
    early = t.wait_for(line_seen("hello"), seconds=0.4)
    t.finish(10)
    if early:
        problems.append("Typist: a line still being written was taken for a whole line")
    return problems


def line_seen(word):
    """Ready once a line that is exactly @p word has been printed, its line break
    included: the echo of what was typed. Each stream is looked at on its own."""
    pat = re.compile(r"(^|\n)%s\r?\n" % re.escape(word))
    return lambda t: pat.search(t) is not None


def text_seen(word):
    return lambda t: word in t


def type_and_wait(typist, steps):
    """Each step is (line, ready): type the line, then wait until ready(output)."""
    for line, ready in steps:
        if not typist.type(line):
            break
        if not typist.wait_for(ready):
            break


_counter = [0]


def container_name():
    _counter[0] += 1
    return "gtls-interop-%d-%d" % (os.getpid(), _counter[0])


def echo_args(case, echo_role, port):
    """The command line of examples/echo for this case."""
    a = []
    if case.suite:
        a += ["--suites", case.suite]
    if echo_role == "client":
        groups = case.groups or ([case.group] if case.group else None)
    else:
        groups = [case.group] if case.group and not case.groups else \
            ([case.groups[-1]] if case.groups and case.retried else (case.groups or None))
    if groups:
        a += ["--groups", ",".join(groups)]
    sig = case.ours_sigalgs or case.scheme
    if sig:
        a += ["--sigalgs", sig]
    for p in case.alpn_ours:
        a += ["--alpn", p]
    if case.compat:
        a += ["--compat"]
    if case.versions:
        a += ["--versions", case.versions]
    if case.suite12:
        a += ["--suites12", case.suite12]
    return a


# --------------------------------------------------------------------------------- the cases

class Outcome:
    def __init__(self, ok, detail, ours="", theirs="", ours_text=""):
        self.ok = ok
        self.detail = detail
        self.ours = ours
        self.theirs = theirs
        self.ours_text = ours_text   # what this library's side printed


def parse_ours(text, which=0):
    """The result line of the connection `which` (0 the first, -1 the last)."""
    found = re.findall(r"ok suite=([0-9a-f]{4}) group=([0-9a-f]{4}) alpn=(\S*) retried=(\d)"
                       r"(?: resumed=(\d) sessions=(\d+) offered=(\d))?"
                       r"(?: early=(\d) early_len=(\d+) replay=(\d+) resent=(\d+) early_hex=([0-9a-f]*))?"
                       r"(?: sni=(\d) version=([0-9a-f]{4}))?"
                       r"(?: auth=(\d+) id=(\S+) peer=(\S+) pha=(\d))?", text)
    if not found:
        return None
    m = found[which]
    out = {"suite": m[0], "group": m[1], "alpn": m[2], "retried": int(m[3])}
    if m[4] != "":
        out.update({"resumed": int(m[4]), "sessions": int(m[5]), "offered": int(m[6])})
    if m[7] != "":
        out.update({"early": int(m[7]), "early_len": int(m[8]), "replay": int(m[9]), "resent": int(m[10]),
                    "early_hex": m[11]})
    if m[12] != "":
        out.update({"sni": int(m[12]), "version": m[13]})
    if m[14] != "":
        out.update({"auth": int(m[14]), "id": m[15], "peer": m[16], "pha": int(m[17])})
    return out


def reported_groups(theirs_text):
    """The names OpenSSL gave the negotiated group, each line read whole, never by substring.

    s_client says "Negotiated TLS1.3 group: X25519MLKEM768" for a KEM group and
    "Peer Temp Key: X25519, 253 bits" (or "Server Temp Key: ECDH, prime256v1, 256 bits")
    for an ECDH one; s_server says "Peer Temp Key: X25519MLKEM768", or, in the plain mode
    early data needs, only "Shared groups:", which holds exactly the one group it was given.
    A substring test would take "X25519" in "X25519MLKEM768" for the classical group.
    """
    out = []
    for m in re.finditer(r"^Negotiated TLS1\.3 group: (\S+)$", theirs_text, re.M):
        if m.group(1) != "<NULL>":
            out.append(m.group(1))
    for m in re.finditer(r"^(?:Peer|Server) Temp Key: (.+)$", theirs_text, re.M):
        fields = m.group(1).split(", ")
        out.append(fields[1] if fields[0] == "ECDH" and len(fields) > 1 else fields[0])
    for m in re.finditer(r"^Shared groups: ([^:\s]+)$", theirs_text, re.M):
        out.append(m.group(1))
    return out


def group_matches(theirs_text, group):
    names = {n.lower() for n in GROUPS[group][2]}
    got = reported_groups(theirs_text)
    return bool(got) and all(g.lower() in names for g in got)


def group_matcher_problems():
    """The matcher must tell a hybrid from its ECDH part, both ways: a control run by --anchors."""
    problems = []
    cases = [
        ("Negotiated TLS1.3 group: X25519MLKEM768\n", "x25519mlkem768", True),
        ("Negotiated TLS1.3 group: X25519MLKEM768\n", "x25519", False),
        ("Negotiated TLS1.3 group: SecP256r1MLKEM768\n", "p256", False),
        ("Negotiated TLS1.3 group: SecP384r1MLKEM1024\n", "p384mlkem1024", True),
        ("Negotiated TLS1.3 group: SecP384r1MLKEM1024\n", "p384", False),
        ("Negotiated TLS1.3 group: <NULL>\nPeer Temp Key: X25519, 253 bits\n", "x25519", True),
        ("Peer Temp Key: X25519, 253 bits\n", "x25519mlkem768", False),
        ("Supported groups: X25519MLKEM768\nPeer Temp Key: X25519MLKEM768\n", "x25519mlkem768", True),
        ("Supported groups: X25519MLKEM768\nPeer Temp Key: X25519MLKEM768\n", "x25519", False),
        ("Server Temp Key: ECDH, prime256v1, 256 bits\n", "p256", True),
        ("Supported groups: X25519MLKEM768:x25519\nShared groups: x25519\n", "x25519", True),
        ("Supported groups: X25519MLKEM768:x25519\nShared groups: x25519\n", "x25519mlkem768", False),
        ("Shared groups: X25519MLKEM768\n", "x25519mlkem768", True),
        ("Supported groups: X25519MLKEM768:x25519\n", "x25519", False),
    ]
    for text, group, want in cases:
        if group_matches(text, group) != want:
            problems.append("the group matcher says %s for %s in %r" % (not want, group, text))
    return problems


DOWNGRADE12 = bytes.fromhex("444f574e47524401")   # RFC 8446 section 4.1.3


def server_hello_random(text):
    """The random of the ServerHello `-msg` printed in hex, or None. The record's label is the
    version OpenSSL has settled on so far, which is 1.3 for a client that offered it."""
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if re.match(r"<<< TLS 1\.[23],? Handshake \[length [0-9a-fA-F]+\],? ServerHello\b", l):
            data = b""
            for h in lines[i + 1:]:
                if not re.match(r"^\s+[0-9a-fA-F]{2}( [0-9a-fA-F]{2})*\s*$", h):
                    break
                data += bytes.fromhex(h.strip())
            return data[6:38] if len(data) >= 38 else None
    return None


def check_negotiated(case, ours, theirs_text, errors):
    """What the two stacks say they negotiated must agree with each other and with the case."""
    if ours is None:
        errors.append("our side printed no result line")
        return
    if case.expect_sentinel is not None:
        rnd = server_hello_random(theirs_text)
        if rnd is None:
            errors.append("OpenSSL printed no TLS 1.2 ServerHello (-msg)")
        elif (rnd[24:] == DOWNGRADE12) != case.expect_sentinel:
            errors.append("the server's random ends %s, wanted %s TLS 1.2 sentinel"
                          % (rnd[24:].hex(), "the" if case.expect_sentinel else "no"))
    if case.suite:
        want = SUITES[case.suite]
        if ours["suite"] != want[1]:
            errors.append("suite %s, wanted %s" % (ours["suite"], want[1]))
        if want[0] not in theirs_text:
            errors.append("OpenSSL did not report %s" % want[0])
    else:
        # Whatever was chosen, the other stack names the same one.
        for name, (ossl, code) in SUITES.items():
            if ours["suite"] == code and ossl not in theirs_text:
                errors.append("we chose %s and OpenSSL did not report it" % ossl)
    if case.group:
        want = GROUPS[case.group]
        if ours["group"] != want[1]:
            errors.append("group %s, wanted %s" % (ours["group"], want[1]))
        # s_server's TLS 1.2 report does not name the group it chose; it was given that one alone
        # (-groups), so a completed handshake on it is the evidence. s_client names it.
        if not (case.tls12 and case.versions and case.role == "client") and \
                not group_matches(theirs_text, case.group):
            errors.append("OpenSSL did not report group %s" % case.group)
    if case.expect_group and ours["group"] != GROUPS[case.expect_group][1]:
        errors.append("group %s, wanted %s from the two defaults" % (ours["group"], GROUPS[case.expect_group][1]))
    if ours["retried"] != case.retried:
        errors.append("retried=%d, wanted %d" % (ours["retried"], case.retried))
    if ours["alpn"] != case.expect_alpn:
        errors.append("ALPN %r, wanted %r" % (ours["alpn"], case.expect_alpn))
    # What OpenSSL says it selected: s_server "ALPN protocols selected: x",
    # s_client "ALPN protocol: x", and nothing when it selected nothing.
    said = ""
    for l in theirs_text.splitlines():
        mm = re.match(r"ALPN protocols selected: (\S+)", l) or re.match(r"ALPN protocol: (\S+)", l)
        if mm:
            said = mm.group(1)
    if said != case.expect_alpn:
        errors.append("OpenSSL says it selected ALPN %r, wanted %r" % (said, case.expect_alpn))
    if "version" in ours:
        # 1.2 when the server has 1.2 alone, or the client offers 1.2 alone.
        want = "0303" if case.versions and (case.tls12 or "13" not in case.versions.split(",")) else "0304"
        if ours["version"] != want:
            errors.append("version %s, wanted %s" % (ours["version"], want))
        # s_server names the version in its -rev report; the mode early data needs prints none, and
        # those cases are TLS 1.3 by what they resume.
        said = re.findall(r"^Protocol version: (\S+)", theirs_text, re.M)
        if case.role == "client" and (said or want == "0303") and \
                said != ["TLSv1.2" if want == "0303" else "TLSv1.3"] * max(1, len(said)):
            errors.append("OpenSSL reported version %s, wanted %s" % (said, want))
        if want == "0303":
            named = [n for n, (_, code, _) in SUITES12.items() if code == ours["suite"]]
            if not named:
                errors.append("TLS 1.2 suite %s is not one of the six" % ours["suite"])
            elif ((("Ciphersuite: %s" if case.role == "client" else "Cipher is %s") % SUITES12[named[0]][0])
                  not in theirs_text):
                errors.append("we chose %s and OpenSSL did not report it" % SUITES12[named[0]][0])
            if case.suite12 and ours["suite"] != SUITES12[case.suite12][1]:
                errors.append("suite %s, wanted %s" % (ours["suite"], SUITES12[case.suite12][1]))
    if case.expect_sni is not None and ours.get("sni") != case.expect_sni:
        errors.append("server_name acknowledged=%s, wanted %d" % (ours.get("sni"), case.expect_sni))
    scheme = case.scheme
    if scheme and case.role == "server":
        # s_client names the scheme the server signed with, in the registry's words: under 1.2 the
        # code's own name, whatever the curve (0x0603 is ecdsa_secp521r1_sha512 on a P-256 key).
        want = REPORTED12[scheme] if case.tls12 else SCHEMES[scheme][0]
        if ("Peer signature type: %s" % want) not in theirs_text:
            errors.append("OpenSSL did not report a %s signature" % want)


def check_resumption(case, outcome, errors):
    """The second connection was resumed, or was a full handshake, as the case says; both stacks agree."""
    want = 1 if case.expect_resumed else 0
    first, second = getattr(outcome, "first", None), outcome.ours
    if first is None or second is None or "resumed" not in second or "resumed" not in first:
        errors.append("our side printed no resumption result")
        return
    if first["resumed"] != 0:
        errors.append("the first connection says it was resumed")
    if second["resumed"] != want:
        errors.append("the second connection resumed=%d, wanted %d" % (second["resumed"], want))
    if case.role == "client":
        if second["offered"] != 1:
            errors.append("our client did not offer the session")
        hits = [int(x) for x in re.findall(r"^\s*(\d+) session cache hits", outcome.theirs, re.M)]
        # A HelloRetryRequest makes the server look at the ticket twice, once in each ClientHello.
        wanted = case.hits if case.hits is not None else want * (1 + case.retried)
        if sum(hits) != wanted:
            errors.append("OpenSSL's s_server counts %d session cache hits, wanted %d" % (sum(hits), wanted))
        if first["sessions"] < 1:
            errors.append("our client was sent no ticket")
    else:
        if first["sessions"] != 0:
            errors.append("a server holds no sessions")
        version = "TLSv1.2" if case.tls12 else "TLSv1.3"
        word = ("Reused, " if want else "New, ") + version
        other = ("New, " if want else "Reused, ") + version
        if word not in outcome.theirs or other in outcome.theirs:
            errors.append("s_client did not say %r on the second connection" % word)
        if "New, " + version not in getattr(outcome, "theirs_first", ""):
            errors.append("s_client did not say New on the first connection")
        if case.no_session and getattr(outcome, "saved_first", True):
            errors.append("s_client saved a session from a server that sent no ticket and an empty session id")
        if case.tls12:
            # The session_ticket extensions in s_client's trace, by length: the second ClientHello's
            # must carry the ticket (not empty, which would only ask for one), and the ServerHello
            # acknowledges the extension, empty, only in a full handshake that issues a new ticket (a
            # resumption renews nothing). A client that asks for no tickets (-no_ticket) has none.
            lens = [int(n) for n in re.findall(r"extension_type=session_ticket\(35\), length=(\d+)", outcome.theirs)]
            if "-no_ticket" in case.theirs_extra:
                if lens:
                    errors.append("s_client's trace has session_ticket %d times, wanted none" % len(lens))
                return
            carrying = [n for n in lens if n > 0]
            acks = [n for n in lens if n == 0]
            if len(carrying) != 1:
                errors.append("%d session_ticket extensions in s_client's trace carried a ticket, wanted the "
                              "second ClientHello's alone" % len(carrying))
            if len(acks) != (0 if want else 1):
                errors.append("the ServerHello acknowledged session_ticket %d times, wanted %d"
                              % (len(acks), 0 if want else 1))
            return
        psks = outcome.theirs.count("extension_type=psk(41)")
        if want and psks < 2:
            errors.append("the PSK was in %d messages of s_client's trace, wanted the ClientHello and the ServerHello" % psks)
        if not want and psks != 1:
            errors.append("the PSK was in %d messages of s_client's trace, wanted the ClientHello alone (offered, not taken)" % psks)


def check_early(case, outcome, errors):
    """Early data: what each end says became of it, and what OpenSSL says, must agree with the case."""
    every = getattr(outcome, "every", None)
    if not every or any(e is None or "early" not in e for e in every):
        errors.append("our side printed no early data result for every connection")
        return
    text = EARLY_TEXT
    n = len(every)
    if case.replay:
        statuses = [0, 2, 3]
    else:
        statuses = [0, 2 if case.early == "accepted" else 3]
    if n != len(statuses):
        errors.append("%d connections reported, wanted %d" % (n, len(statuses)))
        return
    for k, (got, want) in enumerate(zip(every, statuses)):
        if got["early"] != want:
            errors.append("connection %d: early status %d, wanted %d (0 none, 2 accepted, 3 rejected)"
                          % (k + 1, got["early"], want))
        if k > 0 and case.role == "client" and got["offered"] != 1:
            errors.append("connection %d did not offer the session" % (k + 1))
    if case.replay:
        if every[1]["resumed"] != 1:
            errors.append("the first use of the ticket did not resume")
        if every[2]["resumed"] != (1 if case.role == "server" else 0):
            errors.append("the replay resumed=%d, wanted %d (a server of this library refuses the early data "
                          "alone; OpenSSL's cache has already had the ticket)"
                          % (every[2]["resumed"], 1 if case.role == "server" else 0))
    if case.role == "client":
        for k, got in enumerate(every):
            if k == 0:
                continue
            resent = len(text) if got["early"] == 3 else 0
            if got["resent"] != resent:
                errors.append("connection %d sent %d bytes again as ordinary data, wanted %d" % (k + 1, got["resent"], resent))
        accepted = sum(1 for st in statuses if st == 2)
        rejected = sum(1 for st in statuses if st == 3)
        theirs = outcome.theirs
        if theirs.count("Early data received:") != accepted:
            errors.append("OpenSSL's s_server reports early data received %d times, wanted %d"
                          % (theirs.count("Early data received:"), accepted))
        if theirs.count("Early data was rejected") != rejected:
            errors.append("OpenSSL's s_server reports early data rejected %d times, wanted %d"
                          % (theirs.count("Early data was rejected"), rejected))
        if text.strip() not in theirs:
            errors.append("OpenSSL's s_server never printed the text that was sent")
        # The line the client sends after the handshake arrives under the application keys, so it is
        # printed only if OpenSSL verified the client's Finished (it covers EndOfEarlyData).
        said = theirs.splitlines().count("hello")
        if said != len(every):
            errors.append("OpenSSL's s_server received the client's line %d times, wanted %d (a Finished it "
                          "did not accept ends the connection before it)" % (said, len(every)))
    else:
        for k, got in enumerate(every):
            if k == 0:
                continue
            if got["early"] == 2:
                if got["early_len"] != len(text) or got["early_hex"] != text.encode().hex():
                    errors.append("connection %d: the server read %d bytes of early data, not what was sent"
                                  % (k + 1, got["early_len"]))
            elif got["early_len"] != 0:
                errors.append("connection %d: a refused offer delivered %d bytes" % (k + 1, got["early_len"]))
            seen = outcome.theirs_all[k]
            word = "Early data was accepted" if got["early"] == 2 else "Early data was rejected"
            other = "Early data was rejected" if got["early"] == 2 else "Early data was accepted"
            if word not in seen or other in seen:
                errors.append("s_client did not say %r on connection %d" % (word, k + 1))
        calls = 2 if case.replay else (1 if (case.early == "accepted" or "callback" in case.name) else 0)
        if every[-1]["replay"] != calls:
            errors.append("the replay decision was asked %d times, wanted %d" % (every[-1]["replay"], calls))


def run_case(case, echo, pems, tmp):
    if case.rev_leaf:
        return run_rev_case(case, echo, pems, tmp)
    if case.resumption:
        return run_resume_case(case, echo, pems, tmp)
    port = free_port()
    name = container_name()
    mount = "%s:/pki:ro,z" % pems
    message = "hello"
    if case.role == "client":
        # OpenSSL serves; this library's client dials.
        srv = ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", "/pki/%s-leaf.pem" % case.kind,
               "-key", "/pki/%s-key.pem" % case.kind, "-naccept", "1", "-rev", "-no_ticket"]
        if case.kind in SLHDSA_NAMES:
            srv += ["-cert_chain", "/pki/%s.pem" % SLHDSA_INTER]
        if case.suite:
            srv += ["-ciphersuites", SUITES[case.suite][0]]
        if case.group:
            srv += ["-groups", GROUPS[case.group][0]]
        if case.scheme or case.theirs_sigalgs:
            srv += ["-sigalgs", case.theirs_sigalgs or SCHEMES[case.scheme][0]]
        if case.alpn_theirs:
            srv += ["-alpn", ",".join(case.alpn_theirs)]
        if case.tls12:
            srv += ["-tls1_2"]
        if case.suite12:
            srv += ["-cipher", SUITES12[case.suite12][0]]
        if case.theirs_input:
            srv.remove("-rev")   # s_server reads what is typed only when it is not reversing lines
        srv += theirs_auth_args(case) + case.theirs_extra
        typed = bool(case.theirs_input)
        cmd = lifetime.command(ENGINE, IMAGE, srv, LIFETIME,
                               (["-i"] if typed else []) + ["--network", "host", "-v", mount], name)
        theirs_out = os.path.join(tmp, "theirs.out")
        typist = None
        if typed:
            typist = Typist(cmd)   # its output is read through the pipe, and written to theirs_out at the end
            proc = typist.proc
        else:
            so, se = open_streams(theirs_out)
            with so, se:
                proc = subprocess.Popen(cmd, stdout=so, stderr=se, text=True)
        try:
            if not wait_listening(port, proc):
                return Outcome(False, "OpenSSL s_server did not start listening")
            ours_cmd = [echo, "client", "--message", message,
                        "--expect", "olleh\nolleh" if case.key_update else "olleh",
                        "--server-name", case.server_name, "--time", str(int(time.time()))]
            if not case.no_anchor:
                ours_cmd += ["--ca", os.path.join(PKI, case.kind + "-ca.der")]
            if case.key_update:
                ours_cmd += ["--key-update"]
            ours_cmd += echo_args(case, "client", port) + ours_auth_args(case) + case.ours_extra + \
                ["127.0.0.1", str(port)]
            if typed:
                # Typed into s_server a line at a time, each once s_server has printed what it waits for
                # (bounded by STEP_TIMEOUT; past it the line is typed anyway, and the verdict says what
                # happened).
                ours_proc = subprocess.Popen(ours_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for line, ready in case.theirs_input:
                    typist.wait_for(text_seen(ready))
                    if not typist.type(line):
                        break   # s_server has gone; what it said is in its output
                try:
                    out, err = ours_proc.communicate(timeout=CASE_TIMEOUT)
                except subprocess.TimeoutExpired:
                    ours_proc.kill()
                    out, err = ours_proc.communicate()
                    err += "\n(our client was still waiting)"
                r = subprocess.CompletedProcess(ours_cmd, ours_proc.returncode, out, err)
                typist.finish(10)   # its input closes once our client is done, as s_server expects
            else:
                r = subprocess.run(ours_cmd, capture_output=True, text=True, timeout=CASE_TIMEOUT)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        finally:
            if typist:
                typist.finish(10)   # closes its input; kills it past the bound
            subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        theirs = typist.text() if typist else read_streams(theirs_out)
        ours_text = r.stdout + r.stderr
        if r.returncode == 0:
            ours = parse_ours(r.stdout)
            return Outcome(True, "", ours, theirs, ours_text)
        return Outcome(False, ours_text.replace("\n", " ").strip() + " | openssl: " + theirs.replace("\n", " ")[:300],
                       None, theirs, ours_text)

    # OpenSSL dials; this library serves.
    if case.resume:
        why = get_session(case, pems, tmp)
        if why:
            return Outcome(False, "setting up the ticket: " + why)
        with open(os.path.join(tmp, "early.txt"), "w") as f:
            f.write("early data from the client\n")
    ours_cmd = [echo, "server", "--time", str(int(time.time()))]
    kinds = case.identities or [case.kind]
    for n, kind in enumerate(kinds):
        if n:
            ours_cmd += ["--next-identity"]
        ours_cmd += ["--chain", os.path.join(PKI, kind + "-leaf.der")]
        if kind in SLHDSA_NAMES:
            ours_cmd += ["--chain", os.path.join(PKI, SLHDSA_INTER + ".der")]
        ours_cmd += ["--key", os.path.join(PKI, kind + "-leaf.pkcs8"), "--name", name_of(kind)]
    ours_cmd += echo_args(case, "server", port) + ours_auth_args(case) + case.ours_extra + [str(port)]
    ours_proc = subprocess.Popen(ours_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if not wait_listening(port, ours_proc):
            out, err = ours_proc.communicate(timeout=5) if ours_proc.poll() is not None else ("", "")
            return Outcome(False, "our server did not start listening: " + (out + err).replace("\n", " "))
        cli = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-CAfile", "/pki/%s-ca.pem" % case.kind,
               "-servername", case.server_name, "-verify_return_error", "-no_ign_eof"]
        if case.tls12 == "both":
            pass
        elif case.tls12:
            cli += ["-tls1_2"]
        elif not any(a in ("-tls1", "-tls1_1") for a in case.theirs_extra):
            cli += ["-tls1_3"]
        if case.suite12:
            cli += ["-cipher", SUITES12[case.suite12][0]]
        if case.expect_sentinel is not None:
            cli += ["-msg"]
        cli += theirs_auth_args(case) + case.theirs_extra
        if case.resume:
            cli += ["-sess_in", "/work/sess.pem", "-trace"]
            if case.resume == "early":
                cli += ["-early_data", "/work/early.txt"]
        if case.suite:
            cli += ["-ciphersuites", SUITES[case.suite][0]]
        if case.groups:
            cli += ["-groups", ":".join(GROUPS[g][0] for g in case.groups)]
        elif case.group:
            cli += ["-groups", GROUPS[case.group][0]]
        if case.scheme or case.theirs_sigalgs:
            cli += ["-sigalgs", case.theirs_sigalgs or SCHEMES[case.scheme][0]]
        if case.alpn_theirs:
            cli += ["-alpn", ",".join(case.alpn_theirs)]
        # The line, and each step after it, typed once the one before has come back: s_client
        # prints the echo it reads, and KEYUPDATE when it has sent one.
        steps = [(message, line_seen(message))]
        if case.key_update:
            steps += [("K", text_seen("KEYUPDATE")), ("again", line_seen("again"))]
        steps += [(line, text_seen(ready)) for line, ready in case.theirs_input]
        extra_mount = ["-v", "%s:/work:z" % tmp] if case.resume else []
        typist = Typist(lifetime.command(ENGINE, IMAGE, cli, LIFETIME,
                                         ["-i", "--network", "host", "-v", mount] + extra_mount, name))
        type_and_wait(typist, steps)
        r = subprocess.CompletedProcess(cli, 0, typist.finish(), "")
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
    theirs = r.stdout
    if ours_proc.returncode == 0:
        ours = parse_ours(out)
        need = "hello" if not case.key_update else "again"
        if need not in theirs:
            return Outcome(False, "the echo did not come back to s_client: " + theirs.replace("\n", " ")[:300],
                           ours, theirs, out + err)
        return Outcome(True, "", ours, theirs, out + err)
    return Outcome(False, (out + err).replace("\n", " ").strip() + " | openssl: " + theirs.replace("\n", " ")[:300],
                   None, theirs, out + err)


def rev_line(text, k):
    """Connection k's (from 1) revocation line of examples/echo, or None."""
    lines = re.findall(r"^rev .*$", text, re.M)
    return lines[k - 1] if len(lines) >= k else None


def check_rev(case, outcome):
    """What the case says this library's revocation line must hold; a list of what it does not."""
    errors = []
    for k, text in case.rev_has:
        line = rev_line(outcome.ours_text, k)
        if line is None:
            errors.append("connection %d printed no revocation line" % k)
        elif text not in line:
            errors.append("connection %d's revocation line lacks %r: %s" % (k, text, line))
    if case.rev_resume and outcome.ok:
        every = getattr(outcome, "every", None) or []
        if len(every) != 2 or every[0] is None or every[1] is None or every[0].get("resumed") != 0 or \
                every[1].get("resumed") != 1:
            errors.append("the second connection did not resume the first: %s" % every)
        # s_client shows the staple of the full handshake, and on the resumed one says nothing of OCSP:
        # its status callback runs only for a CertificateStatus.
        first, last = outcome.theirs_all[0], outcome.theirs_all[-1]
        if "Cert Status: good" not in first:
            errors.append("s_client did not show the first connection's staple")
        if "Reused," not in last or "OCSP response" in last:
            errors.append("s_client's second connection was not reused, or showed an OCSP response")
    return errors


def run_rev_case(case, echo, pems, tmp):
    """A case of population_revocation: one connection (two with rev_resume), on the revocation PKI."""
    port = free_port()
    mount = "%s:/pki:ro,z" % pems
    now = str(int(time.time()))
    if case.staple == "server-good-stale":
        # This library's end runs a day after the stale response's thisUpdate, so the response is stale
        # however recently the fixtures were made (its nextUpdate is ten minutes after its thisUpdate).
        now = str(ocsp_this_update(os.path.join(REV, case.staple + ".ocsp")) + 86400)
    version = ["-tls1_2"] if case.tls12 else ["-tls1_3"]
    if case.role == "client":
        name = container_name()
        srv = ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", "/pki/rev-%s.pem" % case.rev_leaf,
               "-key", "/pki/rev-%s.key" % case.rev_leaf, "-cert_chain", "/pki/rev-%s.pem" % case.rev_issuer,
               "-naccept", "1", "-rev", "-no_ticket"] + (["-tls1_2"] if case.tls12 else [])
        if case.staple:
            srv += ["-status_file", "/pki/rev-%s.ocsp" % case.staple]
        if case.rev_client:
            srv += ["-Verify", "1", "-CAfile", "/pki/rev-ca-crls.pem", "-crl_check_all", "-verify_return_error"]
        srv += case.theirs_extra
        theirs_out = os.path.join(tmp, "theirs.out")
        so, se = open_streams(theirs_out)
        with so, se:
            proc = subprocess.Popen(lifetime.command(ENGINE, IMAGE, srv, LIFETIME,
                                                     ["--network", "host", "-v", mount], name),
                                    stdout=so, stderr=se, text=True)
        try:
            if not wait_listening(port, proc):
                return Outcome(False, "OpenSSL s_server did not start listening")
            ours_cmd = [echo, "client", "--message", "hello", "--expect", "olleh", "--server-name", REV_NAME,
                        "--time", now, "--ca", os.path.join(REV, "root.der")]
            if case.rev_client:
                ours_cmd += ["--chain", os.path.join(REV, case.rev_client + ".der"),
                             "--chain", os.path.join(REV, "inter.der"),
                             "--key", os.path.join(REV, case.rev_client + ".pkcs8")]
            ours_cmd += echo_args(case, "client", port) + case.ours_extra + ["127.0.0.1", str(port)]
            try:
                r = subprocess.run(ours_cmd, capture_output=True, text=True, timeout=CASE_TIMEOUT)
            except subprocess.TimeoutExpired:
                return Outcome(False, "our client was still running after %d seconds" % CASE_TIMEOUT)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        finally:
            subprocess.run([ENGINE, "rm", "-f", name], capture_output=True)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        theirs = read_streams(theirs_out)
        ours_text = r.stdout + r.stderr
        if r.returncode == 0:
            return Outcome(True, "", parse_ours(r.stdout), theirs, ours_text)
        return Outcome(False, ours_text.replace("\n", " ").strip() + " | openssl: " + theirs.replace("\n", " ")[:300],
                       None, theirs, ours_text)

    # OpenSSL dials; this library serves, stapling from its status store.
    connections = 2 if case.rev_resume else 1
    ours_cmd = [echo, "server", "--time", now, "--chain", os.path.join(REV, case.rev_leaf + ".der")]
    if case.staple:
        ours_cmd += ["--staple", os.path.join(REV, case.staple + ".ocsp")]
    ours_cmd += ["--chain", os.path.join(REV, case.rev_issuer + ".der"),
                 "--key", os.path.join(REV, case.rev_leaf + ".pkcs8")]
    if case.staple_time:
        ours_cmd += ["--staple-time", str(ocsp_this_update(os.path.join(REV, case.staple + ".ocsp")))]
    if case.rev_client:
        ours_cmd += ["--client-auth", "require", "--ca", os.path.join(REV, "root.der")]
    if case.rev_resume:
        ours_cmd += ["--tickets", "1", "--connections", "2"]
    ours_cmd += echo_args(case, "server", port) + case.ours_extra + [str(port)]
    ours_proc = subprocess.Popen(ours_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    names = []
    results = []
    try:
        if not wait_listening(port, ours_proc):
            out, err = ours_proc.communicate(timeout=5) if ours_proc.poll() is not None else ("", "")
            return Outcome(False, "our server did not start listening: " + (out + err).replace("\n", " "))
        for n in range(1, connections + 1):
            name = container_name()
            names.append(name)
            cli = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-CAfile", "/pki/rev-ca-crls.pem",
                   "-servername", REV_NAME, "-verify_return_error", "-no_ign_eof"] + version
            if case.status:
                cli += ["-status"]
            if case.rev_client:
                cli += ["-cert", "/pki/rev-%s.pem" % case.rev_client, "-key", "/pki/rev-%s.key" % case.rev_client,
                        "-cert_chain", "/pki/rev-inter.pem"]
            if case.rev_resume:
                cli += ["-sess_out", "/work/sess.pem"] if n == 1 else ["-sess_in", "/work/sess.pem"]
            cli += case.theirs_extra
            typist = Typist(lifetime.command(ENGINE, IMAGE, cli, LIFETIME,
                                             ["-i", "--network", "host", "-v", mount, "-v", "%s:/work:z" % tmp],
                                             name))
            type_and_wait(typist, [("hello", line_seen("hello"))])
            results.append(typist.finish())
        try:
            out, err = ours_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            ours_proc.kill()
            out, err = ours_proc.communicate()
            err += "\n(our server was still waiting)"
    finally:
        for n in names:
            subprocess.run([ENGINE, "rm", "-f", n], capture_output=True)
        if ours_proc.poll() is None:
            ours_proc.kill()
    theirs = results[-1] if results else ""
    if ours_proc.returncode != 0:
        return Outcome(False, (out + err).replace("\n", " ").strip() + " | openssl: " + theirs.replace("\n", " ")[:300],
                       None, theirs, out + err)
    if any("hello" not in t for t in results):
        return Outcome(False, "the echo did not come back to s_client: " + theirs.replace("\n", " ")[:300],
                       parse_ours(out, -1), theirs, out + err)
    every = [parse_ours(out, i) for i in range(connections)] if len(re.findall(r"^ok suite=", out, re.M)) >= connections else None
    if every is None or None in every:
        return Outcome(False, "our server reported fewer than %d connections: %s" % (connections, out.replace("\n", " ")[:300]),
                       None, theirs, out + err)
    o = Outcome(True, "", every[-1], theirs, out + err)
    o.every = every
    o.theirs_all = results
    return o


def theirs_flags(case, alpn):
    """The options both OpenSSL programs take for the suite, group and ALPN of a case."""
    f = []
    if case.suite:
        f += ["-ciphersuites", SUITES[case.suite][0]]
    return f, (["-alpn", ",".join(alpn)] if alpn else [])


def run_resume_case(case, echo, pems, tmp):
    """Two connections, the second offering the first's ticket (see the docstring)."""
    port = free_port()
    mount = "%s:/pki:ro,z" % pems
    suite_flags, _ = theirs_flags(case, None)
    now = str(int(time.time()))
    if case.role == "client":
        connections = 3 if case.replay else 2

        def server(naccept, out):
            name = container_name()
            srv = ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", "/pki/%s-leaf.pem" % case.kind,
                   "-key", "/pki/%s-key.pem" % case.kind, "-naccept", str(naccept)] + suite_flags
            # s_server will not take early data with -rev, so these cases print what arrives and our
            # client does not wait for an echo; its stdin is held open or it would close the connection.
            srv += ["-early_data", "-ign_eof"] if case.early else ["-rev"]
            if case.group:
                srv += ["-groups", GROUPS[case.group][0]]
            if case.alpn_theirs:
                srv += ["-alpn", ",".join(case.alpn_theirs)]
            if case.tls12:
                srv += ["-tls1_2"]
            if case.suite12:
                srv += ["-cipher", SUITES12[case.suite12][0]]
            srv += theirs_auth_args(case) + case.theirs_extra
            cmd = lifetime.command(ENGINE, IMAGE, srv, LIFETIME,
                                   (["-i"] if case.early else []) + ["--network", "host", "-v", mount], name)
            so, se = open_streams(out)
            with so, se:
                return subprocess.Popen(cmd, stdin=subprocess.PIPE if case.early else None, stdout=so,
                                        stderr=se), name
        outs = [os.path.join(tmp, "theirs1.out"), os.path.join(tmp, "theirs2.out")]
        names = []
        procs = []
        ours = None
        try:
            proc, name = server(1 if case.new_server else connections, outs[0])
            procs.append(proc)
            names.append(name)
            if not wait_listening(port, proc):
                return Outcome(False, "OpenSSL s_server did not start listening")
            gate = os.path.join(tmp, "gate")
            ours_cmd = [echo, "client", "--message", "hello", "--expect", "olleh", "--server-name", case.server_name,
                        "--time", now, "--ca", os.path.join(PKI, case.kind + "-ca.der"), "--resume"]
            if case.early:
                ours_cmd += ["--early", str(EARLY_ALLOWANCE), "--early-text", EARLY_TEXT,
                             "--resumes", str(connections - 1), "--no-echo"]
            if case.new_server:
                ours_cmd += ["--gate", gate]
            ours_cmd += echo_args(case, "client", port) + ours_auth_args(case) + ["127.0.0.1", str(port)]
            ours_proc = subprocess.Popen(ours_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if case.new_server:
                # The first server has had its one connection; another process, with ticket keys of its own, takes the next.
                try:
                    proc.wait(timeout=CASE_TIMEOUT)
                except subprocess.TimeoutExpired:
                    pass
                wait_free(port)
                proc2, name2 = server(1, outs[1])
                procs.append(proc2)
                names.append(name2)
                if not wait_listening(port, proc2):
                    return Outcome(False, "the second OpenSSL s_server did not start listening")
                open(gate, "w").close()
            try:
                out, err = ours_proc.communicate(timeout=CASE_TIMEOUT)
            except subprocess.TimeoutExpired:
                ours_proc.kill()
                out, err = ours_proc.communicate()
                err += "\n(our client was still waiting)"
            for pr in procs:
                try:
                    pr.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            for n in names:
                subprocess.run([ENGINE, "rm", "-f", n], capture_output=True)
            for pr in procs:
                if pr.stdin is not None:
                    pr.stdin.close()
                try:
                    pr.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pr.kill()
        theirs = "".join(read_streams(o) for o in outs if os.path.exists(o))
        ours_text = out + err
        if ours_proc.returncode != 0:
            return Outcome(False, ours_text.replace("\n", " ").strip() + " | openssl: " + theirs.replace("\n", " ")[:300],
                           None, theirs, ours_text)
        o = Outcome(True, "", parse_ours(out, -1), theirs, ours_text)
        o.first = parse_ours(out, 0)
        o.every = [parse_ours(out, i) for i in range(connections)]
        o.theirs_all = [read_streams(o_) for o_ in outs if os.path.exists(o_)]
        return o

    # OpenSSL dials twice; this library serves both.
    with open(os.path.join(tmp, "early.txt"), "w") as f:
        f.write(EARLY_TEXT if case.early else "")
    connections = 3 if case.replay else 2
    ours_cmd = [echo, "server", "--time", now, "--tickets", "1", "--connections", str(connections)]
    if case.early:
        ours_cmd += ["--early", str(EARLY_ALLOWANCE)]
    ours_cmd += case.ours_extra
    if case.rekey:
        ours_cmd += ["--rekey"]
    if case.rename:
        ours_cmd += ["--rename"]
    if case.advance:
        ours_cmd += ["--advance", str(case.advance)]
    ours_cmd += ["--chain", os.path.join(PKI, case.kind + "-leaf.der"),
                 "--key", os.path.join(PKI, case.kind + "-leaf.pkcs8"), "--name", KINDS[case.kind]]
    ours_cmd += echo_args(case, "server", port) + ours_auth_args(case) + [str(port)]
    ours_proc = subprocess.Popen(ours_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    names = []
    results = []
    saved_first = False
    try:
        if not wait_listening(port, ours_proc):
            out, err = ours_proc.communicate(timeout=5) if ours_proc.poll() is not None else ("", "")
            return Outcome(False, "our server did not start listening: " + (out + err).replace("\n", " "))
        for n in range(1, connections + 1):
            name = container_name()
            names.append(name)
            alpn = case.alpn_theirs if n == 1 or case.second_alpn is None else case.second_alpn
            cli = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-CAfile", "/pki/%s-ca.pem" % case.kind,
                   "-verify_return_error", "-no_ign_eof", "-tls1_2" if case.tls12 else "-tls1_3"]
            cli += suite_flags + theirs_auth_args(case) + case.theirs_extra
            if n == 2 and case.second_name == "":
                cli += ["-noservername"]
            else:
                cli += ["-servername", case.second_name if (n == 2 and case.second_name) else case.server_name]
            if case.group and not case.groups:
                cli += ["-groups", GROUPS[case.group][0]]
            elif case.groups:
                cli += ["-groups", ":".join(GROUPS[g][0] for g in case.groups)]
            if alpn:
                cli += ["-alpn", ",".join(alpn)]
            if n == 1:
                cli += ["-sess_out", "/work/sess.pem"]
            else:
                cli += ([] if case.no_session else ["-sess_in", "/work/sess.pem"]) + ["-trace"]
            if case.early and n > 1:
                cli += ["-early_data", "/work/early.txt"]
            typist = Typist(lifetime.command(ENGINE, IMAGE, cli, LIFETIME,
                                             ["-i", "--network", "host", "-v", mount, "-v", "%s:/work:z" % tmp],
                                             name))
            # This server sends its tickets right after the handshake, so by the time the echo is back
            # s_client has read them and saved the session: the echo is the readiness for both.
            type_and_wait(typist, [("hello", line_seen("hello"))])
            results.append(typist.finish())
            if n == 1:
                saved = os.path.join(tmp, "sess.pem")
                saved_first = os.path.exists(saved) and os.path.getsize(saved) != 0
        try:
            out, err = ours_proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            ours_proc.kill()
            out, err = ours_proc.communicate()
            err += "\n(our server was still waiting)"
    finally:
        for n in names:
            subprocess.run([ENGINE, "rm", "-f", n], capture_output=True)
        if ours_proc.poll() is None:
            ours_proc.kill()
    theirs = results[-1] if len(results) == connections else ""
    if ours_proc.returncode != 0 or len(results) != connections:
        return Outcome(False, (out + err).replace("\n", " ").strip() + " | openssl: " + theirs.replace("\n", " ")[:300],
                       None, theirs, out + err)
    if "hello" not in results[0] or "hello" not in theirs:
        return Outcome(False, "the echo did not come back to s_client: " + theirs.replace("\n", " ")[:300],
                       parse_ours(out, -1), theirs, out + err)
    o = Outcome(True, "", parse_ours(out, -1), theirs, out + err)
    o.first = parse_ours(out, 0)
    o.theirs_first = results[0]
    o.saved_first = saved_first
    o.every = [parse_ours(out, i) for i in range(connections)]
    o.theirs_all = results
    return o


def get_session(case, pems, tmp):
    """A session ticket for s_client to offer: one connection to an OpenSSL
    s_server that issues tickets (and takes early data), saved with -sess_out.
    Returns an error string, or None with tmp/sess.pem written."""
    port = free_port()
    sname = container_name()
    cname = container_name()
    mounts = ["-v", "%s:/pki:ro,z" % pems, "-v", "%s:/work:z" % tmp]
    srv = lifetime.command(ENGINE, IMAGE, [
        "openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", "/pki/%s-leaf.pem" % case.kind,
        "-key", "/pki/%s-key.pem" % case.kind, "-naccept", "1", "-early_data", "-ign_eof"],
        LIFETIME, ["-i", "--network", "host"] + mounts, sname)
    out = os.path.join(tmp, "ticket-server.out")
    so, se = open_streams(out)
    with so, se:
        # stdin stays open: s_server ends the connection when its input does
        proc = subprocess.Popen(srv, stdin=subprocess.PIPE, stdout=so, stderr=se)
    try:
        if not wait_listening(port, proc):
            return "the ticket-issuing s_server did not start: " + read_streams(out)[:200].replace("\n", " ")
        cli = lifetime.command(ENGINE, IMAGE, [
            "openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-CAfile", "/pki/%s-ca.pem" % case.kind,
            "-servername", case.server_name, "-verify_return_error", "-no_ign_eof", "-tls1_3",
            "-sess_out", "/work/sess.pem"], LIFETIME, ["-i", "--network", "host"] + mounts, cname)
        # The session is saved when its ticket arrives, after the handshake: wait for the saved
        # session (s_client writes it whole from its callback and prints nothing), not a delay.
        saved = os.path.join(tmp, "sess.pem")

        def session_saved(_):
            try:
                with open(saved) as f:
                    return "-----END SSL SESSION PARAMETERS-----" in f.read()
            except OSError:
                return False
        typist = Typist(cli)
        type_and_wait(typist, [("x", session_saved)])
        r = subprocess.CompletedProcess(cli, 0, typist.finish(), "")
    finally:
        subprocess.run([ENGINE, "rm", "-f", cname], capture_output=True)
        subprocess.run([ENGINE, "rm", "-f", sname], capture_output=True)
        proc.stdin.close()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    path = os.path.join(tmp, "sess.pem")
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return "no session was saved: " + r.stdout[-300:].replace("\n", " ")
    return None


def shell_quote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def check_client_auth(case, outcome, errors, verified=None):
    """The client authentication this library's side reports, for each connection, and, in the client
    role, that the server verified the certificate it was sent. `verified(theirs, subject)` says
    whether the reference's output shows it verified a chain for `subject` (s_server's by default)."""
    if verified is None:
        def verified(theirs, subject):
            # -verify_return_error ends a connection whose chain fails; depth 0 names the leaf.
            return re.search(r"^depth=0 CN ?= ?%s\s*$" % re.escape(subject), theirs, re.M) is not None
    every = getattr(outcome, "every", None) or [outcome.ours]
    wants = case.expect_auth if isinstance(case.expect_auth, list) else [case.expect_auth] * len(every)
    for k, (e, want) in enumerate(zip(every, wants)):
        if e is None or "auth" not in e:
            errors.append("connection %d: no client authentication in our result line" % (k + 1))
            continue
        if e["auth"] != want:
            errors.append("connection %d: client authentication %d, wanted %d" % (k + 1, e["auth"], want))
            continue
        authenticated = want == AUTH_AUTHENTICATED
        if case.role == "server":
            # The certificate this server took is the one s_client was given, byte for byte.
            peer = peer_hash(case.client_id) if authenticated else "-"
            if e["peer"] != peer:
                errors.append("connection %d: peer certificate %s, wanted %s" % (k + 1, e["peer"], peer))
        else:
            # This client's one identity, or none.
            if e["id"] != ("0" if authenticated else "-"):
                errors.append("connection %d: identity %s, wanted %s" % (k + 1, e["id"],
                                                                         "0" if authenticated else "-"))
        # pha is the server's word for a chain that came after the handshake; a client always says 0.
        want_pha = 1 if case.role == "server" and case.pha and authenticated else 0
        if e["pha"] != want_pha:
            errors.append("connection %d: pha=%d, wanted %d" % (k + 1, e["pha"], want_pha))
    if case.role == "client" and AUTH_AUTHENTICATED in wants and \
            not verified(outcome.theirs, subject_of(case.client_id)):
        errors.append("the server did not report verifying %s" % subject_of(case.client_id))
    if case.role == "client" and AUTH_AUTHENTICATED not in wants and \
            any(verified(outcome.theirs, subject_of(k)) for k in list(KINDS) + ["client"]):
        errors.append("the server reports verifying a client certificate this client did not send")


def alerts_of(text):
    """(alert this side sent, alert it received) from the echo program's failure line."""
    m = re.search(r"alert=(\d+) peer_alert=(\d+)", text)
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)


def judge(case, outcome):
    """('pass'|'refused'|'fail', detail)."""
    if case.expect == "refuse":
        if outcome.ok:
            return "fail", "was expected to be refused and was accepted"
        sent, got = alerts_of(outcome.ours_text)
        if case.our_alert is not None and sent != case.our_alert:
            return "fail", "this side sent alert %s, wanted %s: %s" % (sent, case.our_alert, outcome.detail[:200])
        if case.peer_alert is not None and got != case.peer_alert:
            return "fail", "this side was sent alert %s, wanted %s: %s" % (got, case.peer_alert, outcome.detail[:200])
        if case.our_alert is None and case.peer_alert is None:
            return "fail", "a refusal with no alert declared for it"
        for text in case.theirs_has:
            if text not in outcome.theirs:
                return "fail", "OpenSSL's output does not contain %r: %s" % (text, outcome.detail[:200])
        rev_errors = check_rev(case, outcome)
        if rev_errors:
            return "fail", "; ".join(rev_errors)
        if case.expect_auth is not None:
            m = re.search(r"peer_alert=\d+ auth=(\d+)", outcome.ours_text)
            if not m or int(m.group(1)) != case.expect_auth:
                return "fail", "this side reported client authentication %s, wanted %d: %s" % (
                    m.group(1) if m else "nothing", case.expect_auth, outcome.detail[:200])
        return "refused", "alert sent %s, received %s" % (sent, got)
    if not outcome.ok:
        return "fail", outcome.detail[:400]
    errors = []
    check_negotiated(case, outcome.ours, outcome.theirs, errors)
    if case.resumption and not case.replay:
        check_resumption(case, outcome, errors)
    if case.early:
        check_early(case, outcome, errors)
    for text in case.theirs_has:
        if text not in outcome.theirs:
            errors.append("OpenSSL's output does not contain %r" % text)
    if case.resume and outcome.theirs.count("extension_type=psk(41)") != case.psk_count:
        errors.append("the PSK extension was in %d messages of the trace, wanted %d (the ClientHello%s; a "
                      "ServerHello that selected it would add one)"
                      % (outcome.theirs.count("extension_type=psk(41)"), case.psk_count,
                         "s" if case.psk_count > 1 else ""))
    for text in case.theirs_lacks:
        if text in outcome.theirs:
            errors.append("OpenSSL's output contains %r" % text)
    if case.expect_auth is not None:
        check_client_auth(case, outcome, errors)
    errors += check_rev(case, outcome)
    if case.identities and case.role == "server":
        # OpenSSL verified the chain it was sent against this kind's CA: it
        # got the identity the name asked for, or the handshake would have failed.
        pass
    if errors:
        return "fail", "; ".join(errors)
    return "pass", ""


def read_differences():
    names = {}
    if not os.path.exists(DIFFERENCES):
        return names
    with open(DIFFERENCES) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            names[parts[0]] = parts[1] if len(parts) > 1 else ""
    return names


# ------------------------------------------------------------------------------------ plants

# name: (file, text removed, text put in its place, the cases (exact names) it
# must break). The first four damage what is sent; the rest remove a check or a
# rule, and the case that must break each is a refusal (or a plaintext alert)
# whose alert is then the wrong one, or absent.
PLANTS = {
    "record-nonce": ("src/record/record.c",
                     "nonce[GTLS_IV_LEN - 1u - i] ^= (unsigned char)(k->seq >> (8u * i));", "(void)i;",
                     ["client/default-ed", "server/default-ed"]),
    "key-update-label": ("src/record/record.c", '"traffic upd"', '"traffic upx"',
                         ["client/key-update", "server/key-update"]),
    "server-cv-label": ("src/client/verify.c", 'static const char server_label[] = "TLS 1.3, server CertificateVerify";',
                        'static const char server_label[] = "TLS 1.3, client CertificateVerify";',
                        ["server/default-ed", "server/default-p256"]),
    "client-finished": ("src/client/client.c", "result = gtls_finished_verify_data(hash, c->sec.schedule.c_hs, c->scratch.th,\n        c->scratch.verify, &c->scratch.mac);",
                        "result = gtls_finished_verify_data(hash, c->sec.schedule.s_hs, c->scratch.th,\n        c->scratch.verify, &c->scratch.mac);",
                        ["client/default-ed", "client/default-p256"]),
    "alpn-failure": ("src/server/server.c",
                     "  if (!select_alpn(c, o)) {\n    return gtls_conn_fail(c, GTLS_ERR_ALPN,",
                     "  if (!select_alpn(c, o) && 0) {\n    return gtls_conn_fail(c, GTLS_ERR_ALPN,",
                     ["server/refuse-alpn-no-overlap"]),
    "supported-versions": ("src/server/server.c",
                           "  if (tls13 && (enabled & GTLS_VERSION_TLS13) != 0) {",
                           "  if ((enabled & GTLS_VERSION_TLS13) != 0) {",
                           ["server/refuse-tls12-only"]),
    "no-common-scheme": ("src/server/server.c",
                         "  if (c->scheme == 0 && !r->active) {\n    /* A resumed handshake signs nothing, so it needs no scheme. */\n    return gtls_conn_fail(c, GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);\n  }\n  return choose_alpn(c, o);",
                         "  if (c->scheme == 0) {\n    c->scheme = GCERT_SIG_ED25519;\n  }\n  return choose_alpn(c, o);",
                         ["server/refuse-no-common-scheme"]),
    "plaintext-alert-rule": ("src/client/stream.c",
                             "type != GTLS_CT_CHANGE_CIPHER_SPEC &&\n      !(type == GTLS_CT_ALERT && c->state != GTLS_STATE_CONNECTED && len == 2u)) {",
                             "type != GTLS_CT_CHANGE_CIPHER_SPEC) {",
                             ["server/refuse-wrong-name"]),
    "early-skip-off": ("src/server/server.c", "c->early_skip = 1;", "(void)0;",
                       ["server/early-data-fallback", "server/early-data-fallback-retry",
                       "server/early-data-fallback-refresh", "server/early-refused-callback"]),
    "psk-refused": ("src/server/server.c",
                    "result = gtls_msg_parse_ch_psk_offer(e, &c->limits, &o->psk_offer);",
                    "result = GTLS_ERR_UNSUPPORTED; (void)o->psk_offer;",
                    ["server/psk-ticket-fallback", "server/early-data-fallback",
                     "server/early-data-fallback-refresh"]),
    "retry-skip-ends": ("src/client/stream.c",
                        "if (c->early_skip && epoch == GTLS_EPOCH_INITIAL && type == GTLS_CT_APPLICATION_DATA) {",
                        "if (0) {",
                        ["server/early-data-fallback-retry", "server/early-retry"]),
    # Resumption. A binder that is wrong breaks every resumption the other
    # stack makes or takes. The checks that make a ticket pass over are
    # shown by the refusals: a ticket the clock has aged, the name or the ALPN
    # protocol changed, or the key renamed (the same bytes under a new name).
    # A client that took the PSK for granted breaks on a server that did not.
    "resume-binder-transcript": ("src/server/server.c",
                                 "result = gtls_binder_transcript(&c->sec.transcript, msg, o->psk_trunc, c->scratch.th);",
                                 "result = gtls_binder_transcript(&c->sec.transcript, msg, o->psk_trunc - 1u, c->scratch.th);",
                                 ["server/resume-suite-aes128", "server/resume-suite-aes256", "server/resume-suite-chacha",
                                  "server/resume-group-x25519", "server/resume-group-p256", "server/resume-group-p384",
                                  "server/resume-group-x25519mlkem768", "server/resume-group-p256mlkem768", "server/resume-group-p384mlkem1024",
                                  "server/resume-retry-p256", "server/resume-retry-p384-aes256", "server/resume-alpn"]),
    "resume-client-binder": ("src/client/client.c",
                             "result = patch_binder(c, &empty, &c->hello);", "result = GTLS_OK;",
                             ["client/resume-suite-aes128", "client/resume-suite-aes256", "client/resume-suite-chacha",
                              "client/resume-group-x25519", "client/resume-group-p256", "client/resume-group-p384",
                              "client/resume-group-x25519mlkem768", "client/resume-group-p256mlkem768", "client/resume-group-p384mlkem1024",
                              "client/resume-alpn"]),
    "resume-client-binder-retry": ("src/client/client.c",
                                   "result = patch_binder(c, &c->sec.transcript, &h2);", "result = GTLS_OK;",
                                   ["client/resume-retry-p256", "client/resume-retry-p384-aes256"]),
    "resume-age-window": ("src/server/server.c",
                          "gtls_ticket_fresh(t, now, en->age, x->ticket_age_window * 1000u) &&", "1 &&",
                          ["server/resume-refused-clock", "server/early-refused-clock"]),
    "resume-sni": ("src/server/server.c",
                   "  return t->sni_len == o->host.len && names_equal(t->sni, o->host.p, t->sni_len);",
                   "  (void)t;\n  (void)o;\n  return 1;",
                   ["server/resume-refused-name", "server/tls12-resume-refused-name"]),
    "resume-key-name": ("src/session/ticket.c",
                        "gsec_equal(keys[i].name, ticket, GTLS_TICKET_KEY_NAME_LEN) == GSEC_OK) {", "1) {",
                        ["server/resume-refused-key-name", "server/tls12-resume-refused-key-name"]),
    "resume-client-assumes": ("src/client/client.c",
                              "if ((sh.flags & GTLS_SH_FLAG_PSK) != 0) {", "if (c->offer != NULL) {",
                              ["client/resume-refused-new-server", "client/early-refused-new-server"]),
    "resume-alpn": ("src/server/server.c",
                    "(t->alpn_len == 0 || offered_alpn(o, t->alpn, t->alpn_len)) &&", "1 &&",
                    ["server/resume-refused-alpn"]),
    "resume-selected": ("src/server/server.c", "sp.psk = resumed;", "sp.psk = 0;",
                        ["server/resume-suite-aes128", "server/resume-group-p256", "server/resume-retry-p256"]),
    # Early data. A server that never accepts, or never asks the caller, or
    # does not tie the ALPN protocol to the ticket's, or does not wait for
    # EndOfEarlyData; a client that leaves it out of the transcript (OpenSSL's
    # server does not insist that it be sent, so a plant that only drops it breaks
    # no case), or that keeps early_data in the second hello of a retry. (OpenSSL's server never resumes a ticket
    # it has already seen early data offered with, so a client's "resumed, and
    # early data refused" has no case here; the unit tests have it.)
    "early-server-never-accepts": ("src/server/server.c", "  return verdict == 1;\n}",
                                   "  return verdict == 1 && 0;\n}",
                                   ["server/early-suite-aes128", "server/early-suite-aes256", "server/early-suite-chacha",
                                    "server/early-group-x25519", "server/early-group-p256", "server/early-group-p384",
                                    "server/early-group-x25519mlkem768", "server/early-group-p256mlkem768", "server/early-group-p384mlkem1024",
                                    "server/early-alpn", "server/early-compat", "server/early-replay"]),
    "early-server-ignores-callback": ("src/server/server.c", "  return verdict == 1;\n}",
                                      "  return verdict == 1 || 1;\n}",
                                      ["server/early-refused-callback", "server/early-replay"]),
    "early-server-alpn-tie": ("src/server/server.c",
                              "      r->plain.alpn_len != c->alpn_selected_len ||\n"
                              "      gsec_equal(r->plain.alpn, c->alpn_selected, c->alpn_selected_len) != GSEC_OK) {",
                              "      0) {", ["server/early-refused-alpn"]),
    "early-server-eoed-not-awaited": ("src/server/server.c",
                                      "  c->state = early && !c->context->omit_end_of_early_data ? GTLS_STATE_S_WAIT_EOED\n"
                                      "      : c->cert_requested ? GTLS_STATE_S_WAIT_CERT : GTLS_STATE_S_WAIT_FIN;",
                                      "  (void)early;\n  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT\n"
                                      "                                : GTLS_STATE_S_WAIT_FIN;",
                                      ["server/early-suite-aes128", "server/early-group-p256", "server/early-alpn",
                                       "server/early-compat"]),
    "early-client-eoed-not-in-transcript": ("src/client/client.c",
                                   "      result = gtls_transcript_update(&c->sec.transcript, eoed.data, eoed.len);",
                                   "      result = GTLS_OK;",
                                   ["client/early-suite-aes128", "client/early-suite-aes256", "client/early-suite-chacha",
                                    "client/early-group-x25519", "client/early-group-p256", "client/early-group-p384",
                                    "client/early-group-x25519mlkem768", "client/early-group-p256mlkem768", "client/early-group-p384mlkem1024",
                                    "client/early-alpn", "client/early-compat", "client/early-replay"]),
    "early-client-retry-keeps-early": ("src/msg/msg.c",
                                       "    if (e->type == GTLS_EXT_EARLY_DATA) {\n"
                                       "      continue; /* the second hello offers none (section 4.2.10) */\n    }\n",
                                       "", ["client/early-retry"]),
    "sni-selection": ("src/server/server.c",
                      "if (name_rank(&x->identities[i], o->host.p, o->host.len) != rank ||",
                      "if (0 ||",
                      ["server/sni-second", "server/sni-third"]),
    # TLS 1.2, this library's client: a Finished made with the server's label, a ServerKeyExchange
    # signature checked over the wrong randoms, a ServerHello without extended master secret taken,
    # and a HelloRequest left unanswered.
    "tls12-client-finished": ("src/client/client.c",
                              "through CertificateVerify. */\n  if (result == GTLS_OK) {\n"
                              "    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 1, c->scratch.th,",
                              "through CertificateVerify. */\n  if (result == GTLS_OK) {\n"
                              "    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 0, c->scratch.th,",
                              ["client/tls12-default-ed", "client/tls12-default-rsa", "client/tls12-suite-rsa-chacha"]),
    "tls12-ske-signed-randoms": ("src/client/client.c",
                                 "memcpy(content, c->hello.data + 6, GTLS_TLS12_RANDOM_LEN);",
                                 "memcpy(content, c->server_random, GTLS_TLS12_RANDOM_LEN);",
                                 ["client/tls12-default-p256", "client/tls12-default-rsa", "client/tls12-scheme-pkcs256"]),
    "tls12-ems-required": ("src/client/client.c", "if ((sh->flags & GTLS_SH_FLAG_EMS) == 0) {", "if (0) {",
                           ["client/tls12-refuse-no-ems"]),
    "tls12-sentinel-only-client": ("src/client/client.c",
                                   "(sentinel == 2 && (c->context->versions & GTLS_VERSION_TLS13) != 0)",
                                   "sentinel == 2",
                                   ["client/tls12-only-to-a-dual-server", "client/tls12-only-to-a-dual-server-rsa"]),
    "tls12-no-renegotiation": ("src/client/stream.c",
                               "result = gtls_stream_send_alert(c, GTLS_ALERT_WARNING, GTLS_ALERT_NO_RENEGOTIATION);",
                               "result = GTLS_OK;", ["client/tls12-refuse-renegotiation"]),
    # TLS 1.2, this library's server: its Finished made with the client's label, its ServerKeyExchange
    # signed over the randoms in the wrong order, a ClientHello without extended master secret taken,
    # a ClientHello after the handshake left unanswered, the downgrade sentinel left out by a server
    # that could have done 1.3 (seen in s_client's -msg, since a client with 1.2 alone does not check
    # it), and written by one that cannot.
    "tls12-server-finished": ("src/server/server.c",
                              "result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 0, c->scratch.th,",
                              "result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 1, c->scratch.th,",
                              ["server/tls12-default-ed", "server/tls12-default-rsa", "server/tls12-suite-rsa-chacha"]),
    "tls12-server-ske-signed-randoms": ("src/server/server.c",
                                        "memcpy(content, c->client_random, GTLS_TLS12_RANDOM_LEN);\n"
                                        "  memcpy(content + GTLS_TLS12_RANDOM_LEN, c->server_random,",
                                        "memcpy(content, c->server_random, GTLS_TLS12_RANDOM_LEN);\n"
                                        "  memcpy(content + GTLS_TLS12_RANDOM_LEN, c->client_random,",
                                        ["server/tls12-default-p256", "server/tls12-default-rsa",
                                         "server/tls12-scheme-pkcs256"]),
    "tls12-server-ems-required": ("src/server/server.c", "  if (!o->t12.ems) {", "  if (0) {",
                                  ["server/tls12-refuse-no-ems"]),
    "tls12-server-no-renegotiation": ("src/server/server.c", "  return gtls_stream_refuse_renegotiation(c);",
                                      "  return GTLS_OK;", ["server/tls12-refuse-renegotiation"]),
    "tls12-server-sentinel-written": ("src/server/server.c",
                                      "  if ((c->context->versions & GTLS_VERSION_TLS13) != 0) {\n    memcpy(random",
                                      "  if (0) {\n    memcpy(random",
                                      ["server/tls12-dual-ed", "server/tls12-dual-rsa"]),
    "tls12-server-sentinel-only-dual": ("src/server/server.c",
                                        "  if ((c->context->versions & GTLS_VERSION_TLS13) != 0) {\n    memcpy(random",
                                        "  if (1) {\n    memcpy(random",
                                        ["server/tls12-only-to-a-dual-client", "server/tls12-only-to-a-dual-client-rsa"]),
    # TLS 1.2 resumption. The master secret a resumption runs under is the session's: without it
    # every resumed handshake fails at the Finished.
    "tls12-client-resume-master": ("src/client/client.c",
                                   "  memcpy(c->sec.master12, o->master12, sizeof c->sec.master12);\n  result = gtls_tls12_traffic_keys_in(suite, c->sec.master12, c->hello.data + 6",
                                   "  result = gtls_tls12_traffic_keys_in(suite, c->sec.master12, c->hello.data + 6",
                                   ["client/tls12-resume-suite-ecdsa-aes128",
                                    "client/tls12-resume-suite-ecdsa-aes256",
                                    "client/tls12-resume-suite-ecdsa-chacha",
                                    "client/tls12-resume-suite-rsa-aes128",
                                    "client/tls12-resume-suite-rsa-aes256",
                                    "client/tls12-resume-suite-rsa-chacha", "client/tls12-resume-by-id",
                                    "client/tls12-resume-alpn", "client/tls12-resume-dual"]),
    # A client that takes any ServerHello to a hello with a session on offer as a resumption, rather
    # than one that echoes its session id, mistakes a full handshake from another server for one.
    "tls12-client-resume-echo": ("src/client/client.c",
                                 "  if (sh->session_id_len != 0 && sh->session_id_len == c->session_id_len &&\n      gsec_equal(sh->session_id, c->session_id, sh->session_id_len) == GSEC_OK) {",
                                 "  if (offer12(c) != NULL) {",
                                 ["client/tls12-resume-refused-new-server", "client/tls12-resume-refused-new-server-by-id"]),
    "tls12-server-resume-master": ("src/server/server.c",
                                   "  memcpy(c->sec.master12, t->master, sizeof c->sec.master12);\n  result = install_keys12(c, suite);",
                                   "  result = install_keys12(c, suite);",
                                   ["server/tls12-resume-suite-ecdsa-aes128",
                                    "server/tls12-resume-suite-ecdsa-aes256",
                                    "server/tls12-resume-suite-ecdsa-chacha",
                                    "server/tls12-resume-suite-rsa-aes128",
                                    "server/tls12-resume-suite-rsa-aes256",
                                    "server/tls12-resume-suite-rsa-chacha", "server/tls12-resume-alpn",
                                    "server/tls12-resume-dual"]),
    # The age of a 1.2 ticket against its lifetime and this server's.
    "tls12-server-ticket-age": ("src/server/server.c",
                                "return t->issued <= now && (uint64_t)now - (uint64_t)t->issued < t->lifetime &&\n      within_server_lifetime(t, x, now) &&",
                                "return t->issued <= now &&",
                                ["server/tls12-resume-refused-clock"]),
    # The ticket's ALPN protocol against the one this hello selects.
    "tls12-server-ticket-alpn": ("src/server/server.c",
                                 "ticket_names_match(t, o) && t->alpn_len == c->alpn_selected_len &&\n      (t->alpn_len == 0 || gsec_equal(t->alpn, c->alpn_selected, t->alpn_len) == GSEC_OK) &&",
                                 "ticket_names_match(t, o) &&",
                                 ["server/tls12-resume-refused-alpn"]),
    # session_ticket acknowledged to a client that did not ask: OpenSSL refuses the extension.
    "tls12-server-ticket-unasked": ("src/server/server.c",
                                    "c->ticket12_acked = o->t12.session_ticket && x->ticket_count != 0 &&",
                                    "c->ticket12_acked = x->ticket_count != 0 &&",
                                    ["server/tls12-resume-none-without-tickets"]),
    # Client authentication. The client's CertificateVerify context string (RFC 8446 section 4.4.3),
    # which both roles use: OpenSSL refuses what this client signs, and this server what OpenSSL's signs.
    "client-cv-label": ("src/client/verify.c",
                        'static const char client_label[] = "TLS 1.3, client CertificateVerify";',
                        'static const char client_label[] = "TLS 1.3, client CertificateVerifx";',
                        ["client/clientauth-require-ed", "server/clientauth-require-ed", "client/pha-ed",
                         "server/pha-require-ed"]),
    # A TLS 1.2 client CertificateVerify over a transcript one byte short (RFC 5246 section 7.4.8).
    "tls12-client-cv-transcript": ("src/client/clientauth.c",
                                   "c->raw.buf.len, sig, GCERT_SIG_MAX, &sig_len);",
                                   "c->raw.buf.len - 1u, sig, GCERT_SIG_MAX, &sig_len);",
                                   ["client/tls12-clientauth-require-ed", "client/tls12-clientauth-require-rsa"]),
    # A server that takes a client chain its checks refused: unknown issuer, past its dates, the wrong
    # purpose, a key that may not sign.
    "server-takes-refused-chain": ("src/client/clientauth.c",
                                   "  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, alert_for_chain(c, result));",
                                   "  if (result != GTLS_OK && c->role != GTLS_ROLE_SERVER) {\n    return gtls_conn_fail(c, result, alert_for_chain(c, result));",
                                   ["server/clientauth-refuse-unknown-ca", "server/clientauth-refuse-expired",
                                    "server/tls12-clientauth-refuse-purpose",
                                    "server/tls12-clientauth-refuse-key-usage"]),
    # Under require, no certificate is refused with handshake_failure rather than certificate_required
    # (RFC 8446 section 4.4.2.4).
    "require-alert": ("src/client/clientauth.c",
                      "return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_CERTIFICATE_REQUIRED);",
                      "return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_HANDSHAKE_FAILURE);",
                      ["server/clientauth-refuse-require-declined", "server/refuse-pha-require-declined"]),
    # The identity a ticket carried is not reported on the resumed connection: TLS 1.3, TLS 1.2, and the
    # client's own.
    "server-resumed-identity": ("src/server/server.c",
                                "  if (result == GTLS_OK) {\n    c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;\n  }\n  return result;",
                                "  if (result == GTLS_OK) {\n    c->cauth = GTLS_CLIENT_AUTH_NOT_REQUESTED;\n  }\n  return result;",
                                ["server/clientauth-resume-require"]),
    "tls12-server-resumed-identity": ("src/server/server.c",
                                      "      c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;\n    }\n    c->state = GTLS_STATE_CONNECTED;",
                                      "      c->cauth = GTLS_CLIENT_AUTH_NOT_REQUESTED;\n    }\n    c->state = GTLS_STATE_CONNECTED;",
                                      ["server/tls12-clientauth-resume-require"]),
    "client-resumed-identity": ("src/client/client.c",
                                "    c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;\n    c->cauth_identity = c->offer_identity;",
                                "    c->cauth = GTLS_CLIENT_AUTH_NOT_REQUESTED;\n    c->cauth_identity = c->offer_identity;",
                                ["client/clientauth-resume-require", "client/tls12-clientauth-resume-require"]),
    # Post-handshake authentication's transcript leaves out the CertificateRequest (RFC 8446 section
    # 4.4, "Post-Handshake"): this server's, and this client's.
    "pha-server-transcript": ("src/client/clientauth.c",
                              "result = gtls_transcript_update(&c->sec.pha_transcript, m.data, m.len);",
                              "result = GTLS_OK;",
                              ["server/pha-require-ed", "server/pha-require-rsa"]),
    "pha-client-transcript": ("src/client/clientauth.c",
                              "result = gtls_transcript_update(&c->sec.pha_transcript, msg, msg_len);",
                              "result = GTLS_OK; (void)msg; (void)msg_len;",
                              ["client/pha-ed", "client/pha-p256"]),
    # Revocation and OCSP stapling (population_revocation). This library's server: a stale staple sent,
    # a revoked one withheld, the TLS 1.2 status_request acknowledged with no CertificateStatus, a staple
    # sent to a client that did not ask, a staple reported sent and never sent, a must-staple miss not
    # reported, and no store reported as a store holding nothing.
    "stale-staple-sent": ("src/status/status.c",
                          "  if (now >= e->send_until) {\n    return GTLS_STAPLE_WITHHELD_STALE;",
                          "  if (0) {\n    return GTLS_STAPLE_WITHHELD_STALE;",
                          ["server/rev-staple-stale-withheld", "server/tls12-rev-staple-stale-withheld"]),
    "revoked-staple-withheld": ("src/status/staple.c",
                                "    outcome = gtls_status_freshness(e, now);\n    cost = e->len + 8u;",
                                "    outcome = gtls_status_freshness(e, now);\n    if (e->status == GCERT_REVOCATION_REVOKED) {\n"
                                "      outcome = GTLS_STAPLE_WITHHELD_STALE;\n    }\n    cost = e->len + 8u;",
                                ["server/rev-staple-revoked", "server/tls12-rev-staple-revoked"]),
    "tls12-no-certificate-status": ("src/server/server.c",
                                    "  if (result == GTLS_OK && staples->der[0] != NULL) {\n"
                                    "    gtls_buf_init(&m, c->allocator, staples->len[0] + 8u);",
                                    "  if (result == GTLS_OK && staples->der[0] != NULL && 0) {\n"
                                    "    gtls_buf_init(&m, c->allocator, staples->len[0] + 8u);",
                                    ["server/tls12-rev-staple-good", "server/tls12-rev-staple-revoked",
                                     "server/tls12-rev-must-staple-sent", "server/tls12-rev-resume-no-staple"]),
    "staple-sent-unasked": ("src/status/staple.c",
                            "    if (!c->status_asked) {\n      outcome = GTLS_STAPLE_WITHHELD_NOT_ASKED;",
                            "    if (0) {\n      outcome = GTLS_STAPLE_WITHHELD_NOT_ASKED;",
                            ["server/rev-staple-not-asked", "server/tls12-rev-staple-not-asked"]),
    "staple-reported-not-sent": ("src/status/staple.c", "    out->der[i] = e->der;", "    out->der[i] = NULL;",
                                 ["server/rev-staple-good", "server/rev-must-staple-sent",
                                  "server/rev-crl-good-server-taken", "server/tls12-rev-staple-good",
                                  "server/tls12-rev-must-staple-sent", "server/tls12-rev-crl-good-server-taken",
                                  "server/tls12-rev-resume-no-staple"]),
    "must-staple-miss-unreported": ("src/status/staple.c", "    r->must_staple_missed = 1;",
                                    "    r->must_staple_missed = 0;",
                                    ["server/rev-must-staple-missed", "server/tls12-rev-must-staple-missed"]),
    "no-store-misreported": ("src/status/staple.c", "      entry->outcome = GTLS_STAPLE_WITHHELD_NO_STORE;",
                             "      entry->outcome = GTLS_STAPLE_NONE_HELD;",
                             ["server/rev-staple-no-store", "server/tls12-rev-staple-no-store"]),
    # The check of the peer's path, in both roles: a revoked server or client taken, an unsatisfactory
    # staple taken, must-staple not enforced, the modes swapped, the scope ignored, and the staples or
    # the evidence store not read.
    "client-accepts-revoked": ("src/client/revocation.c",
                               "  if (r->verdict == GCERT_PATH_REVOKED) {\n    *result = GTLS_ERR_CERT_REVOKED;",
                               "  if (r->verdict == GCERT_PATH_REVOKED && c->role == GTLS_ROLE_CLIENT) {\n"
                               "    *result = GTLS_OK;\n  } else if (r->verdict == GCERT_PATH_REVOKED) {\n"
                               "    *result = GTLS_ERR_CERT_REVOKED;",
                               ["client/rev-staple-revoked", "client/rev-crl-revoked-server",
                                "client/rev-crl-revoked-intermediate", "client/tls12-rev-staple-revoked",
                                "client/tls12-rev-crl-revoked-server", "client/tls12-rev-crl-revoked-intermediate"]),
    "server-accepts-revoked-client": ("src/client/revocation.c",
                                      "  if (r->verdict == GCERT_PATH_REVOKED) {\n    *result = GTLS_ERR_CERT_REVOKED;",
                                      "  if (r->verdict == GCERT_PATH_REVOKED && c->role == GTLS_ROLE_SERVER) {\n"
                                      "    *result = GTLS_OK;\n  } else if (r->verdict == GCERT_PATH_REVOKED) {\n"
                                      "    *result = GTLS_ERR_CERT_REVOKED;",
                                      ["server/rev-client-revoked-refused", "server/tls12-rev-client-revoked-refused"]),
    # (The handshake goes on past an unsatisfactory staple, as though it were absent.)
    "bad-staple-accepted": ("src/client/revocation.c",
                            "  } else if (r->verdict == GCERT_PATH_BAD_STAPLE) {\n"
                            "    *result = GTLS_ERR_CERT_STATUS;\n"
                            "    *alert = c->role == GTLS_ROLE_SERVER ? GTLS_ALERT_BAD_CERTIFICATE\n"
                            "                                         : GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;\n",
                            "  } else if (r->verdict == GCERT_PATH_BAD_STAPLE) {\n"
                            "    *result = GTLS_OK;\n",
                            ["client/rev-staple-stale", "client/rev-staple-unknown", "client/rev-staple-other-certificate",
                             "client/tls12-rev-staple-stale", "client/tls12-rev-staple-unknown",
                             "client/tls12-rev-staple-other-certificate"]),
    "must-staple-not-enforced": ("src/client/revocation.c",
                                 "  } else if (needs_staple && (staple == GCERT_STAPLE_NONE || staple == GCERT_STAPLE_BAD)) {",
                                 "  } else if (0 && needs_staple && (staple == GCERT_STAPLE_NONE || staple == GCERT_STAPLE_BAD)) {",
                                 ["client/rev-must-staple-missing", "client/tls12-rev-must-staple-missing"]),
    "revocation-modes-swapped": ("src/client/revocation.c",
                                 "  policy->soft_fail = x->revocation_mode == GTLS_REVOCATION_SOFT;",
                                 "  policy->soft_fail = x->revocation_mode != GTLS_REVOCATION_SOFT;",
                                 ["client/rev-no-staple-soft", "client/rev-no-staple-hard",
                                  "client/rev-hard-intermediate-unchecked", "client/rev-client-good-taken",
                                  "server/rev-client-good-taken", "client/tls12-rev-no-staple-soft",
                                  "client/tls12-rev-no-staple-hard", "client/tls12-rev-hard-intermediate-unchecked",
                                  "client/tls12-rev-client-good-taken", "server/tls12-rev-client-good-taken"]),
    "revocation-scope-ignored": ("src/client/revocation.c",
                                 "  in->scope = x->revocation_scope == GTLS_REVOCATION_SCOPE_LEAF ? GCERT_SCOPE_LEAF : GCERT_SCOPE_PATH;",
                                 "  in->scope = GCERT_SCOPE_PATH;",
                                 ["client/rev-hard-leaf-scope", "client/tls12-rev-hard-leaf-scope"]),
    "staples-not-read": ("src/client/revocation.c",
                         "  in->staples = p->staple_count != 0 ? p->staples : NULL;\n  in->staple_count = p->staple_count;",
                         "  in->staples = NULL;\n  in->staple_count = 0;",
                         ["client/rev-staple-good", "client/rev-must-staple-stapled", "client/rev-hard-staple-and-crl",
                          "client/tls12-rev-staple-good", "client/tls12-rev-must-staple-stapled",
                          "client/tls12-rev-hard-staple-and-crl"]),
    "evidence-store-not-read": ("src/client/revocation.c", "  in->store = x->revocation_store;", "  in->store = NULL;",
                                ["client/rev-crl-good-server", "client/rev-crl-revoked-server",
                                 "client/rev-crl-revoked-intermediate", "server/rev-client-revoked-refused",
                                 "server/rev-client-good-taken", "client/tls12-rev-crl-good-server",
                                 "client/tls12-rev-crl-revoked-server", "client/tls12-rev-crl-revoked-intermediate",
                                 "server/tls12-rev-client-revoked-refused", "server/tls12-rev-client-good-taken",
                                 "client/rev-ocsp-store-good", "client/rev-ocsp-store-revoked",
                                 "client/tls12-rev-ocsp-store-good", "client/tls12-rev-ocsp-store-revoked"]),
}


def plant_coverage_problems(cases):
    """The fallback cases only mean something if a plant breaks them: every
    case that offers a ticket must be one a plant is required to break, the
    plants that cut our PSK path must exist, and `make interop-plants` must
    run every plant there is."""
    problems = []
    broken = {m for (_, _, _, must) in PLANTS.values() for m in must}
    for c in cases:
        if c.resume and c.name not in broken:
            problems.append("%s offers a ticket but no plant is required to break it" % c.name)
        if c.resumption and c.name not in broken and not c.unplanted:
            problems.append("%s resumes (or must refuse to) but no plant is required to break it" % c.name)
        if c.rev_leaf and c.name not in broken and not c.unplanted:
            problems.append("%s checks revocation or stapling but no plant is required to break it" % c.name)
    for need in ("early-server-never-accepts", "early-server-ignores-callback", "early-server-alpn-tie",
                 "early-server-eoed-not-awaited", "early-client-eoed-not-in-transcript", "early-client-retry-keeps-early",
                 "psk-refused", "early-skip-off", "resume-binder-transcript", "resume-client-binder",
                 "resume-age-window", "resume-sni", "resume-alpn", "resume-key-name", "resume-client-assumes"):
        if need not in PLANTS:
            problems.append("the plant %s, which cuts this library's PSK or early data path, is gone" % need)
    try:
        with open(os.path.join(ROOT, "Makefile")) as f:
            text = f.read()
        rule = text[text.index("\ninterop-plants:"):]
        rule = rule[:rule.index("\n\n")]
        for n in PLANTS:
            if n not in re.findall(r"[\w-]+", rule):
                problems.append("the plant %s is not run by `make interop-plants`" % n)
    except (OSError, ValueError):
        problems.append("could not read the interop-plants rule from the Makefile")
    return problems


def makefile_image_problems(name, image):
    """The tag `make oracle-build-NAME` builds must be the image containers/IMAGES pins, which is the one
    the harness asks for: a third copy of the pin that nothing else checks."""
    try:
        with open(os.path.join(ROOT, "Makefile")) as f:
            text = f.read()
        rule = text[text.index("\noracle-build-%s:" % name):]
        rule = rule[:rule.index("\n\n")]
    except (OSError, ValueError):
        return ["could not read the oracle-build-%s rule from the Makefile" % name]
    tags = re.findall(r"(?:-t|--tag)\s+(\S+)", rule)
    if tags != [image]:
        return ["`make oracle-build-%s` builds %s; containers/IMAGES pins %s"
                % (name, ", ".join(tags) or "no tag", image)]
    return []


def build_planted(name, rel, old, new, target="build/linux/release/apps/examples/echo"):
    """A scratch copy of the tree (what git tracks, and what it would track) with @p old replaced by
    @p new in @p rel, and @p target (examples/echo unless another is named) built in it against
    $PREFIX. Returns (scratch, the planted binary, None), or (scratch, None, why it could not be
    made); the caller removes the scratch copy. If copying or building raises, the scratch copy is
    removed here before the exception goes on. The harnesses for other stacks, and the bogo gate's
    shim, plant through this too."""
    scratch = tempfile.mkdtemp(prefix="gtls-interop-plant.")
    try:
        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT,
                               capture_output=True).stdout.split(b"\0")
        for f in files:
            if not f:
                continue
            src = os.path.join(ROOT, f.decode())
            dst = os.path.join(scratch, f.decode())
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
        path = os.path.join(scratch, rel)
        text = open(path).read()
        if text.count(old) != 1:
            return scratch, None, ("plant %s: the text to remove occurs %d times in %s (stale plant): "
                                   "nothing was tested" % (name, text.count(old), rel))
        open(path, "w").write(text.replace(old, new))
        prefix = os.environ.get("PREFIX")
        build = subprocess.run(["make", target, "PREFIX=%s" % prefix, "-j2"],
                               cwd=scratch, capture_output=True, text=True)
        planted = os.path.join(scratch, target)
        if build.returncode != 0 or not os.path.exists(planted):
            return scratch, None, "plant %s: the planted copy did not build:\n%s" % (name, build.stderr[-600:])
        return scratch, planted, None
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise


def plant_run(name, args):
    if name not in PLANTS:
        print("unknown plant %r; the plants are: %s" % (name, ", ".join(sorted(PLANTS))))
        return 2
    rel, old, new, must_break = PLANTS[name]
    scratch, planted, why = build_planted(name, rel, old, new)
    try:
        if why:
            print(why)
            return 1
        # Every case that must break, planted, and the same cases, unplanted.
        status = 0
        pems = tempfile.mkdtemp(prefix="gtls-interop-pems.")
        make_pems(pems)
        wanted = [c for c in population() if any(c.name == m for m in must_break)]
        if len(wanted) != len(must_break):
            print("plant %s: a case it must break is not in the population" % name)
            return 1
        for c in wanted:
            tmp = tempfile.mkdtemp(prefix="gtls-interop-case.")
            good = judge(c, run_case(c, args.echo, pems, tmp))
            bad = judge(c, run_case(c, planted, pems, tmp))
            if good[0] not in ("pass", "refused"):
                print("plant %s: %s fails BEFORE the plant (%s), so nothing was measured" % (name, c.name, good[1]))
                status = 1
            elif bad[0] != "fail":
                print("plant %s: %s still %s with the defect planted" % (name, c.name, bad[0].upper()))
                status = 1
            else:
                print("plant %s: %s passes, and fails with the defect planted (%s)" % (name, c.name, bad[1][:100]))
        shutil.rmtree(pems, ignore_errors=True)
        return status
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--echo", default=os.path.join(ROOT, "build/linux/release/apps/examples/echo"))
    ap.add_argument("--only")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--plant")
    ap.add_argument("--anchors", action="store_true")
    args = ap.parse_args()
    if args.anchors:
        # Needs no reference and no build: every plant's text is in the tree
        # exactly once, so a plant that stopped applying (the code moved) fails
        # `make test` rather than going unmeasured until the next interop run.
        bad = 0
        for name, (rel, old, _new, _must) in sorted(PLANTS.items()):
            with open(os.path.join(ROOT, rel)) as f:
                n = f.read().count(old)
            if n != 1:
                print("interop: plant %s: its text occurs %d times in %s (stale plant)" % (name, n, rel),
                      file=sys.stderr)
                bad = 1
        problems = plant_coverage_problems(population()) + typist_problems() + group_matcher_problems()
        for p in problems:
            print("interop: %s" % p, file=sys.stderr)
        if not bad and not problems:
            print("interop: %d plants, each applying exactly once" % len(PLANTS))
        return 1 if bad or problems else 0
    cases = population()
    if args.list:
        for c in cases:
            print(c.name, c.expect)
        return 0
    if not os.path.exists(args.echo):
        print("interop: %s was not built (make build/linux/release/apps/examples/echo)" % args.echo, file=sys.stderr)
        return 2
    why = engine_ok()
    if why:
        print("### interop: the reference is not reachable ###\n%s" % why, file=sys.stderr)
        print("The interop gate was NOT run: that is not a pass.", file=sys.stderr)
        return 1
    print("reference: %s in %s (%s)" % (PIN, IMAGE, ENGINE), flush=True)
    if args.plant:
        return plant_run(args.plant, args)

    if args.only and not [c for c in cases if args.only in c.name]:
        print("interop: --only %r matches no case" % args.only, file=sys.stderr)
        return 2
    declared = read_differences()
    in_code = {c.name for c in cases if c.declared}
    problems = plant_coverage_problems(cases)
    for n in sorted(in_code - set(declared)):
        problems.append("%s is declared in the code but not in DIFFERENCES" % n)
    for n in sorted(set(declared) - in_code):
        problems.append("%s is in DIFFERENCES but no case declares it: a list that describes nothing" % n)
    pems = tempfile.mkdtemp(prefix="gtls-interop-pems.")
    make_pems(pems)
    totals = {"client": [0, 0, 0, 0], "server": [0, 0, 0, 0]}  # cases, passed, refused, failed
    seen_declared = set()
    try:
        for c in cases:
            if args.only and args.only not in c.name:
                continue
            tmp = tempfile.mkdtemp(prefix="gtls-interop-case.")
            started = time.time()
            try:
                outcome = run_case(c, args.echo, pems, tmp)
            except subprocess.TimeoutExpired:
                outcome = Outcome(False, "timed out")
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            verdict, detail = judge(c, outcome)
            t = totals[c.role]
            t[0] += 1
            if verdict == "pass":
                t[1] += 1
                if c.declared:
                    seen_declared.add(c.name)
            elif verdict == "refused":
                t[2] += 1
            else:
                t[3] += 1
                problems.append("%s: %s" % (c.name, detail))
            print("%-8s %-44s %.1fs %s" % (verdict.upper(), c.name, time.time() - started,
                                           ("(" + detail + ")") if detail else ""), flush=True)
    finally:
        shutil.rmtree(pems, ignore_errors=True)
    if args.only:
        print("\nNOTE: --only ran a subset, so the population and pass floors, the declared-difference "
              "check and the plant check were NOT applied: this is not a pass of the gate.")
    if not args.only:
        total = totals["client"][0] + totals["server"][0]
        passed = totals["client"][1] + totals["server"][1]
        if total < POPULATION_FLOOR or totals["client"][0] < POPULATION_FLOOR // 3 or \
                totals["server"][0] < POPULATION_FLOOR // 3 or passed < PASS_FLOOR:
            problems.append("only %d cases ran and %d interoperated: the floors are %d and %d, so a population "
                            "that shrank is not a pass" % (total, passed, POPULATION_FLOOR, PASS_FLOOR))
        for n in sorted(in_code - seen_declared):
            problems.append("%s: a declared difference that no longer happens" % n)
    print()
    print("%-34s %5s %6s %7s %6s" % ("direction", "cases", "passed", "refused", "failed"))
    for role, label in (("client", "this client, OpenSSL s_server"), ("server", "this server, OpenSSL s_client")):
        t = totals[role]
        print("%-34s %5d %6d %7d %6d" % (label, t[0], t[1], t[2], t[3]))
    if problems:
        print("\n### interop: %d problem(s) ###" % len(problems))
        for p in problems:
            print("  " + p)
        return 1
    print("\ninterop: every case interoperated or was refused for its declared reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())
