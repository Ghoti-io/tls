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
"""Write the fuzz seed corpus from the RFC 8448 vectors.

The seeds are the RFC's own server flights, whole and cut after each message,
in the framing fuzz_client expects ([epoch][length][bytes] segments after an
options byte), and each message the parsers read, behind the option byte that
selects its parser. The record fuzzers (server, stream, record) take the RFC's
records, byte for byte, behind their option bytes; the two-endpoint pump takes
option bytes and a few mutation entries. Every byte of content comes from
tests/data/rfc8448; the only bytes written here are option bytes, the
three-byte mutation entries of the pump, the lengths that frame a segment, the
two-byte extension types edited in the RFC's ClientHello to take the server
down each of its refusals, a few seven-byte plaintext records (a
change_cipher_spec, an alert) that need no key, the client-authentication
messages' structures around the RFC's certificate, and the certificate-status
structures around it and around a five-byte OCSPResponse.
`--check` fails if a committed seed differs from what this writes.

The ML-DSA message seeds take their content from tests/data/pki (an ML-DSA
leaf certificate, and its leading bytes as a signature of the right length;
nothing verifies one).

The TLS 1.2 seeds come from tests/data/fuzz12: conversations held between
each harness's own endpoint and a peer (the scripted peers in tests/sim.h, or
this library's other role), recorded by testFuzzseeds12, which also checks
that they are still what those endpoints say. A seed is the options byte the
recording names (with a feed size, an action or the end of the stream added
for a few), then what the peer said: as it was for the record harnesses, and
for fuzz_client as segments, a message to a segment, framed as that harness's
TLS 1.2 mode says. The pump and the resuming pump get TLS 1.2 option bytes.

The status-store seeds are tests/data/revocation's OCSP responses, OpenSSL's,
behind the mode byte status_store_one reads; the pump's revocation seeds are
option bytes alone (the fixtures are the harness's).

A seed this does not write is stale: --check reports it, and a run removes it.

The hybrid seeds (X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024)
need what no vector holds: a ServerHello with a 1120-, 1153- or 1665-byte share
for fuzz_client's hybrid client (options bits 6-7), and ClientHellos that list
and share a hybrid for fuzz_server. Their ECDH parts are the RFC's keys (RFC
8448's X25519 keys, and the P-256 keys of its HelloRetryRequest trace), and,
for P-384, for which it has none, the curve's base point G (FIPS 186), a valid
public key; the ML-KEM parts are written here: an encapsulation key of all zeros, which passes FIPS 203's modulus check,
and a ciphertext of SHA-256 output, which decapsulates (to a key the server
does not hold) under whatever key pair the client drew. The ServerHello echoes
the hybrid client's empty session id (a client without middlebox
compatibility sends none).

The ticket seeds are the one place content is written here that no vector
holds: a ticket is sealed with a key the fuzz harness holds (session_one's, and
server_one's), because no mutation of a byte can make an authentic one, and a
server that never opens one never reaches the checks on what is inside. The
sealing is AES-256-GCM, written out below (the standard library has none) and
checked against two published test vectors before it is used.
"""

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data" / "rfc8448"
FUZZ12 = ROOT / "tests" / "data" / "fuzz12"
CORPUS = ROOT / "tests" / "fuzz" / "corpus"


def load(name):
    out = {}
    for line in (DATA / (name + ".vec")).read_text().splitlines():
        if line and not line.startswith("#"):
            key, value = line.split(" ", 1)
            out[key] = bytes.fromhex(value)
    return out


# ---------------------------------------------------------------- AES-256-GCM

def _sbox():
    box = [0] * 256
    p = q = 1
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09

        def rotl(x, s):
            return ((x << s) | (x >> (8 - s))) & 0xFF

        box[p] = q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4) ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


_S = _sbox()
assert _S[0x00] == 0x63 and _S[0x01] == 0x7C and _S[0x53] == 0xED


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _round_keys(key):
    assert len(key) == 32
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_S[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [_S[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(15)]


def _encrypt_block(rk, block):
    s = [b ^ k for b, k in zip(block, rk[0])]
    for r in range(1, 15):
        s = [_S[b] for b in s]
        s = [s[4 * ((c + row) % 4) + row] for c in range(4) for row in range(4)]
        if r != 14:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                out += [_xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3],
                        a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3],
                        a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3]),
                        (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])]
            s = out
        s = [b ^ k for b, k in zip(s, rk[r])]
    return bytes(s)


def _gmul(x, y):
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z


def gcm_seal(key, iv, aad, plain):
    """AES-256-GCM with a 96-bit IV: (ciphertext, 16-byte tag)."""
    assert len(iv) == 12
    rk = _round_keys(key)
    h = int.from_bytes(_encrypt_block(rk, bytes(16)), "big")
    counter = int.from_bytes(iv + b"\x00\x00\x00\x02", "big")
    ct = b""
    for off in range(0, len(plain), 16):
        ks = _encrypt_block(rk, counter.to_bytes(16, "big"))
        chunk = plain[off:off + 16]
        ct += bytes(a ^ b for a, b in zip(chunk, ks))
        counter = (counter & ~0xFFFFFFFF) | (((counter & 0xFFFFFFFF) + 1) & 0xFFFFFFFF)

    def pad(b):
        return b + bytes(-len(b) % 16)

    data = pad(aad) + pad(ct) + struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    g = 0
    for off in range(0, len(data), 16):
        g = _gmul(g ^ int.from_bytes(data[off:off + 16], "big"), h)
    j0 = _encrypt_block(rk, iv + b"\x00\x00\x00\x01")
    tag = (int.from_bytes(j0, "big") ^ g).to_bytes(16, "big")
    return ct, tag


# McGrew and Viega's test cases 13 and 14 (AES-256, a zero key and IV).
assert gcm_seal(bytes(32), bytes(12), b"", b"")[1].hex() == "530f8afbc74536b9a963b4f1c4cb738b"
_c, _t = gcm_seal(bytes(32), bytes(12), b"", bytes(16))
assert _c.hex() == "cea7403d4d606b6e074ec5d3baf39d18" and _t.hex() == "d0d1c8a799996bf0265b98b5d48ab919"


def ticket_state(suite=0x1301, psk_len=None, age_add=0, issued=1700000000 - 4, lifetime=3600,
                 alpn=b"", sni=b"server", version=1, alpn_len=None, sni_len=None, tail=b"",
                 early=None):
    """The state a ticket seals (session/ticket.c), with any field made wrong on request.
    `early` is the allowance of a version 2 state, written after the lifetime."""
    hlen = 48 if suite == 0x1302 else 32
    n = hlen if psk_len is None else psk_len
    if early is not None and version == 1:
        version = 2
    st = bytes([version]) + struct.pack(">H", suite) + bytes([n]) + bytes([0x55]) * n
    st += struct.pack(">IqI", age_add, issued, lifetime)
    if early is not None:
        st += struct.pack(">I", early)
    st += bytes([len(alpn) if alpn_len is None else alpn_len]) + alpn
    st += bytes([len(sni) if sni_len is None else sni_len]) + sni
    return st + tail


def ticket12_state(suite=0xc02f, protocol=0x0303, ems=1, issued=1700000000 - 4, lifetime=3600,
                   alpn=b"", sni=b"server"):
    """The state of a TLS 1.2 ticket (session/ticket.c, version 3)."""
    st = bytes([3]) + struct.pack(">HH", protocol, suite) + bytes([0x56]) * 48 + bytes([ems])
    st += struct.pack(">qI", issued, lifetime)
    return st + bytes([len(alpn)]) + alpn + bytes([len(sni)]) + sni


def seal_ticket(name_byte, key_byte, state, nonce_seed=1):
    """A ticket as the library writes it: name, nonce, ciphertext, tag."""
    name = bytes([name_byte]) * 16
    nonce = bytes((nonce_seed + i) & 0xFF for i in range(12))
    aad = b"ghoti.io tls ticket v1" + name + nonce
    ct, tag = gcm_seal(bytes([key_byte]) * 32, nonce, aad, state)
    return name + nonce + ct + tag


def segment(epoch, data):
    return bytes([epoch]) + len(data).to_bytes(2, "big") + data


def split_messages(flight):
    out = []
    at = 0
    while at + 4 <= len(flight):
        n = 4 + int.from_bytes(flight[at + 1:at + 4], "big")
        out.append(flight[at:at + n])
        at += n
    assert at == len(flight)
    return out


def load12():
    """The recorded TLS 1.2 conversations: their fields, and the records the peer sent."""
    out = []
    for path in sorted(FUZZ12.glob("*.rec")):
        rec = {"name": path.stem, "records": []}
        for line in path.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            key, value = line.split(" ", 1)
            if key == "r":
                rec["records"].append(bytes.fromhex(value))
            else:
                rec[key] = value
        out.append(rec)
    return out


def segments12(records):
    """fuzz_client's TLS 1.2 framing: epoch 0 a handshake message (one per
    segment), 1 a change_cipher_spec's body, 2 an alert's body, 3 a record as
    it is, which is every record after the first change_cipher_spec and any
    whose version is not 1.2's."""
    out = b""
    keyed = False
    for r in records:
        body = r[5:]
        if keyed or r[1:3] != b"\x03\x03":
            out += segment(3, r)
        elif r[0] == 22:
            for m in split_messages(body):
                out += segment(0, m)
        elif r[0] == 20:
            out += segment(1, body)
            keyed = True
        elif r[0] == 21:
            out += segment(2, body)
        else:
            out += segment(3, r)
    return out


HYBRID_CT = b"".join(hashlib.sha256(b"ghoti tls fuzz ciphertext %d" % i).digest() for i in range(34))[:1088]
HYBRID_EK = bytes(1184)
# SecP384r1MLKEM1024's: the same two shapes at ML-KEM-1024's length, and P-384's base point.
HYBRID_CT_1024 = b"".join(hashlib.sha256(b"ghoti tls fuzz ciphertext %d" % i).digest() for i in range(49))[:1568]
HYBRID_EK_1024 = bytes(1568)
P384_G = bytes.fromhex(
    "04"
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")


def hybrid_server_hello(random, group, share):
    """A ServerHello for fuzz_client's hybrid client: TLS 1.3, AES-128-GCM, echoing its empty session id."""
    exts = struct.pack(">HHH", 0x002b, 2, 0x0304)
    exts += struct.pack(">HHHH", 0x0033, 4 + len(share), group, len(share)) + share
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01\x00" + struct.pack(">H", len(exts)) + exts
    return b"\x02" + struct.pack(">I", len(body))[1:] + body


def with_groups_and_shares(record, groups, shares):
    """The RFC's ClientHello record with its supported_groups and key_share replaced; every length fixed."""
    hs = record[5:]
    assert hs[0] == 1 and record[0] == 22
    at = 4 + 2 + 32
    at += 1 + hs[at]
    at += 2 + struct.unpack(">H", hs[at:at + 2])[0]
    at += 1 + hs[at]
    ext_len = struct.unpack(">H", hs[at:at + 2])[0]
    head, exts = hs[:at], hs[at + 2:at + 2 + ext_len]
    assert at + 2 + ext_len == len(hs)
    out = b""
    seen = set()
    i = 0
    while i < len(exts):
        t, n = struct.unpack(">HH", exts[i:i + 4])
        body = exts[i + 4:i + 4 + n]
        if t == 0x000a:
            g = b"".join(struct.pack(">H", x) for x in groups)
            body = struct.pack(">H", len(g)) + g
        elif t == 0x0033:
            e = b"".join(struct.pack(">HH", x, len(k)) + k for x, k in shares)
            body = struct.pack(">H", len(e)) + e
        seen.add(t)
        out += struct.pack(">HH", t, len(body)) + body
        i += 4 + n
    assert {0x000a, 0x0033} <= seen
    hs = head + struct.pack(">H", len(out)) + out
    hs = hs[:1] + struct.pack(">I", len(hs) - 4)[1:] + hs[4:]
    return record[:3] + struct.pack(">H", len(hs)) + hs


def main():
    check = "--check" in sys.argv
    simple = load("simple-1rtt")
    hrr = load("hrr")
    nst = simple["server.construct-a-newsessionticket-handshake-message.newsessionticket"]
    resumed = load("resumed")
    seeds = {"client": {}, "msg": {}, "server": {}, "stream": {}, "record": {}, "record12": {}, "pump": {},
             "resume": {}, "session": {}, "status": {}}

    def flight(v, name, extra_initial):
        sh = v["server.construct-a-serverhello-handshake-message%s.serverhello" % ("@2" if extra_initial else "")]
        body = v["server.send-handshake-record@%d.payload" % (3 if extra_initial else 2)]
        msgs = split_messages(body)
        opt = 1 if extra_initial else 0
        prefix = bytes([opt])
        if extra_initial:
            prefix += segment(0, v["server.construct-a-serverhello-handshake-message.serverhello"])
        prefix += segment(0, sh)
        seeds["client"][name + "-sh"] = prefix
        for i in range(1, len(msgs) + 1):
            seeds["client"][name + "-flight-%d" % i] = prefix + segment(2, b"".join(msgs[:i]))
        seeds["client"][name + "-whole"] = prefix + segment(2, body)
        seeds["client"][name + "-whole-and-ticket"] = prefix + segment(2, body) + segment(3, nst)
        seeds["client"][name + "-cut-opt"] = bytes([opt | (1 << 1)]) + prefix[1:] + segment(2, body) + segment(3, nst)
        seeds["client"][name + "-tight-limits"] = bytes([opt | 0x10]) + prefix[1:] + segment(2, body)
        return msgs

    msgs = flight(simple, "simple", False)

    # fuzz_client's hybrid client (options bits 6-7): a ServerHello in each
    # hybrid, alone and followed by the RFC's flight (whose keys it does not
    # match), one with a share a byte short, and the default client answered
    # in X25519.
    sh_random = simple["server.construct-a-serverhello-handshake-message.serverhello"][6:38]
    s_x25519 = simple["server.create-an-ephemeral-x25519-key-pair.public-key"]
    s_p256 = hrr["server.create-an-ephemeral-p-256-key-pair.public-key"]
    assert len(s_x25519) == 32 and len(s_p256) == 65 and s_p256[0] == 4
    sh_11ec = hybrid_server_hello(sh_random, 0x11ec, HYBRID_CT + s_x25519)
    sh_11eb = hybrid_server_hello(sh_random, 0x11eb, s_p256 + HYBRID_CT)
    simple_flight = simple["server.send-handshake-record@2.payload"]
    cl = seeds["client"]
    cl["hybrid-x25519mlkem768-sh"] = bytes([0x40]) + segment(0, sh_11ec)
    cl["hybrid-x25519mlkem768-whole"] = bytes([0x40]) + segment(0, sh_11ec) + segment(2, simple_flight)
    cl["hybrid-x25519mlkem768-short-share"] = bytes([0x40]) + segment(0, hybrid_server_hello(
        sh_random, 0x11ec, HYBRID_CT[:-1] + s_x25519))
    cl["hybrid-p256mlkem768-sh"] = bytes([0x80]) + segment(0, sh_11eb)
    cl["hybrid-p256mlkem768-whole"] = bytes([0x80]) + segment(0, sh_11eb) + segment(2, simple_flight)
    sh_11ed = hybrid_server_hello(sh_random, 0x11ed, P384_G + HYBRID_CT_1024)
    cl["hybrid-p384mlkem1024-sh"] = bytes([0x81]) + segment(0, sh_11ed)
    cl["hybrid-p384mlkem1024-whole"] = bytes([0x81]) + segment(0, sh_11ed) + segment(2, simple_flight)
    cl["hybrid-default-sh"] = bytes([0xc0]) + segment(0, sh_11ec)
    cl["hybrid-default-answered-x25519"] = bytes([0xc0]) + segment(0, hybrid_server_hello(sh_random, 0x001d, s_x25519))
    flight(hrr, "hrr", True)
    seeds["client"]["wrong-epoch"] = bytes([0]) + segment(2, simple["server.construct-a-serverhello-handshake-message.serverhello"])

    ch = simple["client.construct-a-clienthello-handshake-message.clienthello"]
    sh = simple["server.construct-a-serverhello-handshake-message.serverhello"]
    hsh = hrr["server.construct-a-serverhello-handshake-message.serverhello"]
    fin = simple["server.construct-a-finished-handshake-message.finished"]
    flight = simple["server.send-handshake-record@2.payload"]
    named = [
        (0, "server-hello", sh[4:]),
        (0, "hello-retry-request", hsh[4:]),
        (1, "encrypted-extensions", msgs[0][4:]),
        (2, "certificate", msgs[1][4:]),
        (3, "certificate-verify", msgs[2][4:]),
        # An empty signature parses (RFC 8446 4.4.3); verification refuses it.
        (3, "certificate-verify-empty-signature", bytes.fromhex("08070000")),
        (4, "new-session-ticket", nst[4:]),
        (5, "client-hello", ch[4:]),
        (6, "retry-client-hello", ch[4:]),
        (7, "client-hello-extensions", ch[4:]),
        (7, "client-hello-extensions-retry", hrr["client.construct-a-clienthello-handshake-message@2.clienthello"][4:]),
        (8, "finished", fin[4:]),
        (8, "finished-sha384", fin[4:] + fin[4:][:16]),
        (8, "key-update", bytes([1])),
        (9, "build-encrypted-extensions", msgs[0][4:]),
        (10, "build-certificate", msgs[1][4:]),
        (11, "build-certificate-verify", msgs[2][4:]),
        (12, "build-server-hello", sh[4:]),
        (1, "encrypted-extensions-early-data", bytes.fromhex("0004002a0000")),
        (1, "encrypted-extensions-early-data-body", bytes.fromhex("0005002a000100")),
        (1, "encrypted-extensions-early-data-and-alpn", struct.pack(">H", 15 + 4) + bytes.fromhex("0010000b0009") + b"\x08http/1.1" + bytes.fromhex("002a0000")),
        (8, "end-of-early-data", b""),
        (8, "end-of-early-data-body", b"\x00"),
        (9 | 32, "build-encrypted-extensions-early-data", b"h2"),
        (9 | 48, "build-encrypted-extensions-early-data-acked", b""),
    ]
    for opt, name, body in named:
        seeds["msg"][name] = bytes([opt]) + body

    # Client authentication's messages (options 14 and 15 of msg_one). The
    # high nibble 0xf0 leaves room for every extension and for eight names of
    # up to 2048 bytes; 0x0f gives a 1.2 seed's raw transcript its whole body
    # as a cap, taken a byte at a time (and allows one name of 16 bytes).
    def v8(b):
        return bytes([len(b)]) + b

    def v16(b):
        return struct.pack(">H", len(b)) + b

    def ext(t, b):
        return struct.pack(">H", t) + v16(b)

    def dn(cn):
        atv = bytes.fromhex("0603550403") + b"\x0c" + v8(cn)
        seq = b"\x30" + v8(atv)
        rdn = b"\x31" + v8(seq)
        return b"\x30" + v8(rdn)

    def names(*cns):
        return b"".join(v16(dn(c)) for c in cns)

    sigs = v16(bytes.fromhex("040308040807"))
    filters = v16(v8(bytes.fromhex("551d0f")) + v16(bytes.fromhex("030205a0")) +
                  v8(bytes.fromhex("551d25")) + v16(b""))
    cr13 = v8(b"\xaa\xbb\xcc") + v16(
        ext(13, sigs) + ext(50, v16(bytes.fromhex("0401"))) +
        ext(47, v16(names(b"Root A", b"Root B"))) + ext(48, filters) +
        ext(5, b"") + ext(0x1a1a, b"\x00"))
    cert_der = msgs[1][4:][1 + 3 + 3:]  # the RFC's server certificate, from its Certificate's first entry
    cert_der = cert_der[:int.from_bytes(msgs[1][4 + 1 + 3:4 + 1 + 3 + 3], "big")]
    cert13_ctx = v8(b"\xaa\xbb\xcc") + struct.pack(">I", len(cert_der) + 5)[1:] + \
        struct.pack(">I", len(cert_der))[1:] + cert_der + b"\x00\x00"
    cr12 = v8(b"\x01\x40") + sigs + v16(names(b"Issuing CA"))
    for opt, name, body in [
        (0xfe, "certificate-request", cr13),
        (0xfe, "certificate-request-minimal", v8(b"") + v16(ext(13, sigs))),
        (0xfe, "certificate-request-no-signature-algorithms", v8(b"") + v16(ext(47, v16(names(b"A"))))),
        (0xfe, "certificate-request-forbidden-extension", v8(b"") + v16(ext(13, sigs) + ext(51, b""))),
        (0xfe, "certificate-request-status-request-body", v8(b"") + v16(ext(13, sigs) + ext(5, bytes.fromhex("0100000000")))),
        (0x0e, "certificate-request-small-caps", cr13),
        (0xfe, "certificate-with-context", cert13_ctx),
        (0xfe, "certificate-empty-with-context", v8(b"\xaa\xbb\xcc") + b"\x00\x00\x00"),
        (0xff, "certificate-request12", cr12),
        (0x0f, "certificate-request12-bytewise", v8(b"\x01\x40") + sigs + v16(names(b"C"))),
        (0xff, "certificate-request12-no-names", v8(b"\x01") + sigs + v16(b"")),
        (0xff, "certificate12-client-empty", b"\x00\x00\x00"),
        (0xff, "certificate12-client", struct.pack(">I", len(cert_der) + 3)[1:] +
         struct.pack(">I", len(cert_der))[1:] + cert_der),
        (0x0f, "post-handshake-auth", b""),
    ]:
        seeds["msg"][name] = bytes([opt]) + body

    # ML-DSA (0x0904 to 0x0906): the long signatures and certificates.
    leaf = (ROOT / "tests" / "data" / "pki" / "mldsa87-leaf.der").read_bytes()
    pq_sigs = v16(bytes.fromhex("090509060904"))

    def v24len(n):
        return struct.pack(">I", n)[1:]
    entry = v24len(len(leaf)) + leaf + b"\x00\x00"
    for opt, name, body in [
        (3, "certificate-verify-mldsa65", bytes.fromhex("0905") + v16(leaf[:3309])),
        (11, "build-certificate-verify-mldsa87", bytes.fromhex("0906") + v16(leaf[:4627])),
        (2, "certificate-mldsa87", b"\x00" + v24len(len(entry)) + entry),
        (0xfe, "certificate-request-mldsa", v8(b"") + v16(ext(13, pq_sigs) + ext(50, pq_sigs))),
        (0xff, "certificate-request12-mldsa", v8(b"\x40") + pq_sigs + v16(b"")),
    ]:
        seeds["msg"][name] = bytes([opt]) + body

    # The certificate-status codec (option 13 of msg_one, status_one). The
    # option byte's high nibble sets msg_one's generic caps as for every
    # option; the first body byte is status_one's own (status_limits): bits
    # 0-1 pick the structure (0 ClientHello status_request, 1
    # CertificateStatus, 2 TLS 1.3 Certificate with staples, 3 TLS 1.2
    # ServerHello), bits 2-5 the largest response (1 << n bytes) and bits 6-7
    # the most staples (1, 2, 3, or 0 for max_certificates). The OCSPResponse
    # bytes are a minimal DER response (malformedRequest): nothing here reads
    # inside one.
    def v24(b):
        return struct.pack(">I", len(b))[1:] + b

    def sel(which, exp=14, staples=1):
        return bytes([which | (exp << 2) | ((staples & 3) << 6)])

    ocsp = bytes.fromhex("30030a0101")
    nonce = bytes.fromhex("3011300f06092b0601050507300102040204" + "00")
    status = b"\x01" + v24(ocsp)

    def entry(der, exts):
        return v24(der) + v16(exts)

    def cert13(*entries):
        return v8(b"") + v24(b"".join(entries))

    sh12 = struct.pack(">H", 0x0303) + sh[4 + 2:4 + 2 + 32] + b"\x00" + struct.pack(">H", 0xc02b) + b"\x00" + \
        v16(ext(0xff01, b"\x00") + ext(23, b"") + ext(5, b""))
    small = bytes(8)
    for opt, name, body in [
        (0xcd, "status-request-client", sel(0) + b"\x01" + v16(b"") + v16(b"")),
        (0xcd, "status-request-responders-and-extensions",
         sel(0, staples=3) + b"\x01" + v16(v16(bytes.fromhex("a1023000")) + v16(bytes.fromhex("a2020400"))) +
         v16(nonce)),
        (0xcd, "status-request-unknown-type", sel(0) + b"\x02" + v16(b"") + v16(b"")),
        (0xcd, "status-request-responders-past-cap", sel(0) + b"\x01" + v16(v16(b"\xa2\x00") * 17) + v16(b"")),
        (0xcd, "status-request-bad-extensions", sel(0) + b"\x01" + v16(b"") + v16(b"\x31\x00")),
        (0xcd, "status-request-empty-extensions-sequence", sel(0) + b"\x01" + v16(b"") + v16(b"\x30\x00")),
        (0xcd, "certificate-status", sel(1) + status),
        (0xcd, "certificate-status-empty", sel(1) + b"\x01" + v24(b"")),
        (0xcd, "certificate-status-type-2", sel(1) + b"\x02" + v24(ocsp)),
        (0xcd, "certificate-status-over-cap", sel(1, exp=2) + status),
        (0xed, "certificate-stapled", sel(2, staples=2) + cert13(entry(cert_der, ext(5, status)), entry(cert_der, b""))),
        (0xed, "certificate-staples-past-cap",
         sel(2) + cert13(entry(cert_der, ext(5, status)), entry(cert_der, ext(5, status)))),
        (0x1d, "certificate-staples-small-caps",
         sel(2, staples=0) + cert13(entry(small, ext(5, status)), entry(small, ext(5, status)))),
        (0xed, "certificate-staple-and-sct", sel(2, staples=2) + cert13(entry(cert_der, ext(5, status) + ext(18, b"")))),
        (0xed, "certificate-entry-forbidden-extension", sel(2, staples=2) + cert13(entry(cert_der, ext(51, b"")))),
        (0xfd, "server-hello12-status-request", bytes([3 | 4]) + sh12),
    ]:
        seeds["msg"][name] = bytes([opt]) + body

    # Resumption: the RFC's resumed ClientHello (a PSK of one identity and one
    # binder, beside early_data) and ServerHello (the PSK selected). The high
    # nibble of the option byte is the cap on extensions, which has to be big
    # enough for the hello's eleven; bits 6 and 7 of the retry's option give it
    # a PSK to write, with a binder of 32 or 48 bytes.
    r_ch = resumed["client.send-handshake-record.payload"]
    r_sh = resumed["server.construct-a-serverhello-handshake-message.serverhello"]
    seeds["msg"]["psk-client-hello-extensions"] = bytes([0xf7]) + r_ch[4:]
    seeds["msg"]["psk-retry-client-hello"] = bytes([0xe6]) + r_ch[4:]
    seeds["msg"]["psk-retry-client-hello-share"] = bytes([0xf6]) + r_ch[4:]
    seeds["msg"]["psk-retry-client-hello-plain"] = bytes([0xb6]) + r_ch[4:]
    seeds["msg"]["psk-server-hello"] = bytes([0x30]) + r_sh[4:]

    # The server, fed the RFC's client records. Option bits: 0 the retry trace,
    # 1-3 the feed size, 4 a server that wants P-256 only, 5 act when done,
    # 6 small limits, 7 end of stream at the end.
    c_ch = simple["client.send-handshake-record.complete-record"]
    c_fin = simple["client.send-handshake-record@2.complete-record"]
    c_app = simple["client.send-application-data-record.complete-record"]
    c_alert = simple["client.send-alert-record.complete-record"]
    h_ch1 = hrr["client.send-handshake-record.complete-record"]
    h_ch2 = hrr["client.send-handshake-record@2.complete-record"]
    h_fin = hrr["client.send-handshake-record@3.complete-record"]
    h_alert = hrr["client.send-alert-record.complete-record"]
    srv = seeds["server"]
    srv["hello"] = bytes([0]) + c_ch
    srv["hello-and-finished"] = bytes([0]) + c_ch + c_fin
    srv["whole"] = bytes([0]) + c_ch + c_fin + c_app + c_alert
    srv["whole-act"] = bytes([0x20]) + c_ch + c_fin + c_app
    srv["whole-act-eof"] = bytes([0xa0]) + c_ch + c_fin + c_app
    srv["whole-small-limits"] = bytes([0x40]) + c_ch + c_fin + c_app
    srv["whole-bytewise"] = bytes([0x02]) + c_ch + c_fin + c_app + c_alert
    # A feed byte (0xF8-0xFF, which no record starts with) behind the options:
    # its low three bits pick the client harness's feed sizes.
    srv["whole-in-twos"] = bytes([0x00, 0xFA]) + c_ch + c_fin + c_app + c_alert
    srv["whole-in-threes"] = bytes([0x00, 0xFB]) + c_ch + c_fin + c_app + c_alert
    srv["truncated-hello"] = bytes([0x80]) + c_ch[:len(c_ch) // 2]
    srv["eof-before-anything"] = bytes([0x80])
    srv["retry-from-simple-hello"] = bytes([0x10]) + c_ch
    srv["retry-then-hello-again"] = bytes([0x10]) + c_ch + c_ch
    srv["retry-trace"] = bytes([0x11]) + h_ch1 + h_ch2 + h_fin + h_alert
    srv["retry-trace-bytewise"] = bytes([0x13]) + h_ch1 + h_ch2 + h_fin
    srv["unexpected-hello-after-flight"] = bytes([0]) + c_ch + c_ch
    srv["app-data-first"] = bytes([0]) + c_app

    # ClientHellos that list and share each hybrid, to the default server,
    # which lists the hybrids first; and one that lists X25519MLKEM768 but
    # shares only X25519, which that server answers with a HelloRetryRequest.
    c_x25519 = simple["client.create-an-ephemeral-x25519-key-pair.public-key"]
    c_p256 = hrr["client.create-an-ephemeral-p-256-key-pair.public-key"]
    assert len(c_x25519) == 32 and len(c_p256) == 65 and c_p256[0] == 4
    srv["hybrid-x25519mlkem768-hello"] = bytes([0]) + with_groups_and_shares(
        c_ch, [0x11ec, 0x001d], [(0x11ec, HYBRID_EK + c_x25519)])
    srv["hybrid-p256mlkem768-hello"] = bytes([0]) + with_groups_and_shares(
        c_ch, [0x11eb, 0x0017], [(0x11eb, c_p256 + HYBRID_EK)])
    srv["hybrid-p384mlkem1024-hello"] = bytes([0]) + with_groups_and_shares(
        c_ch, [0x11ed, 0x0018], [(0x11ed, P384_G + HYBRID_EK_1024)])
    srv["hybrid-default-shape-hello"] = bytes([0]) + with_groups_and_shares(
        c_ch, [0x11ec, 0x11eb, 0x001d, 0x0017, 0x0018], [(0x11ec, HYBRID_EK + c_x25519), (0x001d, c_x25519)])
    srv["hybrid-listed-x25519-shared-hello"] = bytes([0]) + with_groups_and_shares(
        c_ch, [0x11ec, 0x001d], [(0x001d, c_x25519)])
    # A byte at a time (bit 1), so the flight is sent before the Finished fails.
    srv["hybrid-x25519mlkem768-hello-and-finished"] = bytes([0x02]) + srv["hybrid-x25519mlkem768-hello"][1:] + c_fin

    # The server, fed the RFC's ClientHello with one field edited in place (the
    # lengths do not change): the paths a refusal takes.
    def edit(record, old, new):
        assert record.count(old) == 1, old.hex()
        return record.replace(old, new)

    srv["refuse-compression"] = bytes([0]) + c_ch[:5 + 48] + b"\x01" + c_ch[5 + 49:]
    srv["refuse-no-versions"] = bytes([0]) + edit(c_ch, bytes.fromhex("002b0003020304"), bytes.fromhex("0a2b0003020304"))
    # A pre_shared_key anywhere but last, and an early_data with a body: both
    # are refused by shape (the first extension of the RFC's hello is edited).
    srv["refuse-psk-not-last"] = bytes([0]) + edit(c_ch, bytes.fromhex("001c00024001"), bytes.fromhex("002900024001"))
    srv["refuse-early-data-body"] = bytes([0]) + edit(c_ch, bytes.fromhex("001c00024001"), bytes.fromhex("002a00024001"))

    # A pre_shared_key and an early_data extension appended to the RFC's
    # hello, which fixes up its three lengths. The server ignores the offer,
    # skips the early-data records, and reads the (now wrong) Finished.
    def with_ext(record, ext_type, body):
        ext = struct.pack(">HH", ext_type, len(body)) + body
        hs = record[5:]
        assert hs[0] == 1 and record[0] == 22
        sid = 4 + 2 + 32
        at = sid + 1 + hs[sid]
        at += 2 + struct.unpack(">H", hs[at:at + 2])[0]
        at += 1 + hs[at]
        ext_len = struct.unpack(">H", hs[at:at + 2])[0]
        assert at + 2 + ext_len == len(hs)
        hs = hs[:at] + struct.pack(">H", ext_len + len(ext)) + hs[at + 2:] + ext
        hs = hs[:1] + struct.pack(">I", len(hs) - 4)[1:] + hs[4:]
        return record[:3] + struct.pack(">H", len(hs)) + hs

    def psk_body(identities, binders, binder_len=32, id_len=8, last_id_len=None, first_binder_len=None):
        ids = b""
        for i in range(identities):
            n = last_id_len if (last_id_len is not None and i == identities - 1) else id_len
            ids += struct.pack(">H", n) + bytes([0x50 + i]) * n + b"\x00\x00\x12\x34"
        bnd = b""
        for i in range(binders):
            n = first_binder_len if (first_binder_len is not None and i == 0) else binder_len
            bnd += bytes([n]) + bytes([0x60 + i]) * n
        return struct.pack(">H", len(ids)) + ids + struct.pack(">H", len(bnd)) + bnd

    def strip_ext(record, ext_type):
        """The record without every extension of this type, the three lengths fixed up."""
        hs = record[5:]
        sid = 4 + 2 + 32
        at = sid + 1 + hs[sid]
        at += 2 + struct.unpack(">H", hs[at:at + 2])[0]
        at += 1 + hs[at]
        ext_len = struct.unpack(">H", hs[at + 0:at + 2])[0]
        exts = hs[at + 2:at + 2 + ext_len]
        out, k = b"", 0
        while k < len(exts):
            t, n = struct.unpack(">HH", exts[k:k + 4])
            if t != ext_type:
                out += exts[k:k + 4 + n]
            k += 4 + n
        hs = hs[:at] + struct.pack(">H", len(out)) + out
        hs = hs[:1] + struct.pack(">I", len(hs) - 4)[1:] + hs[4:]
        return record[:3] + struct.pack(">H", len(hs)) + hs

    def early_record(n):
        return b"\x17\x03\x03" + struct.pack(">H", n) + b"\xa5" * n

    ch_psk = with_ext(c_ch, 0x29, psk_body(1, 1))
    ch_early_only = with_ext(c_ch, 0x2a, b"")
    ch_early = with_ext(ch_early_only, 0x29, psk_body(1, 1))     # early_data beside a PSK: the window opens
    ch_psk_early = with_ext(ch_early_only, 0x29, psk_body(2, 2))
    srv["psk-offer"] = bytes([0]) + ch_psk + c_fin
    srv["psk-offer-bad-count"] = bytes([0]) + with_ext(c_ch, 0x29, psk_body(2, 1))
    srv["psk-offer-short-binder"] = bytes([0]) + with_ext(c_ch, 0x29, psk_body(2, 2, 8))
    srv["psk-offer-binder-31"] = bytes([0]) + with_ext(c_ch, 0x29, psk_body(2, 2, first_binder_len=31))
    srv["psk-offer-empty-identity"] = bytes([0]) + with_ext(c_ch, 0x29, psk_body(2, 2, last_id_len=0))
    srv["psk-offer-no-identities"] = bytes([0]) + with_ext(c_ch, 0x29, psk_body(0, 1))
    # The small-limits server allows one identity of 12 bytes: each cap's LIMIT return.
    srv["psk-offer-too-many-identities"] = bytes([0x40]) + with_ext(c_ch, 0x29, psk_body(2, 2))
    srv["psk-offer-identity-too-long"] = bytes([0x40]) + with_ext(c_ch, 0x29, psk_body(1, 1, id_len=13))
    srv["psk-offer-too-many-binders"] = bytes([0x40]) + with_ext(c_ch, 0x29, psk_body(1, 2))
    srv["psk-offer-at-the-limits"] = bytes([0x40]) + with_ext(c_ch, 0x29, psk_body(1, 1, id_len=12))
    srv["psk-without-modes"] = bytes([0]) + with_ext(strip_ext(c_ch, 45), 0x29, psk_body(1, 1))
    srv["psk-with-bad-modes"] = bytes([0]) + with_ext(edit(c_ch, bytes.fromhex("002d00020101"), bytes.fromhex("002d00020501")), 0x29, psk_body(1, 1))
    srv["early-data-body"] = bytes([0]) + with_ext(c_ch, 0x2a, b"\x00\x00")
    srv["early-data-skipped"] = bytes([0]) + ch_early + early_record(40) + early_record(300) + c_fin + c_app
    srv["early-data-skipped-bytewise"] = bytes([0x02]) + ch_psk_early + early_record(60) + c_fin + c_app
    srv["early-data-small-limits"] = bytes([0x40]) + ch_early + early_record(40) + early_record(300) + c_fin
    srv["early-data-then-garbage"] = bytes([0]) + ch_early + early_record(40) + c_fin + early_record(20)
    srv["early-data-after-retry"] = bytes([0x10]) + ch_early + early_record(40) + early_record(16384 + 256) + c_ch
    srv["early-data-retry-dropped"] = bytes([0x10]) + ch_early + early_record(40) + ch_psk
    srv["early-data-in-second-hello"] = bytes([0x10]) + ch_early + early_record(40) + ch_early
    srv["early-data-between-fragments"] = bytes([0x10]) + ch_early + early_record(40) + ch_psk[:5].replace(ch_psk[3:5], struct.pack(">H", 50)) + ch_psk[5:55] + early_record(40)
    srv["early-data-without-psk"] = bytes([0]) + ch_early_only + early_record(40)
    srv["no-early-data-then-garbage"] = bytes([0]) + c_ch + early_record(40)
    srv["refuse-cookie"] = bytes([0]) + edit(c_ch, bytes.fromhex("001c00024001"), bytes.fromhex("002c00024001"))
    srv["refuse-bad-alpn"] = bytes([0]) + edit(c_ch, bytes.fromhex("001c00024001"), bytes.fromhex("001000024001"))
    srv["refuse-plain-alert-after-hello"] = bytes([0]) + c_ch + bytes.fromhex("1503030002 0100".replace(" ", ""))
    srv["refuse-plain-alert-first"] = bytes([0]) + bytes.fromhex("15030300020100")
    srv["refuse-ccs-first"] = bytes([0]) + bytes.fromhex("140303000101") + c_ch
    srv["ccs-after-hello"] = bytes([0]) + c_ch + bytes.fromhex("140303000101") + c_fin
    srv["refuse-wrong-size-alert"] = bytes([0]) + c_ch + bytes.fromhex("150303000301 0000".replace(" ", ""))

    # Tickets, for the server. server_one's keyring is one key whose name and
    # bytes are all 0x6b, and the clock is 1700000000; a ticket sealed under it
    # is authentic, so the checks on what it says are reached (a binder that is
    # wrong ends each of these that qualifies). The RFC's hello names "server".
    def hs_fix(record, hs):
        hs = hs[:1] + struct.pack(">I", len(hs) - 4)[1:] + hs[4:]
        return record[:3] + struct.pack(">H", len(hs)) + hs

    def set_suites(record, suites):
        hs = record[5:]
        at = 4 + 2 + 32
        at += 1 + hs[at]
        old = struct.unpack(">H", hs[at:at + 2])[0]
        new = b"".join(struct.pack(">H", x) for x in suites)
        return hs_fix(record, hs[:at] + struct.pack(">H", len(new)) + new + hs[at + 2 + old:])

    def replace_ext(record, ext_type, body):
        hs = record[5:]
        at = 4 + 2 + 32
        at += 1 + hs[at]
        at += 2 + struct.unpack(">H", hs[at:at + 2])[0]
        at += 1 + hs[at]
        ext_len = struct.unpack(">H", hs[at:at + 2])[0]
        exts = hs[at + 2:at + 2 + ext_len]
        out, k, found = b"", 0, False
        while k < len(exts):
            t, n = struct.unpack(">HH", exts[k:k + 4])
            if t == ext_type:
                out += struct.pack(">HH", t, len(body)) + body
                found = True
            else:
                out += exts[k:k + 4 + n]
            k += 4 + n
        assert found
        return hs_fix(record, hs[:at] + struct.pack(">H", len(out)) + out)

    def psk_ticket(ticket, binder_len=32):
        ids = struct.pack(">H", len(ticket)) + ticket + b"\x00\x00\x12\x34"
        bnd = bytes([binder_len]) + bytes([0x60]) * binder_len
        return struct.pack(">H", len(ids)) + ids + struct.pack(">H", len(bnd)) + bnd

    def server_ticket(suite):
        return seal_ticket(0x6b, 0x6b, ticket_state(suite=suite))

    p256_share = struct.pack(">H", 2 + 2 + 65) + struct.pack(">HH", 0x0017, 65) + b"\x04" + bytes(range(64))
    srv["ticket-resumes-binder-wrong"] = bytes([0]) + with_ext(c_ch, 0x29, psk_ticket(server_ticket(0x1301)))
    srv["ticket-suite-not-offered"] = bytes([0]) + with_ext(set_suites(c_ch, [0x1301]), 0x29, psk_ticket(server_ticket(0x1303)))
    srv["ticket-suite-not-in-context"] = bytes([0x08]) + with_ext(c_ch, 0x29, psk_ticket(server_ticket(0x1302)))
    srv["ticket-issue-limit"] = bytes([0x08]) + c_ch + c_fin
    srv["ticket-retry-other-suite"] = bytes([0x10]) + with_ext(c_ch, 0x29, psk_body(1, 1)) + \
        with_ext(replace_ext(c_ch, 0x33, p256_share), 0x29, psk_ticket(server_ticket(0x1303)))
    srv["ticket-retry-same-suite"] = bytes([0x10]) + with_ext(c_ch, 0x29, psk_body(1, 1)) + \
        with_ext(replace_ext(c_ch, 0x33, p256_share), 0x29, psk_ticket(server_ticket(0x1301)))
    srv["ticket-for-another-name"] = bytes([0]) + with_ext(c_ch, 0x29, psk_ticket(
        seal_ticket(0x6b, 0x6b, ticket_state(sni=b"other"))))
    srv["ticket-expired"] = bytes([0]) + with_ext(c_ch, 0x29, psk_ticket(
        seal_ticket(0x6b, 0x6b, ticket_state(issued=1700000000 - 100000))))
    srv["ticket-of-an-unknown-key"] = bytes([0]) + with_ext(c_ch, 0x29, psk_ticket(
        seal_ticket(0x6b, 0x6a, ticket_state())))

    # Early data (spec 8b). A ticket whose state is version 2 carries an
    # allowance; a ClientHello that offers it with early_data, with a binder that
    # is right (computed here from the RFC's hashes: SHA-384, HMAC and HKDF are in
    # the standard library) opens the early key, and the records after it are
    # sealed under that key (AES-256-GCM, written out above). The server accepts
    # when the size of the whole input is even, and refuses when it is odd (the
    # harness's replay decision), so a pad byte after the records, which a
    # server in S_WAIT_FIN reads as the start of a record, chooses.
    import hmac as _hmac

    def _expand_label(h, secret, label, context, length):
        info = struct.pack(">H", length) + bytes([6 + len(label)]) + b"tls13 " + label + bytes([len(context)]) + context
        out, block, i = b"", b"", 1
        while len(out) < length:
            block = _hmac.new(secret, block + info + bytes([i]), h).digest()
            out += block
            i += 1
        return out[:length]

    def early_flight(suite=0x1302, allowance=100, ticket_kw=None, alpn=None, extra_ext=True, unknown_first=False):
        """(ClientHello record, the early key and IV, hash name) for a ticket sealed
        under server_one's key with this allowance."""
        h = hashlib.sha384 if suite == 0x1302 else hashlib.sha256
        hl = 48 if suite == 0x1302 else 32
        psk = bytes([0x55]) * hl
        kw = dict(suite=suite, early=allowance)
        kw.update(ticket_kw or {})
        ticket = seal_ticket(0x6b, 0x6b, ticket_state(**kw))
        rec = c_ch
        if alpn is not None:
            lst = bytes([len(alpn)]) + alpn
            rec = with_ext(rec, 0x10, struct.pack(">H", len(lst)) + lst)
        if extra_ext:
            rec = with_ext(rec, 0x2a, b"")
        ids = struct.pack(">H", len(ticket)) + ticket + b"\x00\x00\x00\x00"
        n_binders = 1
        if unknown_first:
            # A second identity behind one that is no ticket: the PSK selected is not the first offered.
            ids = struct.pack(">H", 8) + bytes([0x7e]) * 8 + b"\x00\x00\x00\x00" + ids
            n_binders = 2
        placeholder = struct.pack(">H", len(ids)) + ids + struct.pack(">H", n_binders * (1 + hl)) + \
            (bytes([hl]) + bytes(hl)) * n_binders
        rec = with_ext(rec, 0x29, placeholder)
        hs = rec[5:]
        early = _hmac.new(bytes(hl), psk, h).digest()
        binder_key = _expand_label(h, early, b"res binder", h(b"").digest(), hl)
        fin_key = _expand_label(h, binder_key, b"finished", b"", hl)
        binder = _hmac.new(fin_key, h(hs[:-(2 + n_binders * (1 + hl))]).digest(), h).digest()
        hs = hs[:-hl] + binder
        rec = rec[:5] + hs
        c_e = _expand_label(h, early, b"c e traffic", h(hs).digest(), hl)
        key = _expand_label(h, c_e, b"key", b"", 32)
        iv = _expand_label(h, c_e, b"iv", b"", 12)
        return rec, key, iv

    def seal_record(key, iv, seq, inner_type, data):
        nonce = bytes(a ^ b for a, b in zip(iv, bytes(4) + struct.pack(">Q", seq)))
        plain = data + bytes([inner_type])
        header = b"\x17\x03\x03" + struct.pack(">H", len(plain) + 16)
        ct, tag = gcm_seal(key, nonce, header, plain)
        return header + ct + tag

    def even_input(opt, build):
        """build(n) with n bytes of early data, with n chosen so that the input, opt included, is even."""
        for n in (40, 41):
            body = build(n)
            if (1 + len(body)) % 2 == 0:
                return bytes([opt]) + body
        return bytes([opt]) + body + b"\x00"   # a stray byte, which a server reads as the start of a record

    def odd_input(opt, build):
        for n in (40, 41):
            body = build(n)
            if (1 + len(body)) % 2 == 1:
                return bytes([opt]) + body
        return bytes([opt]) + body + b"\x00"   # a stray byte, which a server reads as the start of a record

    ch_e, ek, eiv = early_flight()
    eoed = lambda seq: seal_record(ek, eiv, seq, 22, bytes([5, 0, 0, 0]))
    srv["early-accepted"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1) + c_fin)
    srv["early-accepted-bytewise"] = even_input(0x02, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1) + c_fin)
    srv["early-accepted-act"] = even_input(0x20, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1) + c_fin)
    srv["early-accepted-small-limits"] = even_input(0x40, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1) + c_fin)
    srv["early-accepted-two-records"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + seal_record(ek, eiv, 1, 23, b"F" * 20) + eoed(2) + c_fin)
    srv["early-refused-by-the-callback"] = odd_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1) + c_fin)
    srv["early-no-end"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + c_fin)
    srv["early-end-first"] = even_input(0x00, lambda n: ch_e + eoed(0) + c_fin)
    srv["early-bad-record"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n)[:-1] + b"\x00" + eoed(1))
    srv["early-over-the-allowance"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * 60) + seal_record(ek, eiv, 1, 23, b"E" * (n + 20)))
    srv["early-exactly-the-allowance"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * 100) + eoed(1) + c_fin[:n % 3])
    srv["early-eoed-with-a-body"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + seal_record(ek, eiv, 1, 22, bytes([5, 0, 0, 1, 0])))
    srv["early-eoed-twice"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1) + eoed(2))
    srv["early-wrong-message-for-eoed"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 23, b"E" * n) + seal_record(ek, eiv, 1, 22, bytes([20, 0, 0, 0])))
    srv["early-alert-in-the-early-phase"] = even_input(0x00, lambda n: ch_e + seal_record(ek, eiv, 0, 21, bytes([1, 0])))
    srv["early-ccs-in-the-early-phase"] = even_input(0x00, lambda n: ch_e + bytes.fromhex("140303000101") + seal_record(ek, eiv, 0, 23, b"E" * n) + eoed(1))
    ch_small, sk, siv = early_flight(allowance=4)
    srv["early-empty-records-end-it"] = even_input(0x00, lambda n: ch_small + b"".join(seal_record(sk, siv, i, 23, b"") for i in range(6)) + c_fin[:n % 2])
    ch_alpn, ak, aiv = early_flight(alpn=b"http/1.1")
    srv["early-refused-alpn-differs"] = even_input(0x00, lambda n: ch_alpn + seal_record(ak, aiv, 0, 23, b"E" * n) + c_fin)
    ch_none, nk, niv = early_flight(allowance=0, ticket_kw={"early": None})
    srv["early-ticket-without-an-allowance"] = even_input(0x00, lambda n: ch_none + seal_record(nk, niv, 0, 23, b"E" * n) + c_fin)
    ch_256, k256, iv256 = early_flight(suite=0x1301)
    srv["early-sha256-suite"] = even_input(0x00, lambda n: ch_256 + c_fin[:n % 2])
    ch_two, tk, tiv = early_flight(unknown_first=True)
    srv["early-psk-not-first-is-not-early"] = even_input(0x00, lambda n: ch_two + seal_record(tk, tiv, 0, 23, b"E" * n) + c_fin)
    ch_retry_e, rk, riv = early_flight()
    srv["early-then-retry"] = even_input(0x10, lambda n: ch_retry_e + seal_record(rk, riv, 0, 23, b"E" * n) + c_ch)

    # The client, fed the RFC's server records.
    s_sh = simple["server.send-handshake-record.complete-record"]
    s_flight = simple["server.send-handshake-record@2.complete-record"]
    s_nst = simple["server.send-handshake-record@3.complete-record"]
    s_app = simple["server.send-application-data-record.complete-record"]
    s_alert = simple["server.send-alert-record.complete-record"]
    h_hrr = hrr["server.send-handshake-record.complete-record"]
    h_sh = hrr["server.send-handshake-record@2.complete-record"]
    h_flight = hrr["server.send-handshake-record@3.complete-record"]
    st = seeds["stream"]
    st["hello"] = bytes([0]) + s_sh
    st["hello-and-flight"] = bytes([0]) + s_sh + s_flight
    st["whole"] = bytes([0]) + s_sh + s_flight + s_nst + s_app + s_alert
    st["whole-act"] = bytes([0x20]) + s_sh + s_flight + s_nst + s_app
    st["whole-act-eof"] = bytes([0xa0]) + s_sh + s_flight + s_nst + s_app
    st["whole-small-limits"] = bytes([0x40]) + s_sh + s_flight + s_nst + s_app
    st["whole-bytewise"] = bytes([0x02]) + s_sh + s_flight + s_nst + s_app + s_alert
    st["whole-in-threes"] = bytes([0x06]) + s_sh + s_flight + s_nst + s_app + s_alert
    st["truncated-flight"] = bytes([0x80]) + s_sh + s_flight[:len(s_flight) // 2]
    st["retry-trace"] = bytes([0x01]) + h_hrr + h_sh + h_flight + hrr["server.send-alert-record.complete-record"]
    st["retry-trace-bytewise"] = bytes([0x03]) + h_hrr + h_sh + h_flight
    st["retry-trace-act"] = bytes([0x21]) + h_hrr + h_sh + h_flight
    st["alert-first"] = bytes([0]) + s_alert
    st["plain-close-notify"] = bytes([0]) + bytes.fromhex("15030300020100")
    st["plain-close-notify-after-hello"] = bytes([0]) + s_sh + bytes.fromhex("15030300020100")
    st["wrong-size-plain-alert"] = bytes([0]) + s_sh + bytes.fromhex("150303000301 0000".replace(" ", ""))
    st["ccs-between-hello-and-flight"] = bytes([0]) + s_sh + bytes.fromhex("140303000101") + s_flight
    st["ccs-three-times"] = bytes([0]) + s_sh + bytes.fromhex("140303000101140303000101140303000101") + s_flight
    st["ccs-after-connected"] = bytes([0]) + s_sh + s_flight + bytes.fromhex("140303000101")
    st["plain-alert-connected"] = bytes([0]) + s_sh + s_flight + bytes.fromhex("15030300020100")

    # The record layer: seal-and-open (option bits 0-1 suite, 2 padding), and
    # open-only on real records.
    rc = seeds["record"]
    rc["seal-aes128"] = bytes([0]) + flight[:100]
    rc["seal-aes256-padded"] = bytes([5]) + flight[:300]
    rc["seal-chacha"] = bytes([2]) + nst
    rc["seal-empty"] = bytes([0])
    rc["open-trace-record"] = bytes([8]) + s_flight
    rc["open-trace-app"] = bytes([8]) + s_app
    rc["open-trace-alert"] = bytes([10]) + s_alert

    # The TLS 1.2 record layer (record12_one): option bits 0-2 the suite, 3-4
    # the mode, 5 the client's keys, 6 a limit of 1-3 records, 7 a counter
    # four records short of its bound.
    r12 = seeds["record12"]
    names12 = ["ecdsa-aes128", "ecdsa-aes256", "rsa-aes128", "rsa-aes256", "rsa-chacha", "ecdsa-chacha"]
    text = bytes((i * 7 + 3) & 255 for i in range(300))
    for i, name in enumerate(names12):
        r12["seal-" + name + "-server"] = bytes([i]) + text[:60 + 20 * i]
        r12["seal-" + name + "-client"] = bytes([i | 0x20]) + text[:41 + 30 * i]
    r12["seal-empty-gcm"] = bytes([0])
    r12["seal-empty-chacha"] = bytes([4 | 0x20])
    r12["seal-two-records-chacha"] = bytes([5]) + bytes(range(256)) * 64 + b"after the first record"
    r12["seal-limit-gcm"] = bytes([0x40 | 1]) + text[:50]
    r12["seal-limit-chacha-client"] = bytes([0x40 | 0x20 | 5]) + text[:31]
    r12["seal-near-the-bound-gcm"] = bytes([0x80 | 3]) + text[:100]
    r12["seal-near-the-bound-chacha"] = bytes([0x80 | 4]) + text[:100]
    r12["seal-limit-and-bound"] = bytes([0xc0]) + text[:10]
    # Mode 1: two bytes of position and a mask, then what is sealed. A 30-byte
    # alert record under AES-GCM is 5 + 8 + 30 + 16 = 59 bytes, under
    # ChaCha20-Poly1305 51.
    def flip12(opt, pos, mask, body=text[:30]):
        return bytes([0x08 | opt, pos >> 8, pos & 255, mask]) + body
    r12["flip-none-gcm"] = flip12(0, 0, 0)
    r12["flip-none-chacha"] = flip12(4, 0, 0)
    r12["flip-type"] = flip12(0, 0, 0x03)
    r12["flip-version"] = flip12(2, 2, 0x01)
    r12["flip-length"] = flip12(1, 4, 0x01)
    r12["flip-explicit-nonce"] = flip12(0, 12, 0x80)
    r12["flip-chacha-ciphertext"] = flip12(5, 20, 0x10)
    r12["flip-gcm-tag"] = flip12(0x20, 58, 0x01)
    r12["flip-chacha-tag"] = flip12(4, 50, 0x40)
    # Mode 2: bytes given as a record.
    def raw12(opt, hexstr):
        return bytes([0x10 | opt]) + bytes.fromhex(hexstr.replace(" ", ""))
    r12["raw-garbage"] = raw12(0, "17 0303 0020" + "41" * 32)
    r12["raw-length-lies"] = raw12(4, "17 0303 0030" + "41" * 32)
    r12["raw-no-room-for-the-tag"] = raw12(0, "17 0303 0017" + "00" * 23)
    r12["raw-chacha-tag-only"] = raw12(4, "16 0303 0010" + "00" * 16)
    over = 16384 + 8 + 16 + 1
    r12["raw-overflow"] = raw12(1, "17 0303 %04x" % over + "00" * over)
    r12["raw-protected-ccs"] = raw12(0x20, "14 0303 0019" + "00" * 25)
    r12["raw-past-the-limit"] = raw12(0xc0, "17 0303 0020" + "41" * 32)
    # Mode 3: the harness's client and server over loopback, with bytes put
    # into one direction: the byte after the options is where (bits 1-2 the
    # flight, bit 0 after it, bit 3 sealed as a handshake record under the
    # sender's keys), bit 5 of the options sends them to the server.
    def conn12(opt, where, hexstr=""):
        return bytes([0x18 | opt, where]) + bytes.fromhex(hexstr.replace(" ", ""))
    ccs = "14 0303 0001 01"
    r12["conn-clean"] = conn12(0, 0)
    r12["conn-clean-bytewise"] = conn12(0x40, 0)
    r12["conn-clean-chacha-no-ticket"] = conn12(1, 0)
    r12["conn-clean-p256-small-limits"] = conn12(6, 0)
    r12["conn-clean-act"] = conn12(0x80, 0)
    r12["conn-ccs-before-server-hello"] = conn12(0, 0, ccs)
    r12["conn-ccs-after-server-flight"] = conn12(0, 1, ccs)
    r12["conn-ccs-before-client-hello"] = conn12(0x20, 0, ccs)
    r12["conn-ccs-after-client-hello"] = conn12(0x20, 1, ccs)
    r12["conn-ccs-before-key-exchange"] = conn12(0x20, 2, ccs)
    r12["conn-ccs-after-client-finished"] = conn12(0x20, 3, ccs)
    r12["conn-ccs-before-server-ccs"] = conn12(0, 2, ccs)
    r12["conn-ccs-after-connected"] = conn12(0, 3, ccs)
    r12["conn-ccs-body-2"] = conn12(0x20, 2, "14 0303 0001 02")
    r12["conn-ccs-two-bytes"] = conn12(0, 2, "14 0303 0002 0101")
    r12["conn-ccs-empty"] = conn12(0x20, 2, "14 0303 0000")
    r12["conn-ccs-bytewise"] = conn12(0x40 | 0x20, 2, ccs)
    r12["conn-warning-alert-in-handshake"] = conn12(0x20, 1, "15 0303 0002 015a")
    r12["conn-plain-hello-request-after-keys"] = conn12(0, 3, "16 0303 0004 00000000")
    r12["conn-plain-data-before-keys"] = conn12(0x20, 1, "17 0303 0005 68656c6c6f")
    r12["conn-heartbeat"] = conn12(0, 0, "18 0303 0003 010000")
    # After the handshake (flight 2, after it): a plaintext ChangeCipherSpec
    # into each connected end, and with bit 3 of where, messages sealed under
    # the sending end's keys, which reach the connected end's handshake layer:
    # a HelloRequest to each end (only a client may be sent one), a
    # ClientHello to the server (a renegotiation), and two HelloRequests in
    # one record to a client with small limits.
    hello12 = next(r for r in load12() if r["name"] == "server-full-ecdsa-aes128-ed25519")["records"][0][5:]
    r12["conn-ccs-into-connected-server"] = conn12(0x20, 0x05, ccs)
    r12["conn-ccs-into-connected-client"] = conn12(0, 0x05, ccs)
    r12["conn-sealed-hello-request"] = conn12(0, 0x0d, "00000000")
    r12["conn-sealed-hello-request-to-server"] = conn12(0x20, 0x0d, "00000000")
    r12["conn-sealed-client-hello"] = conn12(0x20, 0x0d) + hello12
    r12["conn-sealed-two-hello-requests-small-limits"] = conn12(4, 0x0d, "00000000 00000000")

    # Two endpoints. Option bits: 0-1 suite (3 is the default order), 2-3 group
    # (3 the default order), 4 a server that wants P-256 only, 5-7 feed size;
    # then three-byte mutations: a direction bit and a 15-bit offset, a xor.
    def flip(direction, at, x):
        v = (direction << 15) | at
        return bytes([v >> 8, v & 255, x])

    pm = seeds["pump"]
    pm["clean"] = bytes([0x0f])
    pm["clean-aes128"] = bytes([0x00])
    pm["clean-aes256-p384"] = bytes([0x09])
    pm["clean-chacha-p256"] = bytes([0x06])
    pm["clean-retry"] = bytes([0x1f])
    pm["clean-bytewise"] = bytes([0x2f])
    pm["clean-threes"] = bytes([0x4f])
    pm["flip-client-hello"] = bytes([0x0f]) + flip(0, 20, 1)
    pm["flip-server-hello"] = bytes([0x0f]) + flip(1, 20, 0x80)
    pm["flip-server-flight"] = bytes([0x0f]) + flip(1, 200, 1)
    pm["flip-client-finished-record"] = bytes([0x0f]) + flip(0, 260, 1)
    pm["flip-late-data"] = bytes([0x0f]) + flip(0, 400, 0x10)
    pm["flip-two"] = bytes([0x0f]) + flip(0, 20, 1) + flip(1, 300, 2)
    # Client authentication under TLS 1.3, by the last byte of an input whose
    # size is 2 more than a multiple of 3 (a stray byte, then that byte; see
    # pump_core): bit 0 a server that requires a certificate and a client that
    # presents one, bit 1 a server that requests one and a client with none.
    pm["mtls-required"] = bytes([0x0f, 0, 1])
    pm["mtls-required-bytewise"] = bytes([0x2f, 0, 1])
    pm["mtls-required-threes"] = bytes([0x4f, 0, 1])
    pm["mtls-required-retry"] = bytes([0x1f, 0, 1])
    pm["mtls-declined"] = bytes([0x0f, 0, 2])
    pm["mtls-declined-bytewise"] = bytes([0x2f, 0, 2])
    pm["mtls-flip-client-certificate"] = bytes([0x0f]) + flip(0, 300, 1) + bytes([0, 1])
    pm["mtls-flip-server-request"] = bytes([0x0f]) + flip(1, 160, 1) + bytes([0, 1])
    # Bit 2: both ends through the message interface, which stops the server
    # between the client's Certificate and CertificateVerify.
    pm["mtls-messages"] = bytes([0x0f, 0, 5])
    pm["mtls-messages-bytewise"] = bytes([0x2f, 0, 5])
    pm["mtls-messages-declined"] = bytes([0x0f, 0, 6])
    pm["mtls-messages-flip-client-certificate-verify"] = bytes([0x0f]) + flip(0, 700, 1) + bytes([0, 5])
    pm["messages"] = bytes([0x0f, 0, 4])
    # A CertificateRequest after a HelloRetryRequest (the server wants P-256 only), declined, and
    # through the message interface.
    pm["mtls-declined-retry"] = bytes([0x1f, 0, 2])
    pm["mtls-messages-retry"] = bytes([0x1f, 0, 5])
    pm["mtls-flip-server-request-after-retry"] = bytes([0x1f]) + flip(1, 260, 1) + bytes([0, 1])
    # Without bits 0-2, bit 3 asks for the certificate after the handshake under require (the
    # client presents one) and bit 4 under request (the client has none); the request goes out
    # once connected, ahead of the data.
    pm["pha-required"] = bytes([0x0f, 0, 8])
    pm["pha-required-bytewise"] = bytes([0x2f, 0, 8])
    pm["pha-required-threes"] = bytes([0x4f, 0, 8])
    pm["pha-required-retry"] = bytes([0x1f, 0, 8])
    pm["pha-declined"] = bytes([0x0f, 0, 0x10])
    pm["pha-declined-bytewise"] = bytes([0x2f, 0, 0x10])
    pm["pha-flip-request"] = bytes([0x0f]) + flip(1, 1000, 1) + bytes([0, 8])
    pm["pha-flip-answer"] = bytes([0x0f]) + flip(0, 400, 1) + bytes([0, 8])
    pm["pha-flip-answer-late"] = bytes([0x0f]) + flip(0, 700, 1) + bytes([0, 8])

    # The resuming pump: a first handshake, then the mutated second one.
    # Same option bits as the pump. The second ClientHello is about 330 bytes
    # of the client's stream (the offset is into the second connection), its
    # binder is the last 33, and the server's first flight is a ServerHello
    # and the encrypted EncryptedExtensions, Finished and a ticket.
    rs = seeds["resume"]
    rs["clean"] = bytes([0x0f])
    rs["clean-aes128"] = bytes([0x00])
    rs["clean-aes256-p384"] = bytes([0x09])
    rs["clean-chacha-p256"] = bytes([0x06])
    rs["clean-retry"] = bytes([0x1f])
    # The server's replay decision is the parity of the input's size: these have an even
    # size (a stray byte past the flips) and early data is accepted; the clean ones above
    # have an odd size and the server refuses it.
    rs["clean-early-accepted"] = bytes([0x0f, 0])
    rs["clean-early-accepted-aes128"] = bytes([0x00, 0])
    rs["clean-early-accepted-chacha-p256"] = bytes([0x06, 0])
    rs["clean-early-accepted-bytewise"] = bytes([0x2f, 0])
    rs["clean-early-accepted-threes"] = bytes([0x4f, 0])
    rs["clean-bytewise"] = bytes([0x2f])
    rs["clean-threes"] = bytes([0x4f])
    # A hostile peer, picked by the last byte of an input whose size is 2 more than a
    # multiple of 3 (a stray byte, then the mode; see pump_core): 1 early_data from a
    # server that did not take the PSK, 2 a session of another suite of the same hash,
    # 3 a session of another ALPN protocol, 4 an ALPN protocol never offered, 5 the
    # client's EndOfEarlyData lost on the wire with the Finished kept, 6 a server with
    # early data off, 7 a client that closes before the handshake is complete.
    rs["hostile-early-data-psk-refused"] = bytes([0x0f, 0, 1])
    rs["hostile-early-data-psk-refused-retry"] = bytes([0x1f, 0, 1])
    rs["hostile-suite-same-hash-aes128"] = bytes([0x00, 0, 2])
    rs["hostile-suite-same-hash-chacha"] = bytes([0x06, 0, 2])
    rs["hostile-alpn-not-the-tickets"] = bytes([0x0f, 0, 3])
    rs["hostile-alpn-never-offered"] = bytes([0x0f, 0, 4])
    rs["hostile-end-of-early-data-lost"] = bytes([0x0f, 0, 5])
    rs["hostile-end-of-early-data-lost-bytewise"] = bytes([0x2f, 0, 5])
    rs["hostile-end-of-early-data-lost-in-chunks"] = bytes([0x4f, 0, 5])
    rs["server-with-early-data-off"] = bytes([0x0f, 0, 6])
    rs["server-with-early-data-off-retry"] = bytes([0x1f, 0, 6])
    rs["client-closes-in-the-early-window"] = bytes([0x0f, 0, 7])
    # Bit 3 of the mode: early data is offered and none is written; the server accepts. The
    # client ends it with an EndOfEarlyData under keys it installed as it queued it.
    rs["early-offered-none-written"] = bytes([0x0f, 0, 8])
    rs["early-offered-none-written-bytewise"] = bytes([0x2f, 0, 8])
    # Bit 4 of the mode: compatibility mode (the dummy change_cipher_spec after the hello
    # and after the early records); bit 5: the server says yes.
    rs["compat-early-accepted"] = bytes([0x0f, 0, 0x30])
    rs["compat-early-accepted-bytewise"] = bytes([0x2f, 0, 0x30])
    rs["compat-early-refused"] = bytes([0x0f, 0, 0x10])
    rs["compat-none-written"] = bytes([0x0f, 0, 0x18])
    rs["flip-hello-random"] = bytes([0x0f]) + flip(0, 20, 1)
    rs["flip-hello-name"] = bytes([0x0f]) + flip(0, 80, 1)
    rs["flip-hello-ticket"] = bytes([0x0f]) + flip(0, 300, 1)
    rs["flip-hello-age"] = bytes([0x0f]) + flip(0, 420, 1)
    rs["flip-hello-binder"] = bytes([0x0f]) + flip(0, 470, 1)
    # The ClientHello of a resumption is 517 bytes (test_fuzzseeds checks the
    # offsets named for a field against the records an unflipped run sends).
    rs["flip-hello-last-byte"] = bytes([0x0f]) + flip(0, 516, 1)
    rs["flip-server-hello"] = bytes([0x0f]) + flip(1, 60, 1)
    rs["flip-server-flight"] = bytes([0x0f]) + flip(1, 120, 1)
    rs["flip-retry-hello"] = bytes([0x1f]) + flip(0, 100, 1)
    rs["flip-retry-second-hello"] = bytes([0x1f]) + flip(0, 700, 1)
    rs["flip-retry-second-binder"] = bytes([0x1f]) + flip(0, 1000, 1)
    rs["flip-two"] = bytes([0x0f]) + flip(0, 300, 1) + flip(1, 200, 2)
    # The early data: the client resumes and sends 200 bytes behind its hello (517 bytes,
    # so the early record is [517, 739)), then, once a server that takes it (mode 0x20)
    # has answered, EndOfEarlyData ([739, 765)) and its Finished ([765, 823)). A byte
    # changed in the early record's header, body or tag, in EndOfEarlyData or its tag, or
    # in the Finished behind it. Without mode 0x20 the server declines the early data and
    # the client sends no EndOfEarlyData for these to reach.
    def accepted(*flips):
        return bytes([0x0f]) + b"".join(flips) + bytes([0, 0x20])
    rs["flip-early-header"] = accepted(flip(0, 519, 1))
    rs["flip-early-body"] = accepted(flip(0, 600, 1))
    rs["flip-early-tag"] = accepted(flip(0, 736, 1))
    rs["flip-end-of-early-data"] = accepted(flip(0, 748, 1))
    rs["flip-end-of-early-data-tag"] = accepted(flip(0, 763, 1))
    rs["flip-finished-after-the-end"] = accepted(flip(0, 778, 1))
    rs["flip-early-in-chunks"] = bytes([0x4f]) + flip(0, 600, 1)
    rs["flip-early-after-retry"] = bytes([0x1f]) + flip(0, 560, 1)
    rs["flip-server-end-answer"] = bytes([0x0f]) + flip(1, 100, 1)
    # The suite of the first record the server sends (a ServerHello that selects the
    # PSK, or the retry) made the one whose hash is not the PSK's: 0x1301 to 0x1302.
    rs["flip-server-hello-suite-hash"] = bytes([0x0f]) + flip(1, 45, 0x03)
    rs["retry-names-another-hash"] = bytes([0x1f]) + flip(1, 45, 0x03)
    # Bit 7 of the mode: the first handshake authenticates the client, so the ticket carries
    # its identity and the resumed (PSK) handshake has no CertificateRequest.
    rs["mtls-resumed"] = bytes([0x0f, 0, 0x80])
    rs["mtls-resumed-early-accepted"] = bytes([0x0f, 0, 0xa0])
    rs["mtls-resumed-none-written"] = bytes([0x0f, 0, 0x88])
    rs["mtls-resumed-bytewise"] = bytes([0x2f, 0, 0x80])
    rs["mtls-resumed-retry"] = bytes([0x1f, 0, 0x80])
    rs["mtls-resumed-psk-refused"] = bytes([0x0f, 0, 0x81])
    rs["mtls-resumed-flip-hello-binder"] = bytes([0x0f]) + flip(0, 470, 1) + bytes([0, 0x80])
    rs["mtls-resumed-flip-server-flight"] = bytes([0x0f]) + flip(1, 120, 1) + bytes([0, 0x80])

    # The session blob and the ticket. The blob is the format in session.h:
    # version 4, the fields (the protocol version among them), the secret, a
    # 1.2 session's id, the ticket, the client's identity (a flag and its
    # certificate's digest), the server path's notAfter, the revocation
    # fingerprint, the revocation (a flag, the bound, the identifier count and
    # each 105-octet identifier, its serial length last), and a SHA-256 of
    # all of it.
    def rev_id(i):
        serial_len = 1 + (i * 7) % 20
        serial = bytes([0x30 + i]) * serial_len + bytes(20 - serial_len)
        return bytes([0x41 + i]) * 32 + bytes([0x51 + i]) * 32 + bytes([0x61 + i]) * 20 + serial + bytes([serial_len])

    def blob(suite=0x1301, psk=b"\x11" * 32, ticket=b"\x22" * 120, host=b"example.test",
             alpn=b"h2", lifetime=7200, age_add=0xa1b2c3d4, early=0, received=1700000000,
             version=0x0304, ems=0, sid=b"", ids=0, not_after=2 ** 63 - 1, layout=4):
        body = bytes([layout]) + struct.pack(">HHIII", version, suite, lifetime, age_add, early)
        body += struct.pack(">q", received) + bytes([ems])
        body += bytes([len(host)]) + host + bytes([len(alpn)]) + alpn
        body += bytes([len(psk)]) + psk + bytes([len(sid)]) + sid
        body += struct.pack(">H", len(ticket)) + ticket
        body += bytes(1 + 32)
        if layout >= 4:
            body += struct.pack(">q", not_after)
            body += (b"\x5c" * 32 if ids else bytes(32)) + bytes([1 if ids else 0])
            body += struct.pack(">q", received + 3600 if ids else 0) + bytes([ids])
            body += b"".join(rev_id(i) for i in range(ids))
        return body + hashlib.sha256(body).digest()

    def blob12(**kw):
        args = dict(suite=0xc02f, psk=b"\x66" * 48, version=0x0303, ems=1, age_add=0)
        args.update(kw)
        return blob(**args)

    se = seeds["session"]
    good = blob()
    se["blob"] = bytes([0x70]) + good
    se["blob-sha384"] = bytes([0x70 | 4]) + blob(0x1302, psk=b"\x33" * 48)
    se["blob-no-alpn"] = bytes([0x70]) + blob(alpn=b"")
    se["blob-tight-limit"] = bytes([0x00]) + good
    se["blob-bad-digest"] = bytes([0x70]) + good[:-1] + bytes([good[-1] ^ 1])
    se["blob-wrong-version"] = bytes([0x70, 2]) + good[1:]
    se["blob-cut"] = bytes([0x70]) + good[:len(good) // 2]
    se["blob-lifetime-too-long"] = bytes([0x70]) + blob(lifetime=700000)
    se["blob-bad-psk-size"] = bytes([0x70]) + blob(psk=b"\x44" * 31)
    se["ticket-garbage"] = bytes([0x71]) + resumed["client.calculate-psk-binder.finished"]
    se["ticket-rfc"] = bytes([0x71]) + nst[17:17 + 178]   # the ticket RFC 8448 sends: not one of ours
    se["seal-sha256"] = bytes([0x72]) + bytes(range(1, 120))
    se["seal-sha384"] = bytes([0x76]) + bytes(range(1, 90))
    se["seal-chacha-empty-names"] = bytes([0x7a])
    se["blob-bigger-than-the-limit-allows"] = bytes([0x00]) + blob(ticket=b"\x22" * 700)
    se["blob-time-too-late"] = bytes([0x70]) + blob(received=2 ** 63 - 1)
    se["blob-last-time-that-fits"] = bytes([0x70]) + blob(received=2 ** 63 - 1 - 7200)
    se["blob-old-version"] = bytes([0x70, 1]) + good[1:]
    # The layout before the server's path was recorded, digested as it was: refused.
    se["blob-version-3"] = bytes([0x70]) + blob(layout=3)
    se["blob-server-not-after"] = bytes([0x70]) + blob(not_after=1700086400)
    se["blob-revocation-1"] = bytes([0x70]) + blob(ids=1)
    se["blob-revocation-17"] = bytes([0x70]) + blob(ids=17)
    se["blob12-revocation-2"] = bytes([0x70]) + blob12(ids=2)
    # A state sealed and opened with a client's identity (bit 5), and with a
    # revocation beside it (bit 4), in TLS 1.3.
    se["seal-identity"] = bytes([0x22]) + bytes(range(1, 80))
    se["seal-identity-revocation"] = bytes([0x32]) + bytes(range(1, 80))
    se["blob12-ticket"] = bytes([0x70]) + blob12()
    se["blob12-id"] = bytes([0x70]) + blob12(ticket=b"", sid=b"\x77" * 32, lifetime=86400)
    se["blob12-ticket-and-id"] = bytes([0x70]) + blob12(sid=b"\x77" * 32)
    se["blob12-no-ems"] = bytes([0x70]) + blob12(ems=0)
    se["blob12-short-secret"] = bytes([0x70]) + blob12(psk=b"\x66" * 32)
    se["blob12-suite-of-13"] = bytes([0x70]) + blob12(suite=0x1301)
    # Tickets sealed under session_one's key (name 0x42, bytes 0x24) with a state
    # the sealer would not write: each fails a different check of the decode.
    # The options byte opens it as 1.3 (0x31) or, with bit 6, as 1.2 (0x71); each
    # well-formed state is opened as the other version, which the decode refuses.
    def bad_ticket(state, opt=0x31):
        return bytes([opt]) + seal_ticket(0x42, 0x24, state)
    se["ticket-state-version"] = bad_ticket(ticket_state(version=4))
    se["ticket-state-tls12"] = bad_ticket(ticket12_state())
    se["ticket-state-tls13-as-tls12"] = bad_ticket(ticket_state(), 0x71)
    se["ticket-state-tls12-ems-2"] = bad_ticket(ticket12_state(ems=2), 0x71)
    se["ticket-state-tls12-version-13"] = bad_ticket(ticket12_state(protocol=0x0304), 0x71)
    se["ticket-state-tls12-suite-of-13"] = bad_ticket(ticket12_state(suite=0x1301), 0x71)
    se["seal-tls12"] = bytes([0x72 | 0x40]) + bytes(range(1, 100))
    se["serialise-tls12"] = bytes([0x73 | 0x40]) + bytes(range(1, 70))
    se["ticket-state-v2-without-allowance"] = bad_ticket(ticket_state(version=2))
    se["ticket-state-v2-short-allowance"] = bad_ticket(ticket_state(early=7)[:55])
    se["ticket-state-unknown-suite"] = bad_ticket(ticket_state(suite=0x1234, psk_len=32))
    se["ticket-state-psk-wrong-size"] = bad_ticket(ticket_state(suite=0x1301, psk_len=48))
    se["ticket-state-short-for-sha384"] = bad_ticket(ticket_state(suite=0x1302)[:54])
    se["ticket-state-lifetime-over"] = bad_ticket(ticket_state(lifetime=604801))
    se["ticket-state-alpn-overruns"] = bad_ticket(ticket_state(alpn_len=200))
    se["ticket-state-sni-length"] = bad_ticket(ticket_state(sni_len=9))
    se["ticket-state-trailing"] = bad_ticket(ticket_state(tail=b"\x00"))
    # The freshness of a ticket from words of the input: lifetime and age_add, the
    # second it was issued, the clock, the age and the window.
    def fresh(lifetime, age_add, issued, now, age, window):
        return bytes([0x82]) + struct.pack(">IIqqII", lifetime, age_add, issued, now, age, window)
    se["fresh-ok"] = fresh(3600, 0, 0, 5, 5000, 10000)
    se["fresh-lifetime-over"] = fresh(604801, 0, 1000, 1000, 0, 10000)
    se["fresh-from-the-future"] = fresh(3600, 0, 1000000, 0, 0, 10000)
    se["fresh-age-short-of-the-clock"] = fresh(3600, 0, 0, 1000, 0, 100000000)
    se["fresh-expired"] = fresh(3600, 0, 0, 4000, 4000000, 10000)
    se["serialise"] = bytes([0x73]) + bytes(range(1, 150))
    se["serialise-sha384"] = bytes([0x77]) + bytes(range(1, 30))

    # TLS 1.2: the recorded conversations. server_one reads bit 2 as a TLS 1.2
    # server (bit 1 a byte at a time, or a feed byte 0xF8-0xFF after the
    # options; bit 5 act, bit 6 small limits, bit 7 the end of the stream);
    # client_one bit 5 as a TLS 1.2 client (bit 0 offering
    # 1.3 too, bits 1-3 the feed size, bit 4 small limits, bit 6 a session,
    # bit 7 by id); client_stream_one bit 4 (bit 0 offering 1.3 too, bits 1-3
    # the feed size, bit 5 act, bit 6 small limits, bit 7 the end).
    main12 = {"full-ecdsa-aes128-ed25519", "ticket", "resume-ticket", "loopback"}
    for rec in load12():
        stem = rec["name"].split("-", 1)[1]
        whole = b"".join(rec["records"])
        if rec["role"] == "server":
            opt = int(rec["options"], 16)
            sv = seeds["server"]
            mode = int(rec.get("client_auth", "0"))
            if mode != 0:
                # server12_one's client-auth byte (0xF0 require, 0xF1 request) follows the
                # options; a byte at a time, the server stops between the client's records,
                # in S_WAIT_CERT12 and S_WAIT_CV12.
                marker = bytes([0xF0 if mode == 2 else 0xF1])
                sv["tls12-" + stem] = bytes([opt]) + marker + whole
                sv["tls12-" + stem + "-bytewise"] = bytes([opt | 0x02]) + marker + whole
                if stem == "mtls-required":
                    sv["tls12-" + stem + "-act"] = bytes([opt | 0x20]) + marker + whole
                    sv["tls12-" + stem + "-truncated"] = bytes([opt | 0x80]) + marker + whole[:len(whole) // 2]
                continue
            sv["tls12-" + stem] = bytes([opt]) + whole
            if stem in main12 or stem.startswith("cke-"):
                # a byte at a time: the server stops between the client's records
                sv["tls12-" + stem + "-bytewise"] = bytes([opt | 0x02]) + whole
            if stem in main12:
                sv["tls12-" + stem + "-act"] = bytes([opt | 0x20]) + whole
                sv["tls12-" + stem + "-small-limits"] = bytes([opt | 0x40]) + whole
                sv["tls12-" + stem + "-truncated"] = bytes([opt | 0x80]) + whole[:len(whole) // 2]
                sv["tls12-" + stem + "-server-enables-13"] = bytes([opt | 0x01]) + whole
                sv["tls12-" + stem + "-in-fives"] = bytes([opt, 0xFC]) + whole
        else:
            dual = int(rec["dual"])
            session = int(rec["session"])
            copt = 0x20 | dual | ((0x40 | (0x80 if session == 2 else 0)) if session else 0)
            cl = seeds["client"]
            cl["tls12-" + stem] = bytes([copt]) + segments12(rec["records"])
            if stem in main12:
                cl["tls12-" + stem + "-bytewise"] = bytes([copt | 0x02]) + segments12(rec["records"])
                cl["tls12-" + stem + "-tight-limits"] = bytes([copt | 0x10]) + segments12(rec["records"])
            if session == 0:
                sopt = 0x10 | dual
                st = seeds["stream"]
                st["tls12-" + stem] = bytes([sopt]) + whole
                if stem == "separate-records":
                    # a record per message, a byte at a time: the client stops between them
                    st["tls12-" + stem + "-bytewise"] = bytes([sopt | 0x02]) + whole
                if stem in main12:
                    st["tls12-" + stem + "-bytewise"] = bytes([sopt | 0x02]) + whole
                    st["tls12-" + stem + "-in-fives"] = bytes([sopt | 0x08]) + whole
                    st["tls12-" + stem + "-act"] = bytes([sopt | 0x20]) + whole
                    st["tls12-" + stem + "-act-eof"] = bytes([sopt | 0xa0]) + whole
                    st["tls12-" + stem + "-small-limits"] = bytes([sopt | 0x40]) + whole
                    st["tls12-" + stem + "-truncated"] = bytes([sopt | 0x80]) + whole[:len(whole) // 2]

    # The two-endpoint harnesses under TLS 1.2: a last byte with bit 6 set, in
    # an input whose size is 2 more than a multiple of 3 (a stray byte, then
    # that byte); its bits 0-1 the key kind (Ed25519, P-256, P-384, RSA), bit 7
    # a server that enables 1.3 as well. The suite bits of the options byte
    # pick AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 of that key's suites.
    def tls12(opt, mode, *flips):
        return bytes([opt]) + b"".join(flips) + bytes([0, mode])

    for kind, rs_or_pm in (("pump", seeds["pump"]), ("resume", seeds["resume"])):
        rs_or_pm["tls12-clean"] = tls12(0x0f, 0x40)
        rs_or_pm["tls12-p256-aes128"] = tls12(0x0c, 0x41)
        rs_or_pm["tls12-p384-aes256-p384"] = tls12(0x09, 0x42)
        rs_or_pm["tls12-rsa-chacha-p256"] = tls12(0x06, 0x43)
        rs_or_pm["tls12-rsa-aes128"] = tls12(0x0c, 0x43)
        rs_or_pm["tls12-rsa-aes256"] = tls12(0x0d, 0x43)
        rs_or_pm["tls12-ed25519-chacha"] = tls12(0x0e, 0x40)
        rs_or_pm["tls12-p256-only-server"] = tls12(0x1f, 0x40)
        # A client limited to a group that is not the ECDSA key's curve: it
        # offers the curve too, or no TLS 1.2 server could serve it.
        rs_or_pm["tls12-p256-key-x25519-client"] = tls12(0x00, 0x41)
        rs_or_pm["tls12-p384-key-p256-client"] = tls12(0x04, 0x42)
        rs_or_pm["tls12-bytewise"] = tls12(0x2f, 0x40)
        rs_or_pm["tls12-threes"] = tls12(0x4f, 0x41)
        rs_or_pm["tls12-server-enables-13"] = tls12(0x0f, 0xc0)
        rs_or_pm["tls12-flip-client-hello"] = tls12(0x0f, 0x40, flip(0, 20, 1))
        rs_or_pm["tls12-flip-server-hello"] = tls12(0x0f, 0x40, flip(1, 20, 0x80))
        rs_or_pm["tls12-flip-server-flight"] = tls12(0x0f, 0x40, flip(1, 300, 1))
        rs_or_pm["tls12-flip-client-second-flight"] = tls12(0x0f, 0x40, flip(0, 260, 1))
        rs_or_pm["tls12-flip-late"] = tls12(0x0f, 0x40, flip(1, 700, 1))
        rs_or_pm["tls12-flip-two"] = tls12(0x0f, 0x43, flip(0, 30, 1), flip(1, 500, 2))
    # Client authentication under TLS 1.2, in the pump: bit 2 a server that
    # requires a certificate and a client that presents one, bit 3 a server
    # that requests one and a client with none. Fed a byte at a time, the
    # server stops before the client's Certificate and before its
    # CertificateVerify.
    pm = seeds["pump"]
    pm["mtls12-required"] = tls12(0x0f, 0x44)
    pm["mtls12-required-rsa"] = tls12(0x0f, 0x47)
    pm["mtls12-required-p384"] = tls12(0x09, 0x46)
    pm["mtls12-required-bytewise"] = tls12(0x2f, 0x44)
    pm["mtls12-declined"] = tls12(0x0f, 0x48)
    pm["mtls12-declined-bytewise"] = tls12(0x2f, 0x48)
    pm["mtls12-flip-client-certificate"] = tls12(0x0f, 0x44, flip(0, 300, 1))
    pm["mtls12-flip-server-request"] = tls12(0x0f, 0x44, flip(1, 400, 1))
    pm["mtls12-flip-client-certificate-verify"] = tls12(0x0f, 0x44, flip(0, 580, 1))
    # The client's whole flight is one record, so the server reads its
    # Certificate, ClientKeyExchange and CertificateVerify in one call: a
    # CertificateVerify whose length says 4096 bytes more, fed a byte at a
    # time, leaves it waiting for the rest in S_WAIT_CV12.
    pm["mtls12-client-certificate-verify-longer-bytewise"] = tls12(0x2f, 0x44, flip(0, 552, 0x10))
    # In a TLS 1.2 resume run bit 2 has the first handshake authenticate the client; the
    # abbreviated handshake that resumes it has no CertificateRequest.
    rs = seeds["resume"]
    rs["mtls12-resumed"] = tls12(0x0f, 0x44)
    rs["mtls12-resumed-rsa"] = tls12(0x0f, 0x47)
    rs["mtls12-resumed-bytewise"] = tls12(0x2f, 0x44)
    rs["mtls12-resumed-flip-client-hello"] = tls12(0x0f, 0x44, flip(0, 100, 1))

    # Revocation in the pump (pump_core): bit 5 of the last byte checks the
    # server's path against tests/data/revocation's evidence, stapled from a
    # status store; bit 7 (TLS 1.3) or bit 4 (TLS 1.2) has the client fetch it
    # instead, held while it waits. Bit 2 is the message interface, bit 0 a
    # client certificate as above.
    pm = seeds["pump"]
    pm["rev-stapled"] = bytes([0x0f, 0, 0x20])
    pm["rev-stapled-bytewise"] = bytes([0x2f, 0, 0x20])
    pm["rev-stapled-retry"] = bytes([0x1f, 0, 0x20])
    pm["rev-stapled-messages"] = bytes([0x0f, 0, 0x24])
    pm["rev-stapled-mtls"] = bytes([0x0f, 0, 0x21])
    pm["rev-stapled-pha"] = bytes([0x0f, 0, 0x28])
    pm["rev-stapled-flip-staple"] = bytes([0x0f]) + flip(1, 700, 1) + bytes([0, 0x20])
    pm["rev-fetched"] = bytes([0x0f, 0, 0xa0])
    pm["rev-fetched-threes"] = bytes([0x4f, 0, 0xa0])
    pm["rev-fetched-messages"] = bytes([0x0f, 0, 0xa4])
    pm["rev-fetched-flip-late"] = bytes([0x0f]) + flip(1, 1200, 1) + bytes([0, 0xa0])
    pm["rev12-stapled"] = tls12(0x0f, 0x60)
    pm["rev12-stapled-bytewise"] = tls12(0x2f, 0x60)
    pm["rev12-stapled-flip-status"] = tls12(0x0f, 0x60, flip(1, 900, 1))
    pm["rev12-fetched"] = tls12(0x0f, 0x70)
    pm["rev12-fetched-mtls"] = tls12(0x0f, 0x74)
    # With client authentication too, the server checks the client's path: from its loaded CRLs, or
    # fetched, while a connected 1.3 client's data is held.
    pm["rev-fetched-mtls"] = bytes([0x0f, 0, 0xa1])
    pm["rev-fetched-mtls-bytewise"] = bytes([0x2f, 0, 0xa1])
    pm["rev-fetched-mtls-messages"] = bytes([0x0f, 0, 0xa5])
    pm["rev-stapled-mtls-messages"] = bytes([0x0f, 0, 0x25])
    pm["rev12-stapled-mtls"] = tls12(0x0f, 0x64)
    # The status store (status_store_one): bits 0-1 the certificate (leaf,
    # must-staple leaf, client leaf, intermediate), bit 2 its good response set
    # first, bits 3-5 the clock, bits 6-7 the policy.
    rev = ROOT / "tests" / "data" / "revocation"
    st = seeds["status"]
    clock = 2 << 3   # the fixtures' own time
    for name, mode in (("leaf-good", 0), ("leaf-revoked", 0), ("leaf-no-next-update", 0),
                       ("staple-leaf-good", 1), ("staple-leaf-revoked", 1), ("staple-leaf-stale", 1),
                       ("staple-leaf-delegated", 1), ("client-leaf-good", 2), ("client-leaf-revoked", 2),
                       ("inter-good", 3)):
        body = (rev / (name + ".ocsp")).read_bytes()
        st[name] = bytes([mode | clock]) + body
        st[name + "-over-good"] = bytes([mode | 4 | clock]) + body
    body = (rev / "leaf-good.ocsp").read_bytes()
    for i, shift in enumerate(("2days-early", "hour-early", "", "hour-late", "2days-late", "30days-late",
                               "10years-late", "at-its-end")):
        if shift:
            st["leaf-good-" + shift] = bytes([i << 3]) + body
    st["leaf-good-age-hour"] = bytes([clock | 0x40]) + body
    st["leaf-no-next-update-required"] = bytes([clock | 0x80]) + (rev / "leaf-no-next-update.ocsp").read_bytes()
    st["leaf-good-bound"] = bytes([clock | 0xc0]) + body
    st["leaf-for-client"] = bytes([2 | clock]) + body
    st["staple-leaf-stale-at-its-end"] = bytes([1 | (7 << 3)]) + (rev / "staple-leaf-stale.ocsp").read_bytes()
    st["leaf-no-next-update-at-its-end"] = bytes([7 << 3]) + (rev / "leaf-no-next-update.ocsp").read_bytes()
    st["empty"] = bytes([clock])

    bad = 0
    for kind, files in seeds.items():
        directory = CORPUS / kind
        directory.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            path = directory / ("seed-" + name)
            if check:
                if not path.is_file() or path.read_bytes() != data:
                    print("make-fuzz-seeds: %s differs" % path.relative_to(ROOT),
                          file=sys.stderr)
                    bad = 1
            else:
                path.write_bytes(data)
        wanted = {"seed-" + name for name in files}
        for path in sorted(directory.glob("seed-*")):
            if path.name not in wanted:
                if check:
                    print("make-fuzz-seeds: %s is stale (nothing here writes it)" % path.relative_to(ROOT),
                          file=sys.stderr)
                    bad = 1
                else:
                    path.unlink()
    return bad


if __name__ == "__main__":
    sys.exit(main())
