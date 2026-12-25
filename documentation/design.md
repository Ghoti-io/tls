# Ghoti.io TLS design

**Status:** describes what shipped on 2026-10-06: the client handshake core,
and (the same day, a second step) the record layer over a stream and the
server role; on 2026-12-04, TLS 1.2 in both roles: its key schedule and
record protection, the client, the server, and resumption by ticket and by
session id (see [The TLS 1.2 client](#the-tls-12-client),
[The TLS 1.2 server](#the-tls-12-server) and
[TLS 1.2 resumption](#tls-12-resumption)); and, on 2026-12-05, its fuzzing,
the controls for each of its checks and the
[known attacks](#known-tls-12-attacks) it refuses; on 2026-12-07,
[client authentication](#client-authentication) in both versions and both
roles, with [post-handshake authentication](#post-handshake-authentication),
resumption as [a client's identity](#a-clients-identity), and the
[thread contract](#threads) under ThreadSanitizer; on 2026-12-09, the
[revocation check](#revocation) of the peer's path in both roles and
[OCSP stapling](#ocsp-stapling); and, on 2026-12-10, the
[hybrid key exchange](#hybrid-key-exchange) of X25519 or P-256 with ML-KEM-768,
first in the default group list; SecP384r1MLKEM1024, the same with P-384 and
ML-KEM-1024, is built too and negotiated by a context that lists it. What is not built is listed under [Not here](#not-here).

## What it is

The TLS 1.3 handshake of RFC 8446, and TLS 1.2 (RFC 5246) in both roles under
RFC 9325's profile, as a library that is given bytes and returns bytes. It
does not read a socket, write a socket, start a timer, or read the
clock. The caller passes a Unix second to `gtls_conn_feed` for the one thing
that needs it, the certificates' validity.

It has two interfaces over one connection type, and a connection is driven
through one of them (the first call decides; mixing is `GTLS_ERR_INVALID`).

- The **message interface** (`conn.h`) produces and consumes **handshake
  messages, not records**, and exposes the **traffic secrets by epoch**, with
  the negotiated suite and the ALPN result. That is the interface RFC 9001
  section 4 asks of a TLS stack for QUIC. It is TLS 1.3 only.
- The **stream interface** (`record.h`) is the record layer over a byte
  stream, for TLS 1.3 and TLS 1.2: the caller hands in what arrived, takes what is to be sent, writes
  and reads application data, and the library frames and protects records,
  carries the handshake inside them, changes keys, updates them (TLS 1.3),
  closes with `close_notify` and reports a stream that ended without one. It is what TLS
  over TCP (HTTP/2, `wss`) needs.

Both roles use both interfaces: `gtls_conn_new` dials, `gtls_conn_new_server`
accepts.

## Standards implemented

| Document | What | Deviation |
| --- | --- | --- |
| RFC 8446 | TLS 1.3, both roles, server authentication, (EC)DHE key exchange, the record layer (section 5), KeyUpdate (4.6.3), alerts (6) | resumption with `psk_dhe_ke` from a ticket this server sealed (stateless, no server-side cache), no `psk_ke` alone, no external PSK; early data (0-RTT, section 2.3 and 4.2.10) in both roles, off unless the context sets an allowance and, for a server, the replay decision, and an offer a server does not accept is skipped; client authentication in the handshake (4.3.2, 4.4.2), in both roles, but not in a handshake a PSK authenticates (no CertificateRequest there, as 4.3.2 says), and a ticket issued to a client that authenticated carries its identity ([A client's identity](#a-clients-identity)); post-handshake client authentication (4.6.2) over the record stream, off unless both ends set it ([Post-handshake authentication](#post-handshake-authentication)); no record padding sent (accepted and capped), no cookie in a HelloRetryRequest |
| RFC 6066 | `server_name`; an IP literal is never sent; a server chooses its identity by it and acknowledges it, and may be set to refuse a name it does not recognize with a fatal `unrecognized_name` (section 3, as RFC 9325 section 3.7 updates it) and a hello without one. Section 8's messages are read and written: `status_request` in a ClientHello (responders capped at 16; request extensions one non-empty DER SEQUENCE) and empty in a TLS 1.2 ServerHello, and the CertificateStatus message; the `certificate_revoked` and `bad_certificate_status_response` alerts. A client offers `status_request` in every ClientHello (`ocsp`, no responders, no request extensions), takes a TLS 1.2 CertificateStatus after an acknowledgement and each TLS 1.3 entry's staple, and checks them ([Revocation](#revocation)); a server acknowledges it and staples from its status store ([OCSP stapling](#ocsp-stapling)) | no other extension of that RFC |
| RFC 7633 | must-staple: a client refuses a leaf whose TLS feature extension lists `status_request` without a satisfactory staple for it in that handshake (section 4.3.3; `certificate`'s path check applies section 4.2.2 between a certificate and its issuer) | section 4.2.3.1's allowance (evidence from elsewhere standing in for the staple) is not taken |
| RFC 6961 | `status_request_v2` is named, so that tests can send it | left out by decision (see [Revocation](#revocation), "`status_request_v2`"), not read in either role: RFC 8446 section 4.4.2.1 says a TLS 1.3 server must not act on it, and a TLS 1.2 server passes it over too; the server's flight is byte-identical with and without it |
| RFC 7301 | ALPN, offered and read back; a server picks the first of its list that the client offered | no overlap with both lists present is fatal (`no_application_protocol`), as the RFC says |
| RFC 7685 | padding a ClientHello of 256 to 511 bytes to 512 | |
| RFC 8740 | no post-handshake authentication once ALPN has selected `h2` (section 3): a server does not ask, a client refuses a request with `unexpected_message` | the server's call refuses with `GTLS_ERR_UNSUPPORTED` rather than sending a request the client must refuse; `HTTP_1_1_REQUIRED` is the HTTP/2 layer's to send |
| RFC 8448 | the known answers | the traces' certificate is refused by the real chain check; see below |
| RFC 5246 | TLS 1.2, both roles: the PRF (section 5), connection states and the sequence number (6.1), the AEAD record (6.2.3.3), the key block and its split (6.3), ChangeCipherSpec (7.1), alert levels and the error alerts (7.2, 7.2.2), the full and abbreviated handshakes (7.3), HelloRequest (7.4.1.1), ClientHello and ServerHello (7.4.1.2, 7.4.1.3), Certificate (7.4.2), ServerKeyExchange (7.4.3), CertificateRequest (7.4.4), ServerHelloDone (7.4.5), the client's Certificate (7.4.6) and CertificateVerify (7.4.8), `Finished` (7.4.9), the master secret's form (8.1), version negotiation (appendix E.1) | the six ECDHE AEAD suites below and nothing else (no RSA key exchange, no CBC, no static or finite-field DH); resumption by ticket in both roles and, for a client, by a server's session id (RFC 5077, below; a server keeps no session-id cache and sends an empty one), client authentication in the full handshake only (see [TLS 1.2 client authentication](#tls-12-client-authentication)), none by renegotiation, no renegotiation (a HelloRequest, or a ClientHello after the handshake, is answered with `no_renegotiation`), no compression; the RFC 5246 master secret is not built (RFC 7627 replaces it); the stream interface only |
| RFC 5077 | TLS 1.2 session tickets in both roles: `session_ticket` (section 3.2), NewSessionTicket (3.3), the abbreviated handshake and the client's fresh random session id with its ticket (3.4), and the ticket's protection (4: the recommended form is not followed; the state is sealed under the TLS 1.3 keyring and bound to its version) | one ticket per full handshake, none on a resumption (no renewal); a ticket that cannot be sealed at the client's Finished, or that is over the connection's ticket limit (which only a client's certificate in it makes), is sent empty |
| RFC 7627 | the session hash (section 3) and the extended master secret (4), the only TLS 1.2 master secret derived; the extension, empty, both ways (5.1); a server that does not echo it, and a client that does not offer it, is refused (5.2); only a session that had it resumes (5.3) | |
| RFC 5746 | `renegotiation_info` (section 3.2), sent empty and required back empty (3.4); a server takes the extension or `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (3.3, 3.6) and answers with the extension, and refuses a hello with neither (4.3) | nothing renegotiates, so no non-empty value is ever valid |
| RFC 8422 | ECDHE key exchange: `supported_groups` and `ec_point_formats` in the hellos (sections 5.1, 5.1.2, 5.2), X25519, P-256 and P-384, named curves only, uncompressed points; the ServerKeyExchange (5.4) and ClientKeyExchange (5.7); the premaster secret (5.10) and public-key validation (5.11); ECDSA and Ed25519 under the ECDHE_ECDSA suites (5.1.3), and a server's ECDSA key on a curve the client offered; a client's ECDSA or Ed25519 certificate as `ecdsa_sign` in a TLS 1.2 CertificateRequest (5.5) | a server requires `supported_groups` (every suite here is ECDHE) |
| RFC 9325 | the profile: resumption's limits (section 3.4), no renegotiation (3.5), a server name no identity answers to refused with `unrecognized_name` under `strict_server_name` (3.7), AEAD suites with ECDHE only (4.2, 4.2.1), the key-usage limit (4.4), the GCM explicit nonce from the sequence number (7.2.1), extended master secret required | |
| RFC 9155 | no MD5 or SHA-1 signature is offered or accepted under TLS 1.2 (section 4); a client's CertificateVerify that names one is refused with `illegal_parameter` (section 5) | |
| RFC 7507, RFC 8996 | `TLS_FALLBACK_SCSV` | not built: RFC 8996 section 1.1 obsoletes RFC 7507, since nothing below TLS 1.2 is negotiated, and the downgrade sentinel of RFC 8446 section 4.1.3 does its work; a client never sends the SCSV, and a server ignores it as an unknown suite |
| RFC 10024 | X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED), TLS 1.3 only, both roles: the shares (sections 4.1, 4.2: the ML-KEM-768 encapsulation key and the X25519 key, 1216 bytes; the P-256 point and the key, 1249; the P-384 point and the ML-KEM-1024 key, 1665; back, the ciphertext and the X25519 key, 1120; the point and the ciphertext, 1153 or 1665), the shared secret (4.3: ML-KEM's then X25519's; the NIST curve's then ML-KEM's; 64 bytes, and 80 with P-384), and every check with its alert: the encapsulation-key check of FIPS 203 section 7.2 (`illegal_parameter`), the ciphertext's length (`illegal_parameter`), any other decapsulation failure (`internal_error`), the ECDH part as its group alone, the all-zero X25519 secret included (`illegal_parameter`). See [Hybrid key exchange](#hybrid-key-exchange) | the obsoleted draft code points (0x6399, 0x639A) are not built |
| RFC 9954 | the concatenation construction (section 3): fixed-length parts, concatenated, as the (EC)DHE input to the key schedule; a client's ECDH key used for both a hybrid share and its own group's share in one ClientHello, as section 3.2 allows; a fresh ML-KEM key pair for every ClientHello, never reused | no pure post-quantum group |
| RFC 9909 | SLH-DSA CA signatures in certificate chains, through `certificate`. See [SLH-DSA](#slh-dsa) | |
| draft-reddy-tls-slhdsa-02 | The twelve pure SLH-DSA schemes, TLS 1.3 alone, off unless listed. See [SLH-DSA](#slh-dsa) | An Internet-Draft, not an RFC |
| draft-ietf-tls-mldsa-06 | `mldsa44`, `mldsa65` and `mldsa87` (0x0904 to 0x0906) in `signature_algorithms`, `signature_algorithms_cert` and CertificateVerify, both roles, with an empty FIPS 204 context. See [ML-DSA](#ml-dsa) | TLS 1.3 only; the code points are not marked Recommended |
| RFC 5288, RFC 5289, RFC 7905 | the AES-GCM (RFC 5288 section 3, RFC 5289 section 3.2) and ChaCha20-Poly1305 (RFC 7905 section 2) TLS 1.2 suites: their key and IV lengths and record nonces | the GCM explicit nonce sent is the sequence number (RFC 9325 section 7.2.1) |

Algorithms are what `security` has: AES-128-GCM, AES-256-GCM,
ChaCha20-Poly1305 (the core needs only each suite's hash and key length);
X25519, P-256, P-384, and ML-KEM-768 and -1024 inside the three hybrids; for CertificateVerify RSA-PSS (rsae), ECDSA P-256 and
P-384, Ed25519, and ML-DSA-44, -65 and -87; SHA-256, SHA-384 and HKDF. No FFDHE, no CCM, no
compression, no renegotiation, no SHA-1, and no RSA PKCS#1 in
CertificateVerify (TLS 1.3 forbids it; PKCS#1 stays in the offered
signature_algorithms because certificate chains still use it). A TLS 1.2
ServerKeyExchange may also be signed with RSA PKCS#1 (SHA-256, -384, -512)
and with ECDSA under SHA-512, which under 1.2 name a hash and not a curve.

**A NIST SP 800-52 Rev. 2 configuration.** The defaults include
ChaCha20-Poly1305, X25519 and two ML-KEM hybrids, which that guideline
(2019) does not list. A deployment that must follow it sets `suites` to
`GTLS_SUITE_AES_128_GCM_SHA256` and `GTLS_SUITE_AES_256_GCM_SHA384`,
`tls12_suites` to the four `GTLS_TLS12_ECDHE_*_WITH_AES_*_GCM_*` suites, and
`groups` to `GTLS_GROUP_SECP256R1` and `GTLS_GROUP_SECP384R1`, or, where a
hybrid is wanted and the approved scheme must carry the key establishment,
`GTLS_GROUP_SECP256R1MLKEM768` or, for the larger margin,
`GTLS_GROUP_SECP384R1MLKEM1024` ahead of those two: the secret of each puts
the NIST curve's part first, the arrangement SP 800-56C Rev. 2 approves for
combining an approved shared secret with another (RFC 10024 section 5), and
ML-KEM is itself approved (FIPS 203). X25519MLKEM768 puts ML-KEM's secret
first, which is approved too, but X25519 is not an SP 800-56A scheme.
RFC 9325 predates the hybrids and says nothing of them; under its profile a
hybrid is one more TLS 1.3 group, and it is never negotiated under TLS 1.2. The rest of what it asks
of TLS 1.2 is already fixed here: extended master secret and
`renegotiation_info` in both roles, `server_name`, `signature_algorithms`,
`supported_groups` and `ec_point_formats`, the null compression method only,
no RSA key transport and no 3DES. Where it is looser (TLS 1.0 and 1.1 for
some systems, CBC, CCM and DHE suites), this library follows RFC 8996 and
RFC 9325 instead. A client checks the server's path for revocation in
both versions, as its sections 3.2.2, 3.5.1, 4.2.2 and 4.5.1 require, and
asks for a staple (its sections 3.4.1.5 and 4.4.1.5); a server staples its
own status and checks the path of a client it authenticates in the
handshake; and with `revocation_fetch` either end obtains a status nothing
local decides from the certificate's own responder or distribution point,
through the caller. A server checks a chain its client sends after the
handshake the same way, and a resumed handshake, in either role, is bounded
by what the full handshake's check sealed. See [Revocation](#revocation),
which maps each clause.
`status_request_v2` (RFC 6961), which NIST SP 800-52 Rev. 2 says a TLS
1.2 server and client should use where their implementation has it
(sections 3.4.2.5 and 4.4.2.5), is left out by decision, with the reasons
under Revocation (RFC 8446 section 4.4.2.1 deprecates it).

## Layout

| Directory | Holds |
| --- | --- |
| `src/schedule/` | HKDF-Expand-Label, Derive-Secret, the chain of secrets, the transcript hash, `Finished`; and in `schedule12.c` the TLS 1.2 PRF, extended master secret, key block and `Finished` |
| `src/msg/` | the byte buffer and reader, the ClientHello builder and its retry transform, one parser per message a client receives, a builder per message a server sends, a parser per extension a server reads out of a ClientHello |
| `src/record/` | one direction of record protection: the AEAD key, IV and sequence number, seal and open for TLS 1.3 and for TLS 1.2, the key that follows a key |
| `src/client/` | the context and connection objects, the client's state table, reassembly, chain verification, and the stream interface for both roles (`stream.c`) |
| `src/server/` | the server's state table: reading a ClientHello, choosing, building and signing the flight |
| `src/core/` | results, limits, allocator, self test |

## The state table

```
client, TLS 1.3:
NEW -> WAIT_SH -> WAIT_EE -> WAIT_CERT -> WAIT_CV -> WAIT_FIN -> CONNECTED
          |
          +--HelloRetryRequest--> WAIT_SH2 --ServerHello--> WAIT_EE

client, TLS 1.2 (a ServerHello that chose 1.2, read in WAIT_SH):
  full:        WAIT_SH -> WAIT_CERT12 -> WAIT_SKE -> WAIT_SHD
                 (ClientKeyExchange, ChangeCipherSpec, Finished sent)
                 -> [WAIT_NST12] -> WAIT_CCS12 -> WAIT_FIN12 -> CONNECTED
  abbreviated: WAIT_SH --ServerHello echoing the offered session--
                 -> [WAIT_NST12] -> WAIT_CCS12 -> WAIT_FIN12
                 (ChangeCipherSpec, Finished sent) -> CONNECTED

server, TLS 1.3:
NEW -> S_WAIT_CH -> S_WAIT_FIN -> CONNECTED
           |         ^     ^
           |         |     +---EndOfEarlyData---- S_WAIT_EOED (early data accepted)
           +--HelloRetryRequest--> S_WAIT_CH2 --second ClientHello

server, TLS 1.2 (a first ClientHello that settled on 1.2, read in S_WAIT_CH):
  full:        S_WAIT_CH (flight through ServerHelloDone sent)
                 -> S_WAIT_CKE -> S_WAIT_CCS12 -> S_WAIT_FIN12
                 ([NewSessionTicket], ChangeCipherSpec, Finished sent) -> CONNECTED
  abbreviated: S_WAIT_CH (ServerHello, ChangeCipherSpec, Finished sent)
                 -> S_WAIT_CCS12 -> S_WAIT_FIN12 -> CONNECTED

any state --> FAILED
```

`[WAIT_NST12]` is entered only when the ServerHello acknowledged
`session_ticket`: the server then sends a NewSessionTicket ahead of its
ChangeCipherSpec (RFC 5077 section 3.3), possibly an empty one. A server
sends one only after a full handshake, never on a resumption (see
[TLS 1.2 resumption](#tls-12-resumption)). A second ClientHello, after a
HelloRetryRequest, never settles on 1.2.

The 1.3 server builds its whole flight (ServerHello, EncryptedExtensions,
Certificate, CertificateVerify, Finished) in answer to one ClientHello, so it
has only three waiting states, and a fourth when it has accepted early data:
after its flight it waits in `S_WAIT_EOED`, at the early epoch, for the early
records and `EndOfEarlyData`, and only then for the client's Finished. A 1.2
server likewise answers a ClientHello with one flight, and its three 1.2
states wait for the client's three messages; two more, `S_WAIT_CERT12` and
`S_WAIT_CV12`, wait for the client's Certificate and CertificateVerify when
it asked for them.

Each waiting state accepts exactly one message type; anything else is
`GTLS_ERR_PROTOCOL` with `unexpected_message`, except a `KeyUpdate` at the
message interface once connected (QUIC has its own, RFC 9001 section 6),
which is `GTLS_ERR_UNSUPPORTED`. A client takes a `CertificateRequest` while
it waits for the server's Certificate (1.3) or ServerHelloDone (1.2). Under 1.2, a state where the ChangeCipherSpec is due
(`WAIT_CCS12`, `S_WAIT_CCS12`) takes no handshake message at all, a
ChangeCipherSpec anywhere else is `unexpected_message`, and a client ignores a
HelloRequest in every 1.2 handshake state (RFC 5246 section 7.4.1.1). Once
connected, a 1.2 client answers a HelloRequest, and a 1.2 server answers a
ClientHello, with a warning `no_renegotiation`, up to a cap; any other
message is `unexpected_message`. FAILED is terminal. The fuzzers' denominator
is this table: `test_fuzzseeds` fails if the seed corpus does not reach every
state of both versions in both roles, and `test_state` (1.3),
`StateTable12`, `Server12State`, `Resume12` and `ServerResume12` (1.2) offer
every message type in every state.

One TLS 1.2 path is in no fuzzer's reach past its first step: a server that
signs its ServerKeyExchange with RSA-PSS. The fuzzers are deterministic, so
that a seed replays to where it was recorded, and their random hook
(`gtls_conn_set_hooks`) supplies the randoms and the key shares but not a
PSS salt, which `certificate` draws from the kernel inside the signature; it
has no signing call that takes one. A conversation with such a server
therefore cannot be recorded and replayed: the client's Finished covers the
signature, which comes out different every run. So the RSA seeds of the
two-endpoint fuzzers have the client offer PKCS#1 v1.5 alone, and the server
recordings are PKCS#1 v1.5 ones. A mutated hello that asks for PSS reaches
the server's signing, but nothing the client says after it can match. The
client's side is seeded: its handling of a PSS ServerKeyExchange comes from a
recording against a scripted server that signs with PSS, held by where it
ends rather than byte for byte.

## Epochs

`feed` and `pending_output` are tagged with the epoch the bytes belong to.
ServerHello and HelloRetryRequest arrive at `INITIAL`; EncryptedExtensions to
Finished at `HANDSHAKE`; post-handshake messages at `APPLICATION`. A message
may arrive in any number of pieces but **may not span a change of epoch**, and
nothing may follow ServerHello or a HelloRetryRequest within its epoch: both
are protocol errors (RFC 8446 section 5.1, RFC 9001 section 4.1.4). The client
sends ClientHello at `INITIAL` and its `Finished` at `HANDSHAKE`.

## The server

A server context carries one or more **identities**: a chain (copied), the key
that signs for it (borrowed, and it outlives the context), and the names it
answers to. `gtls_context_new` checks that the key is the leaf's
(`gcert_key_matches`) and that the Certificate message and the rest of the
flight fit the queue a connection holds. What a ClientHello makes it choose:

- **Identity and signature scheme**: an identity whose names include the
  client's `server_name` (case-insensitively, a leading `*.` standing for
  exactly one label). An exact name is preferred to a wildcard. Among equal
  matches, one whose chain the client listed the signatures of
  (`signature_algorithms_cert`, or `signature_algorithms` when it sent none;
  RFC 8446 section 4.4.2.2) is preferred, and failing that any; within each,
  the first listed. With one identity the list decides nothing and is not
  read. A match that cannot sign with any scheme the client
  listed is passed over for the next one that can; if none can, the default
  (the first identity, or `default_identity`) is tried, and if it cannot
  either, `GTLS_ERR_NO_COMMON`. The `server_name` is acknowledged (an empty
  extension in EncryptedExtensions) only when the identity used was one whose
  names matched.
- **What the caller can read of the choice**: `gtls_conn_identity`, the index
  into the context's list, and `gtls_conn_local_certificate`, that identity's
  leaf in DER, from the connection's own context. The second exists because an
  index does not say which list it belongs to once a caller has made a newer
  context to replace a certificate: a server that checks a request's authority
  against the certificate its connection presented (RFC 9110 section 7.4) needs
  the certificate itself. Both answer from the accepted ClientHello on, resumed
  handshakes included, which send no certificate and are credited to the
  identity the server name selects.
- **Server-name settings**, two, both off by default, and both the same
  under TLS 1.2. `strict_server_name` refuses a `server_name` that none of
  the identities' names serves (exactly or by a wildcard) with
  `GTLS_ERR_SERVER_NAME` and a fatal `unrecognized_name`: RFC 9325 section
  3.7 says a server that does not recognize the name "SHOULD NOT continue the
  handshake", against cross-protocol attacks (ALPACA), where RFC 6066
  section 3 had allowed either. Under it a recognized name is served only by
  an identity it matches: when none of those can sign for the client, the
  handshake is `GTLS_ERR_NO_COMMON`, never the default's certificate for
  another name, and a resumption, which signs nothing, is credited to the
  best of them as a resumed 1.2 handshake always is. (RFC 9325 section 3.7
  tells a client to abort on a certificate for another name only when the
  server acknowledged the name, which a server serving the default for it
  does not; so the client would carry on, and the server has to be the one
  that refuses.) `require_server_name` refuses a ClientHello with no
  `server_name`, with `GTLS_ERR_SERVER_NAME` and `missing_extension` under
  TLS 1.3 (RFC 8446 section 9.2: a server "MAY require" it and "SHOULD"
  answer its absence so) and `handshake_failure` under TLS 1.2, which has no
  `missing_extension` and answers its other required extensions' absence
  that way. It is a setting of its own because a client that reached the
  server by an IP address sends no name (RFC 6066 section 3 forbids a
  literal address in it): it has not named something the server does not
  recognize, so strictness about names does not refuse it, and without the
  second setting the default identity serves it.

  What the server takes as the name, for both settings and everything else
  (the identity, a ticket's name, `gtls_conn_server_name`): the `host_name`
  with one trailing dot dropped (section 3 sends it without one; a client
  that keeps the dot of an absolute name means the same host). An IP
  literal sent anyway (IPv4 or IPv6, in brackets or not, as the client
  side's own `gcert_ip_parse` reads one) is no name: not acknowledged,
  served by the default under `strict_server_name`, refused as absent under
  `require_server_name`. An extension with no `host_name` entry, or one that
  is only a dot, names nothing: under `require_server_name` it is there and
  of no use, so `illegal_parameter` in either version; under
  `strict_server_name` alone it is a ClientHello without a name. An
  identity may not answer to a name that could never match (one ending in a
  dot, or an IP literal): `gtls_context_new` refuses it with
  `GTLS_ERR_INVALID`. It also refuses both settings together when no
  identity has a name, a server that would refuse every ClientHello: the
  mistake is in the configuration, and is reported where it is made rather
  than at every handshake.

  Both checks run when the ClientHello has been read whole, after a second
  ClientHello has been compared with the first (one that changed or dropped
  the name after a HelloRetryRequest is `illegal_parameter` under every
  setting, RFC 8446 section 4.1.2), and before anything is chosen and before
  a ticket is opened, so neither resumption nor early data passes an
  unrecognized or missing name. The name is kept before the check, so a
  refused one is still readable through `gtls_conn_server_name`, to log;
  after any other failure that accessor is `GTLS_ERR_FAILED`. The defaults
  keep what a server did before the settings existed; a server for HTTPS
  should set `strict_server_name` (RFC 9325 section 3.7). NIST SP 800-52r2
  section 3.4.1.2 asks only that a server be able to process and respond to
  the extension, which a server here does under every setting.
- **Suite**: the server's order, among the client's.
- **Group**: the server's order among the groups the client sent a share for
  (a share in hand saves a round trip, so it wins over a more preferred group
  without one); else the server's first group the client lists, which is a
  HelloRetryRequest. One exception, for the ML-KEM hybrids: when the first of
  the server's groups that the client lists is a hybrid, only a hybrid share
  is taken, and without one the server asks for that first group. A share in
  hand does not buy a key exchange without ML-KEM from a client that offered
  one with it, which is what a server that ranks a hybrid first is asking for
  (see [Hybrid key exchange](#hybrid-key-exchange)). No cookie is sent: the server is stateful. The second
  ClientHello must be the first, its extensions in the same order, with only
  the key_share, the padding, an early_data dropped and the pre_shared_key
  changed (RFC 8446 section 4.1.2), and carry one share, for the group asked
  for. The pre_shared_key may change only as section 4.1.2 says: new ages
  and binders, and the identities the first's in their order, less those
  incompatible with the suite the retry named. An identity this server opens
  must stay unless its hash is another; one it cannot open (another
  server's ticket) has a hash it cannot know, so the client may drop it. An
  identity added, swapped or moved is `illegal_parameter`, and the
  pre_shared_key may go only when every identity in it may. A second
  ClientHello that still has no usable share is `unexpected_message`; a share
  for another group is `illegal_parameter`.
- **Signature scheme**: the first of the server's own list that TLS 1.3 allows
  in CertificateVerify, that the client listed, and that the key signs.
- **ALPN**: the first of the server's list that the client offered. Both lists
  present and no overlap is `no_application_protocol`; a client that offered
  none, or a server with none, gets none. A server may name protocols it
  selects only under TLS 1.3 (`alpn_tls13_only`); on TLS 1.2 its list is
  without them, so a client that offered only those is refused. The list is
  for a protocol whose TLS 1.2 rules this server cannot meet (RFC 9113
  section 9.2.2 for `h2`), and `tls` does not know which protocols those are.

That is the TLS 1.3 choice; a server with TLS 1.2 enabled that settles on 1.2
makes [its own](#the-tls-12-server). It refuses, with the
alert that names the cause: a hello that settles on no version the server
enables (`protocol_version`); a cookie it never issued; a
missing `supported_groups`, `signature_algorithms` or `key_share`
(`missing_extension`); nothing in common (`handshake_failure`).

**A `pre_shared_key` offer is judged, and `early_data` is accepted only on
the conditions of [Early data](#early-data)** (RFC 8446 sections 4.2.9 to 4.2.11). A `pre_shared_key` must be the last extension
(`illegal_parameter`), `psk_key_exchange_modes` must be there
(`missing_extension`), the identities and the binders must parse, be as many
as each other (`illegal_parameter`), and fit `GTLS_Limits::max_tickets` and
`max_ticket_bytes` (`GTLS_ERR_LIMIT`, `decode_error`). What follows is
[Tickets](#tickets-and-resumption). `early_data` must have an empty body
(`decode_error`) and is rejected, unless every condition of that section holds,
by not echoing it in EncryptedExtensions. The client then sends records protected by
a key this server never had, and section 4.2.10 has the server skip them, so
the skip window opens only when `early_data` comes with a `pre_shared_key`
(early data is encrypted under a key derived from a PSK; without one the
extension is checked and ignored, and a bad record stays a fatal
`bad_record_mac`). While the window is open an `application_data` record that
does not open is discarded, its plaintext counted: a record costs its body less
the 17 bytes of inner type and tag (one, at least), which is what the allowances
count, against the larger of `GTLS_Limits::max_early_skip_bytes` (default one
maximal record) and the context's own `max_early_data`, so a client that stays within
what the server would have allowed is not failed for having been refused (past
the budget is `GTLS_ERR_LIMIT` and `unexpected_message`), and the first record that opens
ends it. A record that does authenticate but is malformed (padding past the
cap, no content type) is not early data and is fatal as ever, and nothing is
skipped while a handshake message is in pieces (`unexpected_message`). The
window also covers the records that arrive between a HelloRetryRequest and
the second ClientHello, where no key exists to try; the second ClientHello
ends it, and may not carry `early_data` itself. Skipped bytes never reach the
application and the sequence number does not move for them.

**A damaged client Finished is not told from early data while the window is
open** (RFC 8446 section 4.2.10): a Finished record that fails to open looks
exactly like an early record, so it is discarded and the handshake stalls
instead of failing at once. It stays discarded until the cap is reached
(`GTLS_ERR_LIMIT`) or a record that opens arrives. The cap is what bounds it.
A server that accepted early data has no such window: a record that does not
open is a `bad_record_mac`.

The server writes application data only once the client's Finished has
verified, and reads and writes under the application keys from the moment its
flight has gone out, as OpenSSL does, so an alert after the flight is sealed
under the key the client has switched to.

## Client authentication

A server asks for a client certificate when its context has a
`client_auth` mode, and a client answers from its identities; the same
configuration, checks, results and alerts serve both versions, and
[TLS 1.2 client authentication](#tls-12-client-authentication) lists what
1.2 changes. `context.h` has the caller's view, and the result and alert of
each refusal are in [What is checked](#what-is-checked-and-the-result-for-each).

**The modes.** `GTLS_CLIENT_AUTH_NONE` (the default) never asks.
`GTLS_CLIENT_AUTH_REQUEST` asks, and an empty Certificate goes on
unauthenticated (`GTLS_CLIENT_AUTH_DECLINED`). `GTLS_CLIENT_AUTH_REQUIRE`
asks, and an empty Certificate is `GTLS_ERR_CERT_REQUIRED`. Either mode
requires a trust store, the anchors a client's chain must end at. A setting
that only client authentication reads (a server's `trust`, `sig_algs_cert`,
`ca_hints`, required policies or `peer_policy`) on a server without a mode
or `post_handshake_auth` is `GTLS_ERR_INVALID`, since it would look like
protection it is not giving; so are a mode or `ca_hints` on a client, and
`select_identity` on a server.

**The request.** A server builds its TLS 1.3 CertificateRequest once, when
the context is made, and checks it fits the output queue beside the largest
Certificate: an empty context, `signature_algorithms` (its `sig_algs`),
`signature_algorithms_cert` when it set one, and `certificate_authorities`
by `ca_hints`: the subject names of the trust store's anchors (the
default), a list the caller gives (a PKI cross-certified with others, NIST
SP 800-52r2 section 3.5.4), or none. A list past what the message can carry
is `GTLS_ERR_LIMIT` when the context is made, never cut short. It sends no
`oid_filters`. The request goes after EncryptedExtensions in a full
handshake; a resumed handshake sends none (RFC 8446 section 4.3.2).

**The server's checks.** The client's Certificate is checked as a client
checks a server's, less the name: the path to an anchor (`certificate`'s
validation, RFC 5280 section 6), the dates against the second the caller
passes, every signature on it against `sig_algs_cert` (else `sig_algs`),
the leaf's extendedKeyUsage for clientAuth and its keyUsage for
digitalSignature, its key able to make a scheme of `sig_algs`, and the
required policies (RFC 5280 section 6.1.1's user-initial-policy-set with
initial-explicit-policy). There is no host-name check: the library reports
the client's identity and the caller decides what it may do. Then the
CertificateVerify (the scheme listed, fit for the leaf's key, the signature
over the transcript under the client's context string), then the client's
Finished, then the policy callback. Each failure is the connection's, with
its check's result and alert, and `GTLS_CLIENT_AUTH_REFUSED`; a Finished
that does not verify is `GTLS_ERR_FINISHED` and leaves the status where it
was (`GTLS_CLIENT_AUTH_NOT_REQUESTED` in a handshake, since the status is set
at the verdict), because a broken Finished is no verdict on a certificate.

**The policy callback.** `peer_policy`, in either role, sees the peer's
chain, the path that validated it and the policies the path is valid for,
after every check of the library's has passed, and refuses with
`GTLS_ERR_POLICY` and `access_denied`. A TLS 1.3 server calls it once the
client's Finished has verified; a TLS 1.3 client once the server's Finished
has, before anything of its own (its certificate included) goes out; under
TLS 1.2 as that section says. It runs again on
a resumed identity and on a post-handshake answer (`GTLS_PeerChain`'s
`resumed` and `post_handshake` say which). It may not feed, write or free
the connection.

**The client.** A client with identities answers every CertificateRequest,
and never fails a handshake for want of a certificate. An identity fits
when its key can sign a scheme the request lists and its own `sig_algs`
allow (`GTLS_FIT_KEY`), every signature on its chain is in the request's
`signature_algorithms_cert` (else `signature_algorithms`;
`GTLS_FIT_CHAIN`), and its leaf matches the request's `oid_filters` for
keyUsage and extendedKeyUsage (RFC 8446 section 4.2.5; `GTLS_FIT_FILTERS`).
The library's choice is the first identity that fits, preferring the first
whose chain a CA named in `certificate_authorities` issued
(`GTLS_FIT_HINTED`). `select_identity` sees the request, every identity's
fit and the library's choice, and may choose another (one without
`GTLS_FIT_KEY` is `GTLS_ERR_INVALID`, since nothing could sign for it) or
decline. With nothing chosen the client sends an empty Certificate and
reports why (`GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED`, `_NONE_FITTED`,
`_BY_CALLBACK`); with an identity, its chain, a CertificateVerify and its
Finished, and `GTLS_CLIENT_AUTH_AUTHENTICATED` with the identity's index.

**The verdict comes late under TLS 1.3.** A TLS 1.3 client is connected
once it has sent its Finished, and the server judges its certificate after
that, so a refusal reaches the client as an alert on its next read
(`gtls_conn_peer_alert`), not as a result of the handshake. A client's
`GTLS_CLIENT_AUTH_AUTHENTICATED` says what it sent, not what the server
decided. A server writes nothing before the client's Finished has verified,
so it never sends data to a client it has not checked. TLS 1.2 has no such
gap: the server's Finished comes after its verdict.

**What a connection holds, and the limits.** The client's chain, once
accepted, is the connection's until it is freed, and readable after a
failure, to log why (`gtls_conn_peer_chain`, `gtls_conn_peer_certificate`).
What a peer controls is capped as everywhere: the request's lists by
`max_ca_names`, `max_ca_name_bytes` and `max_oid_filters`, the client's chain
by `max_certificates` and `max_certificate_bytes`, and a stapled OCSP
response in a TLS 1.3 entry by `max_status_response_bytes` (default 32768)
and `max_status_responses` (default: `max_certificates`). Three caps are client
authentication's own. `max_ticket_bytes` bounds a ticket, which an
identity makes long (it carries the client's leaf); a ticket past it is
withheld, never issued without the identity
([A client's identity](#a-clients-identity)). `max_post_handshake_auth`
bounds the post-handshake requests a server makes and a client answers
([Post-handshake authentication](#post-handshake-authentication)). Under TLS
1.2 both ends keep the handshake bytes the CertificateVerify signs, capped at
`max_handshake_total` plus twice `max_output_bytes`, and only while they can
be needed ([TLS 1.2 client authentication](#tls-12-client-authentication),
"The bytes signed"). Each is wiped where it goes out of use
([What is wiped](#what-is-wiped-and-what-can-be-seen)).

## Tickets and resumption

`session.h` is the interface; RFC 8446 sections 2.2, 4.2.11 and 4.6.1 are the
rules. The design is stateless: **no server keeps anything per session.**
This section is TLS 1.3's; TLS 1.2's tickets share the keyring and the sealing,
and the rest is in [TLS 1.2 resumption](#tls-12-resumption).

**The ticket.** The server seals the state a resumption needs under a key the
caller supplies: the PSK, the suite, `ticket_age_add`, the second it was
issued, its lifetime, the ALPN protocol and the server name of the connection
it came from, and nothing else. A ticket is the 16-byte name of the key, a
random 12-byte nonce, the AES-256-GCM ciphertext and its tag, with a label,
the name and the nonce as additional data. The library generates, stores and
persists no key. `GTLS_ContextConfig::ticket_keys` is a list of up to eight
`GTLS_TicketKey` (name, 32 bytes, a window of Unix seconds): the key that
began last among those valid at the moment seals; every key that has not
expired opens. That is rotation: add a key that begins now, and leave the old one
in the list until the tickets it sealed have run out. Names must differ.
**Rotate well before a key wears out.** The AEAD nonce is drawn at random
(96 bits), so a repeat under one key becomes likely as the square of the
tickets sealed, and NIST SP 800-38D caps random-nonce GCM at 2^32 invocations
per key. The recommended maximum is 2^28 tickets per key (a margin of 16
inside the cap; a repeat has then a chance near 2^-41), and in practice a new
key daily. A server that sends `ticket_count` tickets on every connection, resumed
or not, reaches the figure that many times sooner. How the keys reach the several processes that serve
one name, and where they are kept, is the caller's.
`GTLS_Limits::max_ticket_bytes` must be at least the largest ticket without a
client's identity (a context with keys and a smaller cap is `GTLS_ERR_LIMIT`);
one with an identity is as long as the client's certificate makes it, and is
withheld when it is longer ([A client's identity](#a-clients-identity)).

**Issuing.** After the client's Finished has verified, the server sends
`ticket_count` NewSessionTicket messages (default 1; 0 sends none; at most
`max_tickets`, and never above 255, `GTLS_TICKET_COUNT_MAX`: the nonce that
tells the tickets apart is one byte, and a 256th would repeat the first's PSK;
more is `GTLS_ERR_LIMIT` when the context is made) under the application keys, on every connection, resumed or
not. Each carries its own nonce, so each stands for a PSK of its own:
`HKDF-Expand-Label(resumption_master_secret, "resumption", nonce, Hash.length)`,
where the resumption master secret is derived from the transcript through
the client's Finished. The lifetime is `ticket_lifetime` (default six hours,
never above seven days). A server with no key valid now sends none.

**Accepting.** A server with no ticket keys, or with a `ticket_count` of 0,
accepts no ticket, as it issues none. Otherwise, for each identity of the
offer, in order, the ticket is opened
and passed over, without an error, if it is not ours or does not decrypt, its key
has expired, its suite is not one the client offered and the server has, its
lifetime has run out, it is as old as the server's current `ticket_lifetime`
(so lowering the setting shortens the tickets already out, as under 1.2), its
age is outside the window, its server name is not the
one the ClientHello carries now, or the ALPN protocol it came from is not among
those offered again. An identity longer than `max_ticket_bytes` is not one this
server sealed, so it is passed over like the rest; only the number of identities
(more than `max_tickets`) is an error. `psk_ke` alone (no `psk_dhe_ke` in the modes) is passed
over too. The first identity that qualifies has its binder checked in constant
time, over the transcript so far (empty, or the retry's) and the
ClientHello cut where the binders list begins; **a binder that is wrong, or the
wrong length for the PSK, is fatal** (`GTLS_ERR_MISMATCH`, `decrypt_error`) and
the connection is wiped. A good one gives the abbreviated flight: ServerHello
with `pre_shared_key` naming the identity, EncryptedExtensions, Finished, and
no Certificate, no CertificateVerify, so no signature scheme need be in
common. The suite is the ticket's, not the server's preference (the hash of the
PSK is the hash of the handshake). The ECDHE exchange still happens.
The age check is in milliseconds, in 64-bit arithmetic on values that are
already bounded: the client's age is the obfuscated one minus `age_add`
modulo 2^32, the server's is its own clock minus the issue time, and they must
agree within `ticket_age_window` (default 10 s). The clocks are seconds the
caller passes in; nothing here reads one.

**A HelloRetryRequest.** The first ClientHello's binder is not looked at when
the answer is a retry (the binder that counts is the one in the second hello,
over the transcript with the retry in it). The retry's suite is the one the
ServerHello must name: if the ticket is for another suite by the time the
second hello arrives (it was not good for the first, say), the ticket is passed
over and the handshake is a full one under the retry's suite.

**The client.** After the handshake a connection holds a `GTLS_Session` for
each ticket it was sent (`gtls_conn_session_count`, `gtls_conn_session`): the
ticket, the PSK it stands for, the suite, `age_add`, the lifetime (cut to seven
days), the second it arrived, the host name and the ALPN protocol. The
library keeps nothing across connections: the caller keeps the session
(`gtls_session_serialize` writes a versioned blob with a SHA-256 digest to catch
damage; it holds the PSK in the clear, so it is a secret as a key is) and hands it to
a new connection with `gtls_conn_set_session` before start, with the time. A
session is refused for another host name, for a suite the connection does not
offer, before it arrived and after it has run out. **A session is bound to a
host and a suite and to nothing else, not to the trust store or the
verification hook that authenticated the connection it came from**: a resumed
connection sends no certificate and runs no chain check, so a session carried
into a context with a different (or looser) trust configuration resumes on the
authority of the first. The caller must not share sessions, or their blobs,
across trust configurations. A NewSessionTicket longer than `max_ticket_bytes`
is counted against `max_tickets` and not kept; it does not fail the connection
the server has authenticated. A parsed session whose received time plus its
lifetime would overflow a signed 64-bit is refused, and `gtls_session_info`
saturates `expires`. Every ClientHello that offers TLS 1.3 carries
`psk_key_exchange_modes` (`psk_dhe_ke`), with an offer or without, because a
server should not send a ticket for a mode the client did not advertise (RFC
8446 section 4.2.9) and without it the first connection gets nothing to
resume. A hello that offers a session then carries the ticket as the one
identity, `obfuscated_ticket_age`, and the binder, with `pre_shared_key` last
(the padding moves in front of it). After a HelloRetryRequest the second
hello's age is refreshed and its binder computed again over the transcript with
the retry in it; if the retry names a suite whose hash is not the PSK's the
offer is dropped, the session let go, and the handshake that follows is a full
one. A ServerHello that selects a PSK that was not offered, an index out of
range, or under a suite of another hash is `illegal_parameter`; one that selects
none means a full handshake and the client goes on to check the certificate as
it always does. A resumed client expects no Certificate (`unexpected_message` if one
comes) and `gtls_conn_peer_certificate` is empty for it.

**Wiping.** The PSK and every secret after it live in the connection's secret
block, wiped on failure and on free; a session is wiped when freed; a failed
connection frees its sessions and the offer; the ticket's plaintext, the PSK
the server holds while it issues and the binder keys are wiped on every path
(see "What is wiped, and what can be seen").

### A client's identity

A ticket issued to a client this server authenticated (in either version)
resumes as that client, so it carries what the full handshake established,
and a resumption checks it again against the server as it is now (RFC 8446
sections 4.2.11 and 4.6.1, RFC 5077 section 4; `context.h` has the caller's
view).

**What is sealed.** Two more states: version 4 is a TLS 1.3 state that always
carries the early-data allowance, version 5 a TLS 1.2 state. Versions 6 and 7
are the same states with a revocation sealed (see Revocation, "Across
resumption"): between the policies and the certificate, the bound, the
identifier count (one for the leaf and one for each intermediate, so at most
one more than `certificate`'s intermediate limit, `GCERT_X509_CHAIN_MAX`) and
each 105-octet identifier. After the server name all four add the earliest
notAfter on the path that validated the chain (the leaf, each intermediate and
the anchor, whose dates the path check also holds the chain to), a 32-byte
digest of the server's client-authentication configuration, a flags byte
(any-policy, explicit-policy), the policy count (at most 64) and each policy
as a 2-byte length and the OID, and then the client's certificate, the leaf
alone, which is the rest of the state and is never empty. The chain is not
sealed (the intermediates would make the ticket longer for nothing a
resumption reads). States 1 to 3 never carried an identity, and still mean
none. Any other version, or an identity state of the other protocol, does not
open. A state is encrypted where its ciphertext goes; one longer than the work
area is opened in a block of exactly its length, wiped and freed on every
path; the certificate and the policies come out in one block that the
connection takes over.

**The digest, not a second check.** The leaf alone cannot be validated again
(the intermediates are gone), so the ticket is bound instead to SHA-256 over
a label and, each with its length, the trust store's anchors in order,
`sig_algs`, `sig_algs_cert` and the required policies: everything that judged
the chain except the clock (the notAfter covers that) and the caller's
policy, which runs again. A server whose digest differs passes the ticket
over. The mode is not in it, so request and require both resume an identity;
a server without a mode has no digest (it is all zero), which no ticket's
equals, so it keeps no identity.

**Resuming.** Each refusal is quiet: the ticket is passed over and the
handshake is a full one. An identity resumes only up to and including its
notAfter (RFC 5280 section 4.1.2.5), on a server with the same digest; a
ticket without one is passed over under `GTLS_CLIENT_AUTH_REQUIRE`, since
the full handshake would have demanded a certificate. A resumed handshake
sends no CertificateRequest (section 4.3.2). The identity becomes the
connection's: the leaf and the policy set are its peer chain (one
certificate, no path, the resumed flag), and the caller's `peer_policy` runs
on it; a refusal is `GTLS_ERR_POLICY` with `access_denied`. Under TLS 1.3
that happens as soon as the binder has verified, before the early data is
decided, and the status is `GTLS_CLIENT_AUTH_AUTHENTICATED` from then on,
so the accessors attribute early data to the identity before the handshake
ends. Under TLS 1.2, which has no early data, the policy runs at the client's
Finished, where a resumption proves the master secret. "Authenticated,
resumed" is that status with `gtls_conn_resumed`; there is no status of its
own, so a caller that authorizes by `GTLS_CLIENT_AUTH_AUTHENTICATED` goes on
working.

**Issuing.** An authenticated connection, full or resumed, seals its identity;
a TLS 1.3 ticket issued on a resumed connection carries the resumed one on. A
declined or unrequested client gets an ordinary ticket. A ticket longer than
the connection's `max_ticket_bytes` (or than the 65535 bytes a
NewSessionTicket holds) is withheld for that connection, never issued without
the identity: TLS 1.3 sends none, TLS 1.2 sends the empty NewSessionTicket its
acknowledgement promised (RFC 5077 section 3.3), and `gtls_conn_ticket_withheld`
reports it. An identity with no validated path to bound it (a test's verdict
stood in for the chain check) is withheld the same way.

**The client.** A session records whether its handshake authenticated this
client and the SHA-256 of the certificate it sent
(`GTLS_SessionInfo::client_authenticated`; the session blob is version 4,
which added the server's path, and versions 2 and 3 are refused as
unsupported). `gtls_conn_set_session` refuses
(`GTLS_ERR_INVALID`) such a session on a context that holds no identity with
that certificate, so a client never resumes as an identity it no longer has,
and a resumed client reports `GTLS_CLIENT_AUTH_AUTHENTICATED` with the index
of that identity.

## Post-handshake authentication

A TLS 1.3 server may ask for a client certificate after the handshake (RFC
8446 section 4.6.2), for example once it knows which resource the client
wants. It is off unless both contexts set `post_handshake_auth`; `context.h`
and `record.h` (`gtls_conn_request_client_auth`) have the caller's view.

**The offer.** A client with the flag sends the empty `post_handshake_auth`
extension (section 4.2.6) in every ClientHello; a server reads it, and one
with a body is `decode_error`. A context that sets the flag without TLS 1.3,
or with `omit_end_of_early_data` (QUIC, RFC 9001 section 4.4), is refused.
On a server the flag is a client-authentication setting like a mode: the
trust store is required, the lists, hints, required policies and policy
callback are accepted with mode none, the CertificateRequest is built when
the context is (the handshake's, with its context left out) and so is the
fingerprint of [A client's identity](#a-clients-identity), so an identity
ticket resumes on it.

**The request.** `gtls_conn_request_client_auth(conn, mode)` on a connected
TLS 1.3 server over the record stream queues a CertificateRequest at the
application epoch: a context of 32 bytes from the random source (section
4.3.2: unique within the connection, and unpredictable, so that no answer
can be signed in advance), then the extensions of the handshake's request.
It is refused, with nothing sent and nothing changed, for a client, before
the handshake has completed, under TLS 1.2, over the message interface, on a
context without the flag, for mode none, while a request is outstanding and
once the client is authenticated (`GTLS_ERR_INVALID`); when the client did
not offer, or ALPN selected `h2` (RFC 8740 section 3; `GTLS_ERR_UNSUPPORTED`);
past `GTLS_Limits::max_post_handshake_auth` requests or when the queue has no
room (`GTLS_ERR_LIMIT`); once either end has closed (`GTLS_ERR_CLOSED`); and
when the random source fails (`GTLS_ERR_IO`).

**Bounds.** One request is outstanding at a time, and a connection has one
client identity: a server whose client is authenticated (by the handshake, a
resumed ticket or an earlier answer) asks for none, so no chain ever replaces
another. A client that declined may be asked again. Both ends count against
`GTLS_Limits::max_post_handshake_auth` (default 16, no zero): the server the
requests it makes, the client the requests it answers. A client must answer
every request (section 4.6.2), so a server could otherwise make it sign
without end; past its limit a client fails with `GTLS_ERR_LIMIT` and
`unexpected_message`.

**Keys and transcript.** Both ends keep the running transcript hash of the
handshake through the client's Finished as it was (the hash state, not the
messages), and every request starts from a copy: the request, the client's
Certificate and CertificateVerify join the copy, and the client's
CertificateVerify signs it under the client's context string. The Finished
is HMAC over it under the finished key of the client's application traffic
secret of the generation that protects the Finished (section 4.4): a client
takes its current write secret (`c_ap` while it has written nothing) and
advances it once per KeyUpdate queued ahead of the answer, since the queue
is sealed in order and each KeyUpdate moves the key as it goes; a server
takes its current read secret, which by the Finished has followed every
KeyUpdate before it. The copy is wiped when the answer completes, fails, or
has been sent.

**Interleaving.** Between the request and the client's Certificate a server
reads what may come anyway: application data is delivered and KeyUpdates are
taken. The answer's messages come together (section 4.6.2), so from the
client's Certificate to its Finished anything else, application data and
KeyUpdates included, is `unexpected_message`, and so is an answer's message
with no request outstanding or out of its order. A Certificate whose context
is not the outstanding request's is `illegal_parameter`. An empty Certificate
is followed by the Finished alone.

**Outcome.** From the request until the answer completes the server reports
`GTLS_CLIENT_AUTH_PENDING`, and its accessors report what they did before the
request. A chain, its CertificateVerify, its Finished and then the policy
callback (called with `GTLS_PeerChain::post_handshake` set) passing make it
`GTLS_CLIENT_AUTH_AUTHENTICATED`, and the peer accessors report the chain
from then on, with `post_handshake` set and `resumed` clear even on a
resumed connection: this chain was sent on this one. An empty Certificate
and Finished make it `GTLS_CLIENT_AUTH_DECLINED` under request; under require
it is `GTLS_ERR_CERT_REQUIRED` with `certificate_required`. A refused chain,
CertificateVerify, context or policy fails the connection with the
handshake's results and alerts and `GTLS_CLIENT_AUTH_REFUSED`; a Finished
that does not verify fails it with `GTLS_ERR_FINISHED` and `decrypt_error`
and leaves `GTLS_CLIENT_AUTH_PENDING`, since, as in the handshake, a broken
answer is no verdict on a certificate.

**Tickets.** After an authenticated answer the server issues
`ticket_count` more tickets on the conditions of the handshake's, each
carrying the identity, so a resumption is the authenticated client. A
declined or refused answer issues none. Ticket nonces are unique within the
connection (section 4.6.1): a counter over every ticket the connection
issues, one byte below 256 and two (big-endian) from there, so the
handshake's tickets keep the nonces 0, 1, ... they always had.

**The client.** A client with the flag answers a request as it answers one
in the handshake, with the first identity that fits (or `select_identity`'s
choice), its CertificateVerify and Finished, or an empty Certificate and
Finished, all at the application epoch, after anything already queued; it
echoes the context whatever it is (keeping contexts unique is the server's
duty). `gtls_conn_client_auth` reports what it sent in its latest answer,
and sessions from tickets received after an authenticated answer record the
identity. A request without having offered, under `h2`, or over the message
interface is `unexpected_message`; one that crosses the client's own
close_notify is left unanswered, since nothing follows a close_notify.

## Early data

RFC 8446 sections 2.3, 4.2.10 and 8; `record.h` and `context.h` are the
interface. Early data is application data sent with the first flight of a
resumed connection, under a key from the PSK alone, so anyone who recorded the
connection can send it again. **The library keeps nothing across connections,
so it cannot know whether a ticket was shown before: the caller decides.**

**Turning it on.** Off by default, in both roles. A server sets
`GTLS_ContextConfig::max_early_data` (the allowance its tickets carry, at most
`GTLS_Limits::max_early_data_bytes`) and `anti_replay`, a callback; either alone
is `GTLS_ERR_LIMIT` when the context is made. A client sets `max_early_data` (the
most it will send) and offers early data when a session it resumes permits it;
a client context refuses the callback. A ticket carries the allowance inside the
sealed state: version 2 of the state, with four bytes after the lifetime; a ticket
whose allowance is 0 is sealed as version 1, as it always was, and both open.
Tickets a server sends carry `early_data` with `max_early_data_size`.

**A connection may decline.** The context's `max_early_data` speaks for every
connection made from it, and one client context serves requests that may be
replayed and requests that may not (a POST, or a retry after 425 Too Early,
RFC 8470). `gtls_conn_offer_early_data(conn, 0)`, before the start, leaves the
offer out of that connection's ClientHello: the session is resumed as it would
have been, `gtls_conn_write_early` is `GTLS_ERR_INVALID`, the early status stays
`GTLS_EARLY_NONE`, no early secret is derived, and the server sees no early data,
so it asks no replay decision. It can only take away: nothing offers what the
context or the session would not. A server connection is `GTLS_ERR_INVALID`
(a server declines by its context), as is one already started; a failed one is
`GTLS_ERR_FAILED`. It changes nothing under TLS 1.2, which has no early data, or
across a HelloRetryRequest, whose second hello never carries the offer. There are
no external pre-shared keys, so the only early data to decline is a ticket's.

**The server accepts** only when all of these hold, and otherwise rejects (the
handshake goes on, the early records are skipped up to `max_early_skip_bytes`,
as before): the ClientHello offered `early_data`; the PSK was accepted and its
binder verified; the context allows it; no HelloRetryRequest was sent (an
`early_data` in a second hello is `illegal_parameter`, and the client drops it
from its own); the ticket carries an allowance; **the PSK selected is the first
one offered** (section 4.2.10: the client keyed its early records to its first
identity); its suite is the one selected;
**the ALPN protocol selected is the ticket's** (both none counts; a ticket with
no protocol and a server that now selects one does not), section 4.2.10; the age
is inside the window (settled while the ticket was opened); **and the callback
says 1**. The callback is last, so it is asked only about a ticket nothing else
rules out, once, and only after the binder has proved the client holds the PSK
(an attacker who has seen a ticket's bytes cannot make the server record it).
It is given one read-only `GTLS_EarlyOffer`: `SHA-256(identity)`, a stable
32-byte name for the ticket to key its store by; the second the ticket was
sealed; the age the client reports in milliseconds; the second the connection was
fed the ClientHello, which is the clock a store ages its entries on (the library
reads no clock, so no other is right); and the ALPN protocol selected, which is
the ticket's, so that a server can refuse early data for a protocol that cannot
tell replayable bytes from the rest. The structure carries its own size, and
members are only ever added at its end. Anything but 1 is a rejection. The store is the caller's: this
library's `examples/echo` keeps an in-memory list for the interop cases.

**The keys.** `client_early_traffic_secret` is derived from the early secret and
the transcript hash through the whole ClientHello, binders included (it is the
only secret taken before the ServerHello); it is the client's, so only a
client's write and a server's read have it, and `gtls_conn_secret` with
`GTLS_EPOCH_EARLY` returns it (it exists from the ClientHello being built, or
accepted, until a rejection wipes it, or until it has done its work: a client wipes it
as it queues `EndOfEarlyData`, a server as it reads it, and the keys copied from it
with it). The early records are protected with the
ticket's suite, with the same nonce rule as every other record. The client's
`EndOfEarlyData` is sealed under the early key too, queued at the early epoch
(a message-interface caller carries it there), before the Finished, and it is
part of what the Finished covers; the application secrets are over the
transcript through the server's Finished without it.

**What the server does with the records.** In `S_WAIT_EOED` it opens records under
the early key. Application data goes to a buffer of its own, read with
`gtls_conn_read_early`; **`gtls_conn_read` never returns it**, so a caller can
treat replayable bytes differently. The bytes are counted against the ticket's
allowance (or the context's, if that is smaller), an empty record counts one, and
one more than the allowance is `GTLS_ERR_LIMIT` with `unexpected_message`.
`EndOfEarlyData` moves the server to the handshake keys; nothing opens under the
early key after it (`bad_record_mac`), a Finished with no `EndOfEarlyData` before it
is `unexpected_message` (the server tries the handshake key on a record that
does not open, to tell this from damage), an `EndOfEarlyData` with a body is
`decode_error` and one sent to a server that did not accept is
`unexpected_message`. At the message interface the same are enforced by epoch.

The boundary is EndOfEarlyData, however the bytes arrive: nothing is added to
the early buffer after it, what was received before and not yet read stays
there past the handshake, and `gtls_conn_early_pending` says how much that is,
so that a caller holding back its reads knows the connection still has bytes to
deliver.

QUIC forbids `EndOfEarlyData` (RFC 9001 section 8.3), and
`GTLS_ContextConfig::omit_end_of_early_data` (off by default) is how a QUIC caller
says so. With it set, at the message interface: a client that has early data accepted
never queues the message and never hashes it, so its Finished covers the transcript
without it; a server goes from its flight to waiting for the client's Finished at the
handshake epoch, so an `EndOfEarlyData` in any epoch is `GTLS_ERR_PROTOCOL`
(`unexpected_message`); the early secret stays readable through the call that derived
the handshake secrets (a server derives both in the one `gtls_conn_feed` that takes the
ClientHello, so it cannot be wiped inside it) and is wiped by the next
`gtls_conn_feed`, which is when nothing else would; and the stream interface is
`GTLS_ERR_INVALID`, since a stream peer needs the message. Tests run both roles through
the message interface at every chunk size, and show that the two transcripts differ by
exactly that message (a Finished made with it does not verify without it, and the other
way about). Nothing else of QUIC is built here: no packet protection, no transport
parameters, no key discard rules. It is not yet checked against another stack's QUIC
transcript.

**The client.** After `gtls_conn_start` and before the server's first message is
fed, `gtls_conn_write_early` seals records under the early key behind the
ClientHello (and behind the dummy `change_cipher_spec` in compatibility mode,
where appendix D.4 puts it). Past the allowance it takes nothing and returns
`GTLS_ERR_LIMIT`, without failing the connection. The client learns the outcome
from the server: a HelloRetryRequest, a ServerHello without the PSK, or an
EncryptedExtensions without `early_data` is a rejection, reported by
`gtls_conn_early_status` (which returns `GTLS_ERR_EARLY_REJECTED`) the moment it
is known, and the early key is wiped; `gtls_conn_early_resend` then hands back the
bytes sent, which the library kept for that, for the caller to send as ordinary
data. An `early_data` that comes back where none was offered, after a retry, after
a ServerHello that took no PSK, with another suite or with another ALPN
protocol than the ticket's is the server's fault (`unsupported_extension` or
`illegal_parameter`). An acceptance makes the client send `EndOfEarlyData`.

**No half-RTT data.** RFC 8446 lets a server send application data after its
own Finished and before the client's (section 2.3, "0.5-RTT"). This server
does not: `gtls_conn_write` is `GTLS_ERR_INVALID` until the connection is
connected, with early data or without, and nothing asks for it. A peer that waits for such data before it sends its own Finished waits for
nothing: BoringSSL's test runner does, which is why its server early-data
tests time out here (`tests/bogo/reasons.txt`).

**Closing in the early window.** The early key carries application data only (section
2.3), and the server reads nothing else under it. A client that has written early data
and calls `gtls_conn_close` before the handshake is complete therefore says nothing:
the connection ends locally, what was not yet taken from the output is dropped, and
the call returns `GTLS_ERR_CLOSED` with the connection failed (no alert). The server
sees the stream end. Once the client is connected the close is the ordinary one, under
the application key, even if `EndOfEarlyData` and the Finished are still queued
ahead of it.

**Wiping.** The early secret is in the connection's secret block. The buffers of
early bytes, which are plaintext, are given all their room at once (the client's at
its offer, the server's at its acceptance), so that taking or keeping early bytes
never allocates and running out of memory can end a connection only before its
early data, never half way through it (`WipeEarly.EachEarlyBufferTakesItsWholeAllowanceOnce`).
A buffer that grew would not leave a copy behind either, since every growth wipes
the block it leaves. The buffers are wiped when the connection fails and when it
is freed; what `gtls_conn_read_early` and `gtls_conn_early_resend`
hand over is wiped from the buffer it came from, including the copy the move leaves.

## Revocation

A client checks every certificate of the server's validated path but the
anchor for revocation, once per full handshake, through `certificate`'s
`gcert_revocation_check_path`, and a server that asks for client
certificates checks the client's path the same way (below, under "A
server's check of its client"). The library does no I/O: the evidence is
what the peer stapled, what the caller loaded, and, with `revocation_fetch`,
what the caller fetched while the handshake waited (below, under
"Fetching").

**Where.** The check runs once the server has proven possession of its key,
and just before `peer_policy`: under TLS 1.3 once the server's
CertificateVerify and Finished have verified, under TLS 1.2 at the
ServerHelloDone, the ServerKeyExchange's signature verified. A staple is
evidence about a certificate, and judging it before the server has shown it
holds the leaf's key would let anyone who replays a chain choose which refusal
the client reports. A malformed status body is still a `decode_error` where it
is parsed; a well-formed one, however unsatisfactory, is judged only here. A
resumed handshake receives no chain and checks nothing; what bounds it is
below, under "Across resumption". The test seam that stands in for the chain
check reports no path, and so no check runs.

**The evidence.**

- Every ClientHello offers `status_request`: `ocsp`, an empty
  responder_id_list and no request_extensions (RFC 6066 section 8), in both
  versions and on the second hello after a HelloRetryRequest, whatever the
  mode.
- Under TLS 1.3 each Certificate entry may carry a staple (RFC 8446 section
  4.4.2.1). Under TLS 1.2 a server that acknowledged `status_request` may send
  one CertificateStatus, right after its Certificate; leaving it out is
  allowed. Anywhere else, or without the acknowledgement, it is
  `unexpected_message`.
- A staple goes to the path certificate it came with, found by the
  certificate's DER, so a chain that repeats a certificate still finds its
  staple. A staple on a certificate that is not on the validated path is
  ignored.
- `revocation_store` is the caller's `GCERT_RevocationStore` of CRLs and OCSP
  responses, borrowed and shared by every handshake;
  `revocation_responders` are its locally trusted OCSP responders, borrowed
  too.
- `revocation_crl_issuers` are certificates, DER, for CRLs signed by something
  other than the CA that issued the certificate: a separate CRL-signing key of
  that CA, or the issuer of an indirect CRL, with whatever lies between it and
  the anchor. The next paragraph has the rules.
- `revocation_policy` sets the clock skew, the age limit for an answer
  without nextUpdate, whether one is required, and delta CRLs. Its
  `require_nonce` applies to an OCSP answer the caller fetched (below,
  under "Fetching"), and makes every request carry a nonce; a staple or a
  stored answer was not asked for by this connection, so it is not held to
  one.
- `max_revocation_checks` bounds the signature verifications, spent on what is
  in force before what is stale. A certificate its evidence cannot be paid for
  is left unchecked, never read as checked; and when what was left unread says
  that it is revoked, the handshake is refused in both modes (`unread` on its
  outcome).

**CRL issuers that are not on the peer's path.** RFC 5280 section 6.3.3 (f)
has a CRL's signer validated by a path to the anchor of the certificate's own
path. `certificate` looks for that signer and its path among the peer's path's
certificates and the pool it is given, and `revocation_crl_issuers` is that
pool. Without it a list signed by anything off the path is no evidence. The rules:

- They are untrusted candidates. None is an anchor, whatever it is: a signer
  counts only with a path to the anchor the peer's own path ends at (another
  anchor of the same store does not do), with cRLSign, and with its own
  revocation status established, one level deep. And none of them enters the
  building of the peer's path: a peer that leaves out an intermediate is
  refused though the intermediate is among them.
- **Only the application supplies them.** Certificates that a peer sends beside its
  path do not become candidates: a peer could otherwise choose the evidence it is
  judged by, and spend this end's signature checks. For the same reason the
  application is not to add certificates that a peer sent: `certificate` asks how a
  list's signer stands and not how the CAs above it do, so a revoked CA can certify
  a key under another CA's name, and a list signed with it calls a revoked leaf
  good. From the peer's own path that works only under `GTLS_REVOCATION_SCOPE_LEAF`,
  which does not notice a revoked CA, in hard mode too, so that such a CA can vouch
  for any leaf below it; with the default scope the CA is checked itself, and the
  handshake is refused once it is known to be revoked. **Nothing is fetched** for
  them either: no caIssuers URL of an authority information access extension, of a
  certificate or of a CRL (RFC 5280 sections 4.2.2.1 and 5.2.7), is followed or
  reported as a want.
- The context copies them, unlike the store and the responders, and parses
  them when it is made. One that does not parse is `GTLS_ERR_INVALID` there,
  because a handshake that passed over it would only report a certificate
  unchecked. One that has expired is taken: a permanent revocation known while
  its signer was in force outlives the signer's certificate (below), and that
  is read through the expired certificate.
- The check holds them and the peer's path, without its anchor, to one bound,
  `max_chain_pool` of `revocation_limits`. The context keeps places for the
  longest path a peer can present to it (`max_certificates`, and at most
  `GCERT_X509_CHAIN_MAX` intermediates and the leaf, 17), and more certificates
  than the rest is `GTLS_ERR_LIMIT` when the context is made: 22 fit when every
  limit is its default. A count accepted there fits every handshake.
- What says that a certificate of the peer's path is good comes from above it:
  the anchor, the path's certificates nearer the anchor, and these candidates, for
  the signer of a CRL and for each step of the signer's path. Whoever holds a
  CA's key can certify any name and send what is below that CA, so a list whose
  signer needs the CA itself or anything below it may revoke, and says nothing
  else. `certificate` keeps this rule (its design document says why it is one
  about places); a fetched list, and one in the store, is held to it alike.
- The list that says how a signer stands is looked for in the store under the
  name of whoever certified it: the CA of the certificate being checked, or the CA
  above it when that one certified a separate key of the first.
- What may sign a CRL is `certificate`'s rule: with a keyUsage extension,
  cRLSign is required and is enough, so a dedicated signer with cA false will do;
  without one, a basicConstraints extension has to say cA. And a peer's certificate that
  has cRLSign is never good by a list its own key signed.
- They serve every run of the check alike: in both roles and versions, after
  a fetch, after a session was passed over, and in
  `gtls_conn_revocation_keep`. A session is bound to them as to every other
  setting; without any, the binding is what it was before they existed.

**Two defaults, side by side.**

| | A zeroed `GTLS_ContextConfig` (this library) | A zeroed `GCERT_RevocationPolicy` (`certificate`) |
| --- | --- | --- |
| No usable evidence | **soft**: go on, reported unchecked | **hard**: refuse |
| A revoked certificate | refuse | refuse |
| An unsatisfactory staple | refuse | refuse (`GCERT_PATH_BAD_STAPLE`) |
| Scope | the whole path but the anchor | the whole path but the anchor |

`revocation_mode` is an enum whose zero value is `GTLS_REVOCATION_SOFT`, so
a context that sets nothing, with no store and a server that staples
nothing, connects as it did before revocation was checked, and says so in
its report. `GTLS_REVOCATION_HARD` refuses a certificate in scope that has
no usable evidence. There is no mode that skips the check. `revocation_mode`
sets the policy's `soft_fail`, so a `revocation_policy` that sets it is
`GTLS_ERR_INVALID`. A caller of both libraries should not assume one's
default from the other's.

**The verdict** (a client's, of the server's path), from the most severe:

| What the check found | Result | Alert |
| --- | --- | --- |
| a certificate in scope revoked (`GCERT_PATH_REVOKED`), in either mode; for good, also by evidence that has expired, and whatever else says that it is good | `GTLS_ERR_CERT_REVOKED` | `certificate_revoked` (44) |
| an unsatisfactory staple (`GCERT_PATH_BAD_STAPLE`), beside a good answer from elsewhere too, in either mode, unless it is stale and states a permanent revocation, which is the row above | `GTLS_ERR_CERT_STATUS` | `bad_certificate_status_response` (113) |
| a must-staple leaf whose staple is absent or unsatisfactory, in either mode | `GTLS_ERR_CERT_STATUS` | `bad_certificate_status_response` (113) |
| a must-staple leaf whose staple the budget left unjudged, or that waits on its delegated responder's status, in either mode | `GTLS_ERR_CERT_UNCHECKED` | `certificate_unknown` (46) |
| a certificate in scope that evidence `max_revocation_checks` left unread says is revoked (`GCERT_PATH_UNREAD_REVOCATION`), in either mode | `GTLS_ERR_CERT_UNCHECKED` | `certificate_unknown` (46) |
| no usable evidence for a certificate in scope, under `GTLS_REVOCATION_HARD` (`GCERT_PATH_UNCHECKED_HARD`) | `GTLS_ERR_CERT_UNCHECKED` | `certificate_unknown` (46) |
| the same under `GTLS_REVOCATION_SOFT` (`GCERT_PATH_UNCHECKED_SOFT`), or every certificate decided good (`GCERT_PATH_CHECKED`) | go on, to `peer_policy` | |

**A revocation outlives the evidence that states it.** Evidence past its
nextUpdate is no evidence, with one exception, `certificate`'s: a permanent
revocation. A certificate named by an expired CRL for any reason but
certificateHold (an entry with no reason is unspecified, which is permanent,
unless its list covers holds and only some reasons) or by an expired OCSP answer
that states a permanent reason is `GTLS_ERR_CERT_REVOKED` in both modes and in
both roles, and its outcome has `stale` set, so that a caller can tell an old
list from a current one. Under soft fail the certificate would otherwise be
accepted, unchecked, from the moment the list that revokes it went out of
date. A hold may have been lifted since, and an OCSP answer without a reason,
or for unspecified, may hide one, so those leave the certificate unchecked. The
end of the certificate that signed the evidence, a delegated responder's or a
separate CRL issuer's, is treated as the end of the evidence, but only for what a
check accepted before it, or the application loaded into the store itself:
whoever holds the key of an expired signer can date an answer back, so one that
comes by staple, by fetch or through `gtls_conn_revocation_keep` after that end
revokes nothing, and the certificate is then judged on the rest. (A CRL issuer on
the path was in force when the path was validated, so its certificate can only
end while the handshake waits for a fetch; one from `revocation_crl_issuers` may
have ended long before.) A stale staple is
unsatisfactory whatever it says; one that states a permanent revocation is
reported as that, the more severe of the two, with `bad_staple` set beside it.
No good answer takes it back, however late: a certificate revoked for good stays
on every CRL until it has expired (RFC 5280 3.3), and no responder may call it
good (RFC 6960 2.2), so the answer that does is wrong, forged, or another
authority's. Only the issuer's current CRL counts, though: a newer complete one of
the same scope and key, verified and in force, takes the place of an older one.
A delta CRL held
without its complete list revokes by the same rule, permanent reasons only,
fresh or expired, since RFC 5280 6.3.3 looks for the certificate on the delta
first; its outcome has `delta_only` set, and it never makes a certificate
good. The status store takes no stale response to send, whatever it says.

*What to refresh.* The handshake is refused at once, with fetching on or off: it
does not wait to ask whether an old revocation still holds, and the peer gets
the alert it would get for a current one. But the caller has to learn that its
evidence needs replacing, and where from, or it would refuse that peer for as
long as the old list stayed in its store. `gtls_conn_revocation_refresh` says so
on the failed connection: the wants `gtls_conn_revocation_wanted` would list, for
every certificate revoked by stale evidence or a lone delta and for those left
unchecked beside it. It lists none when any certificate is revoked by evidence
in force, since no fetch changes that refusal. The caller hands what it gets to
`gtls_conn_revocation_keep`, and the next handshake reads it from the store.
That call runs the check over this peer's path with the answer as fetched
evidence (`gcert_revstore_add_fetched`), bound to the want's nonce, and stores
only what passes: CRLs and OCSP responses come over plain HTTP, and one added to
the store as it came would be the word of whoever is on the way. The store reads
nothing unverified as a revocation or as a good answer either, but such entries
cost verifications and room.

It is a call of its own, and not
`gtls_conn_revocation_wanted` with other contents, because a nonzero count there
means that the handshake waits and `gtls_conn_revocation_resume` goes on, and a
caller's fetch loop rests on that. The wants point into the peer's chain, which
a failed connection keeps until it is freed.

**Must-staple** (RFC 7633). When the leaf's TLS feature extension lists
`status_request`, the handshake needs a satisfactory staple for the leaf, in
every mode, as section 4.3.3 requires of a client, and a good answer in the
store does not stand in for it: section 4.2.3.1 lets a client accept
"through other means", and this library does
not take that allowance, because a must-staple certificate is its operator
asking that a missing staple be treated as an attack. The staple must be
usable on its own. The path check combines it with the store's answers and
reports the deciding one, and, whichever source decided (the store's answer
when it expires later, or a locally trusted responder's), it also reports
what the leaf's staple says on its own (`GCERT_RevocationOutcome::staple_status`),
read with all the evidence the check holds, so a delegated responder's
status from the store counts for the staple. Must-staple is decided from
that alone: a usable staple satisfies it; one that is absent or
unsatisfactory refuses the handshake as `GTLS_ERR_CERT_STATUS` and
`bad_certificate_status_response`. A staple that waits on its delegated
responder's own status is not unsatisfactory (a fetch could repair it) and
does not satisfy must-staple either, and one that `max_revocation_checks`
cut short was never judged; neither was found bad, so the handshake is
refused as `GTLS_ERR_CERT_UNCHECKED` and `certificate_unknown` instead, in
every mode, and the leaf's outcome gives the reason:
`GCERT_REVOCATION_LIMIT` for the budget, and for one waiting, the status it
waits on as the path check reports it in `staple_reason`
(`GCERT_REVOCATION_RESPONDER_UNCHECKED` or
`GCERT_REVOCATION_SIGNER_UNCHECKED`), even when another source vouched for
the leaf. An intermediate's TLS feature extension constrains the path
(`certificate` applies section 4.2.2 at every link) and asks no staple for
the intermediate itself, since the RFC defines no such requirement.

**A staple that answers for its own key is no staple.** A leaf may carry
id-kp-OCSPSigning beside its own purpose, and staple a good answer about
itself that it signed. `certificate` counts such an answer as none
(`GCERT_REVOCATION_OWN_KEY`, staple status `GCERT_STAPLE_NONE`), so it is not
an unsatisfactory staple: the other evidence decides the leaf, fetching
included, and a must-staple leaf is refused as one without a staple. A revoked
answer so signed still refuses. The outcome's `stapled` stays 1, since a
response did arrive.

**The report.** `gtls_conn_revocation` gives, once the handshake has
completed, an outcome for each certificate of the path in the order of
`GTLS_PeerChain::path` and then the anchor: its status (good, revoked,
unchecked, bad staple, not checked), the reason when unusable, the source of
the deciding evidence, the revocation time, reason code and invalidity date,
when the evidence stops being fresh and whether a revocation rests on evidence
that had (`stale`) or on a delta CRL alone (`delta_only`), whether a staple
came for it and why it was unsatisfactory. Then the summary (`GTLS_REVOCATION_CHECKED`;
`GTLS_REVOCATION_PARTLY` when something in scope was left unchecked;
`GTLS_REVOCATION_BAD_STAPLE` when any staple was unsatisfactory, which
refused the handshake, never `CHECKED` even beside a good answer from the
store; `GTLS_REVOCATION_RESUMED`; or `GTLS_REVOCATION_NOT_RUN`), the result
the check decided, whether must-staple applied, and the verifications it
spent. Before the handshake completes the accessor reports
`GTLS_REVOCATION_NOT_RUN`, even once the check has run (at the
ServerHelloDone under TLS 1.2, after the server's Finished under TLS 1.3).
`GTLS_PeerChain::revocation` points at the connection's own report, valid
until `gtls_conn_free`, so `peer_policy` sees it in between and can refuse
an unchecked leaf, narrowing soft to hard for one peer;
that refusal is `GTLS_ERR_POLICY` and `access_denied`, as any other. On a
failed connection the report says what the check found, for diagnosis.

**A server's check of its client.** A server with a `client_auth` mode takes
the same settings (`revocation_mode`, `revocation_scope`, `revocation_policy`,
`revocation_store`, `revocation_responders`, `revocation_crl_issuers`) and runs the same check on the
client's validated path, in both versions and both interfaces, once the client
has proven possession of its key: after its CertificateVerify and its Finished
have verified, and before `peer_policy`, which sees the report through
`GTLS_PeerChain::revocation`. Every CertificateRequest under TLS 1.3, the
handshake's and those after it, carries an empty `status_request`, so the
client may staple entry by entry (RFC 8446 section 4.4.2.1); TLS 1.2 gives a
client no way to staple, so there the evidence is the store's. A staple a
request did not ask for is `unsupported_extension`, as any entry extension
that answers nothing. The verdicts differ from a client's in two places: an
unsatisfactory staple is `bad_certificate`, because RFC 8446 section 6.2
defines `bad_certificate_status_response` as an alert clients send; and a
client leaf's must-staple is reported (`GTLS_RevocationReport::must_staple`)
and not enforced, because RFC 7633 asks it of a client checking a server.

| What the check found | Result | Alert |
| --- | --- | --- |
| a certificate in scope revoked, in either mode | `GTLS_ERR_CERT_REVOKED` | `certificate_revoked` (44) |
| an unsatisfactory client staple, in either mode | `GTLS_ERR_CERT_STATUS` | `bad_certificate` (42) |
| a certificate in scope that evidence left unread says is revoked, in either mode | `GTLS_ERR_CERT_UNCHECKED` | `certificate_unknown` (46) |
| no usable evidence for a certificate in scope, under `GTLS_REVOCATION_HARD` | `GTLS_ERR_CERT_UNCHECKED` | `certificate_unknown` (46) |
| the same under `GTLS_REVOCATION_SOFT`, or every certificate decided good | go on, to `peer_policy` | |

Under `GTLS_CLIENT_AUTH_REQUEST` a refusal is still a refusal: a chain that
was sent and fails its check is never taken for no chain, as with every
other check of a client's chain. A server context that sets a revocation
setting without asking for client certificates is `GTLS_ERR_INVALID`, as
every setting only client authentication reads; one with
`post_handshake_auth` asks after the handshake, and takes them for the chain
sent then (below, under "After the handshake").

**Fetching.** `revocation_fetch` (`GTLS_REVOCATION_FETCH_OFF` by default)
lets the handshake wait while the caller fetches what the check could not
find locally. It is valid for a client, and for a server that asks for
client certificates in the handshake or, with `post_handshake_auth`, after
it (a server context with both is accepted, and the wants of a
post-handshake request arrive the same way, below under "After the
handshake"); a server context with neither is `GTLS_ERR_INVALID`, as every
setting only client authentication reads. A value past
`GTLS_REVOCATION_FETCH_NONCE` is `GTLS_ERR_INVALID`.

*Where it suspends.* The check runs where it always runs: after the peer
has proven possession of its key, and before `peer_policy`. When the local
evidence leaves a certificate in scope undecided (unchecked under either
mode, or a must-staple leaf whose staple waits on its delegated responder's
status, even when the store vouches for the leaf), the path check names
something to fetch, fetching is on, and `max_revocation_checks` is neither
spent nor cut any certificate short, the handshake suspends instead of
deciding. A revocation or an unsatisfactory staple the local evidence
already shows refuses at once. No fetched answer could undo either, but for a
revocation on stale evidence, which stands until that evidence has been
replaced (above, under "What to refresh"). So does a revocation the budget left
unread, and a must-staple leaf with no staple at all.

*A second suspension, for CRLs.* A want offers its OCSP URL first, and a
caller takes the first thing that answers, so what an OCSP responder says
decides whether its CRL was ever fetched. A response the check cannot use (a
signature that does not verify, a responder whose own status is unknown, an
`unknown` status, another nonce, a responder answering for its own key)
would then end with the certificate unchecked: refused under hard fail, and
accepted under soft, though its CRL might revoke it. So when the rerun leaves
unchecked a certificate that an OCSP response was fetched for, and the
certificate names a CRL, the handshake suspends once more, for those
certificates' CRL URLs alone (no request, and no OCSP answer taken). The
second rerun reads the answers of both suspensions, and decides. There is no
third suspension, and nothing else a rerun would want fetched is asked for,
a responder's own status included: it is left unchecked. A caller therefore
looks at the wants after every resume and goes on while there are any.

*While suspended.* `gtls_conn_revocation_wanted` lists the wants, one for
each certificate (depth 0), or delegated OCSP responder or CRL issuer
(depth 1) whose status is wanted, never the anchor's: at most three for
each certificate, its own and two signers' (the one behind the answer the
check reported, and the one behind a pending staple, which is named
whatever decided the certificate):

- `position` in `GTLS_PeerChain::path`, `depth`, the certificate, and its
  issuer: at depth 0 the next certificate of the path. At depth 1, for a
  delegated responder, the next certificate above `position`, which issued
  it; for a CRL issuer on the path, which can sit above or
  below the certificate it speaks for, the path certificate next above that
  issuer. For a CRL issuer off the path (`revocation_crl_issuers`) it is the
  certificate that issued it, which the check has found among the path's
  certificates and those: the one of that name or, when several have the name (a
  CA with two keys, a renewed certificate), the one whose key signed it, one in
  force before one that is not. The library compares certificates by their bytes, so a
  self-issued signer is never named as its own issuer.
- At depth 0 the DER OCSP request (RFC 6960 section 4.1). It carries a
  nonce of `GCERT_OCSP_NONCE_LEN` bytes (RFC 8954) under
  `GTLS_REVOCATION_FETCH_NONCE`, under `require_nonce`, and when a locally
  trusted responder may answer for the certificate's issuer; otherwise
  none, as RFC 5019 section 2.1 prefers. Depth 1 takes a CRL only.
- The URLs the certificate names, OCSP first (authority information
  access), then CRL distribution points and delta CRLs, each marked
  `fetchable` only when its scheme is `http:` (case aside). RFC 5280 sections
  4.2.1.13 and 4.2.2.1 name HTTP and LDAP here; an `https:` URL would need a
  TLS connection whose server's status is the kind of thing being fetched,
  and an `ldap:` one is out of this contract. Every URL is reported as
  written, so a caller can see why nothing was fetchable.
- The bounds: `max_ocsp_bytes` is `GTLS_Limits::max_status_response_bytes`
  at depth 0 (0 at depth 1); `max_crl_bytes` is the `max_crl_bytes` of
  `revocation_limits` (certificate's `GCERT_Limits`, which the check is
  also given) when set, else `GCERT_CRL_BYTES_DEFAULT`.

While suspended, nothing goes out and nothing is read. Every feed, on the
record stream and on the message interface, returns `GTLS_OK` and holds its
bytes unread, in order, and so does whatever followed the suspending
message in the feed that carried it: a server's NewSessionTicket or
application data right behind its Finished, or a client's data behind its
own, is ordinary, and is held with the rest. What is held is bounded by
`max_handshake_total` and `max_app_buffer` together, what the handshake and
the application buffer would have held had it been read: each record is
counted by its payload and each message feed by its bytes, the framing
not, and each at least five bytes (so a flood of empty records is bounded
too). Past it the feed fails the connection with `GTLS_ERR_LIMIT` and
`internal_error`, the alert of this end's own buffers (`max_output_bytes`),
since the peer did nothing wrong. A client sends neither its Finished (TLS 1.3) nor its
second flight (TLS 1.2); a server sends no NewSessionTicket under TLS 1.3,
and under TLS 1.2 neither its ticket nor its ChangeCipherSpec and Finished:
a ticket carries the client's identity, so none is issued before that
identity's verdict. `gtls_conn_close` is `GTLS_ERR_INVALID`,
`gtls_conn_stream_eof` fails the connection as truncated, and
`gtls_conn_free` releases everything, the kept result and the answers
included. `gtls_conn_revocation` still says `GTLS_REVOCATION_NOT_RUN`.

*Answering.* `gtls_conn_revocation_answer` hands in one DER answer for a
want (`GCERT_EVIDENCE_OCSP`, depth 0 only, or `GCERT_EVIDENCE_CRL`), copied;
over the want's bound, or past what `GTLS_Limits::max_revocation_answer_bytes`
(64 MiB by default) leaves of all the connection's answers together, it is
`GTLS_ERR_LIMIT` and the want is marked unavailable, nothing of it kept.
Each answer's bound alone would not do: a path can name three wants for
each certificate, and a server's client chooses its chain. An answer that cannot be copied is
`GTLS_ERR_OOM` and leaves the want open and the connection suspended.
`gtls_conn_revocation_unavailable` says nothing could be had. Each want is
closed once. `gtls_conn_revocation_resume` is `GTLS_ERR_INVALID` while any
want is open; otherwise it reruns the check at the time it is given, with
the fetched answers beside the staples and the store, spending what the
earlier runs left of `max_revocation_checks`, and suspends again only when
some is left. A fetched answer is evidence
like any other: judged by its signature, its times, its nonce (a fetched
OCSP answer that echoes another nonce is unusable, and with
`require_nonce` so is one that echoes none) and its issuer, never taken on
the caller's word. The usable ones go into `revocation_store`, so the next
handshake finds them there and does not suspend. The verdict is then the
tables' above: an unavailable want is a certificate without evidence,
refused under hard as `certificate_unknown` (46) and reported unchecked
under soft. Accepted, the handshake goes on from where it stopped, and the
held bytes are processed in order as if they had arrived then, all of
them: over the record stream the application data among them may fill the
application buffer past `max_app_buffer` (what was held is bounded
already), and no new bytes are taken until the caller has read below it
again. A close_notify that was held is read then, so `gtls_conn_stream_eof`
after the resume finds the closure. Should the rerun or the policy refuse
a server's client, the client's authentication is refused as it is when
the check refuses without suspending.
The report gives each certificate's `fetched` and `fetched_signer` (none,
answered, unavailable; after a second suspension, of the later want), and
`checks` counts all the runs. `not_stored` counts
the answers that passed and that the store had no room for: they decided this
handshake, and the next will not have them.

*The adapter contract.* What fetches is the caller's, or a separate
adapter's; this library does no I/O, never blocks and keeps no timer. The
peer sees the fetch as handshake latency, so a total fetch time well below
the handshake timeouts peers commonly use (seconds, not tens of seconds)
is advised. Under QUIC, which drives the message interface, the transport
goes on acknowledging and keeping its own timers meanwhile. An adapter that
fetches for these wants:

- walks a want's URLs in order and passes over every one not `fetchable`;
- sends an OCSP request by GET to the URL `gcert_ocsp_request_url` builds
  when that URL is 255 bytes or fewer (RFC 5019 section 5), and otherwise
  by POST of the DER request with `Content-Type: application/ocsp-request`
  (RFC 6960 appendix A.1);
- fetches a CRL by GET;
- uses plain HTTP only, and follows no redirect to another scheme;
- reads no more of a body than the want's bound, and gives up on a URL
  whose body is longer;
- turns a timeout, a refused connection, a status other than 200, or a
  body over the bound into the next URL, and the last of them into
  `gtls_conn_revocation_unavailable`;
- hands in what it got without judging it: the check judges every answer,
  so an adapter never marks anything good, and an answer it should not
  have trusted is refused here rather than believed.

The test fetcher, `tests/fetcher.h`, shows the parts of that contract that
need no network: the order of the URLs, the skips, the choice of GET or
POST, the body bound, a failure moving on to the next URL, and handing in
without judging. It has no HTTP, so status codes and redirects are not
shown there; it logs each GET, POST, skip, failure and over-bound body.

**After the handshake.** A chain a client sends in answer to a
post-handshake CertificateRequest (TLS 1.3, the record stream) is checked as
the handshake's is, with the same settings, staples and evidence: once its
CertificateVerify and Finished have verified, and before `peer_policy`, the
identity being reported, or the tickets that carry it. The verdicts and
alerts are the table's above. A client of this library staples its own
identity from its `status_store` when the request asks, as in the
handshake. With `revocation_fetch` the check may wait for the caller's
fetch, through the same wants, answers and resume; but the connection is
connected, so nothing is held. Records are read and processed as they
come, application data flows both ways, a KeyUpdate is answered, the
connection may be closed, and a second request is refused as while any
request is outstanding (one request at a time is the rule already).
`gtls_conn_client_auth` reports `GTLS_CLIENT_AUTH_PENDING`, and the chain,
its report and the identity stay what they were before the request until
the resume's verdict; a refusal then fails the connection as it would have
at once. Holding the connection still instead, as a handshake does, would
stall the application on a fetch the peer did not cause and gain nothing:
the answer is already whole, and nothing that follows it depends on the
verdict but the identity, which is withheld.

**Across resumption.** A resumed handshake has no chain, so what the full
handshake's check found is sealed for it, by a client into its session and
by a server into a ticket that carries its client's identity (both
versions). A post-handshake authentication's check is sealed the same way
into the tickets issued after it.

- *The bound.* The earliest `expires` of the outcomes of the certificates
  in scope: when the evidence that found each good stops being usable,
  which is a nextUpdate plus the policy's clock skew, or, for evidence
  with no nextUpdate, its thisUpdate plus the policy's `max_age` (seven
  days by default). A certificate left unchecked under soft fail bounds
  it at the check's time plus `revocation_recheck`. The check's time is the handshake's, or the
  resume's after a fetch, or the post-handshake authentication's own.
  `revocation_recheck` is 3600 seconds by default (0 means the default)
  and at most the seven days a ticket may live. A server also holds it to
  its `ticket_lifetime`, beyond which nothing it seals resumes anyway; the
  fingerprint covers the value configured, so a changed ticket lifetime
  passes nothing over. A resumption up to the bound, the bound itself
  included, resumes; past it the session is passed over.
- *The identifiers.* The `GCERT_RevocationId` (issuer name digest, issuer
  key digests, serial; 105 octets, octets only) of every certificate of
  the path but the anchor, intermediates included under
  `GTLS_REVOCATION_SCOPE_LEAF` too. A resumption within the bound looks each
  up in the context's `revocation_store` (`gcert_revstore_may_be_revoked`,
  which counts evidence the store took after the session was made, whether
  or not any check has verified it yet, and of evidence that has expired only
  a permanent revocation, as the check does), and a hit passes the session over:
  the full handshake that follows judges the evidence, and refuses a revoked
  path with `certificate_revoked`. Looking up intermediates the full
  handshake would not check costs a full handshake at worst, never a wrong
  verdict. A path certificate `gcert_revocation_id` cannot identify (a
  serial past 20 octets, which `certificate` refuses before this; an
  issuer name that is not well formed) leaves the connection nothing
  resumable: no ticket, no session, and `gtls_conn_ticket_withheld` says
  so.
- *The configuration.* A fingerprint of the revocation settings: the
  mode, the scope, fetching, the recheck interval as configured, every
  policy field, the certificate limits, the check budget, the largest
  staple and the most fetched answers taken
  (`max_status_response_bytes`, `max_revocation_answer_bytes`), and the
  local responders by their certificates. It is all zero for a context
  that sets none of them. A server's identity digest covers it, and a
  client's session carries it; a session made under one configuration is
  passed over under any other, soft under hard in particular.

A context that sets no revocation setting still judges the staples it
receives. When that check decided a certificate from one, the bound and the
identifiers are sealed as above, and the session is held to them. When it
decided nothing, none of this is sealed (states 4 and 5, below; a session's
fingerprint all zero), and the session resumes as one made before revocation
was sealed. A context that sets any setting resumes only what was sealed under
the same settings. Every refusal is quiet: the client offers nothing
(`gtls_conn_set_session` returns `GTLS_OK`), the server does not accept the
ticket, and the handshake is a full one. A client also offers no session past
the earliest notAfter of the server's path (the notAfter is inside), with a
check or without, since the full handshake would refuse it. The identifiers
count against `max_ticket_bytes`, and a ticket they do not fit is withheld
whole, never issued without them. On a TLS 1.2 abbreviated handshake nothing
is stapled: the server neither echoes `status_request` nor sends a
CertificateStatus, and a client refuses one there as `unexpected_message`,
since there is no Certificate for it to follow.

**NIST SP 800-52 Rev. 2, clause by clause.**

| Clause | What it asks | Here |
| --- | --- | --- |
| 3.2.2, 4.2.2 | obtain revocation status for the peer's certificate | met in both roles: a client checks the server's path; a server that asks for client certificates checks the client's path the same way, the chain sent in the handshake and the one sent after it alike. With `revocation_fetch` a status the staples and the store do not decide is obtained from the certificate's own OCSP responder or CRL distribution point, through the caller (above, under "Fetching"), so these clauses are met without the caller loading every answer ahead of time. A resumed handshake rests on a status obtained in the full one, and only until that status's evidence expires (or `revocation_recheck` after a soft-fail check) and while the store shows no revocation of it (above, under "Across resumption"); a context with no revocation setting holds a resumption to a staple's expiry the same way, and with no staple decided nothing to hold it to |
| 3.5.1, 4.5.1 | path validation checks every certificate of the path for revocation | `GTLS_REVOCATION_SCOPE_PATH`, the default, checks every certificate but the anchor; `GTLS_REVOCATION_SCOPE_LEAF` checks the leaf alone and does **not** meet these clauses |
| 3.4.1.5 | a server supports `status_request` (OCSP stapling) | a server with a `status_store` staples each fresh response it holds, under TLS 1.2 the leaf's in a CertificateStatus and under TLS 1.3 every certificate's on its own entry (see OCSP stapling, below); without a store it staples nothing and says so in `gtls_conn_staple_report` |
| 4.4.1.5 | a client offers `status_request` and uses the staples | every ClientHello offers it and the staples are checked; a server's TLS 1.3 CertificateRequest asks the client for its own |
| Table 3-1 | the TLS feature `status_request` (must-staple) in a server certificate | enforced for the server's leaf, in every mode |
| 3.4.2.5 | a TLS 1.2 server whose implementation has `status_request_v2` (RFC 6961) should support it (a "should") | **a departure, by decision** (below): not built. A TLS 1.2 client that offers `status_request_v2` alone gets no staple; one that also offers `status_request` gets the leaf's |
| 4.4.2.5 | a TLS 1.2 client whose implementation has `status_request_v2` should offer it (a "should") | **a departure, by decision** (below): never offered. The status of a TLS 1.2 server's intermediates comes from the evidence store and fetching |

What a client does when a certificate's status cannot be determined is
`revocation_mode`'s: soft by default, so that a context that sets nothing
keeps connecting; a deployment that follows the guideline strictly sets
`GTLS_REVOCATION_HARD` with `revocation_fetch` and a store, or refuses an
unchecked leaf in its `peer_policy`.

**Not here.** The I/O of fetching: the caller's, or an adapter's, under the
contract above, and the status store a server staples from is filled the
same way. A chain sent after the handshake is checked (above, under "After
the handshake"), and a resumed session's check is bounded (above, under
"Across resumption").

**`status_request_v2` (RFC 6961), left out by decision.** It is the one
part of NIST SP 800-52 Rev. 2's stapling guidance not met, and that is a
"should" for TLS 1.2 only (sections 3.4.2.5 and 4.4.2.5). The reasons:
RFC 8446 deprecates it and forbids a TLS 1.3 server to act on it (section
4.4.2.1); none of the pinned oracles speaks it, so a code path built for it
could not be seen to fail against another implementation; and what it is
for, the status of intermediates, is covered by TLS 1.3's staple on each
entry and, under TLS 1.2, by the evidence store and fetching. A client of
this library never offers it and a server passes it over in a ClientHello
(its flight is byte-identical with and without it), so no handshake fails
for its absence; a TLS 1.2 client that offers it and not `status_request`
gets no staple, as one that offers neither. What remains: a TLS 1.2 client with no evidence store and
no fetching gets no status for an intermediate, which soft mode reports as
unchecked (the caller can refuse it in `peer_policy`) and hard mode
refuses; and a TLS 1.2 server staples its leaf only, as most servers do.

That neither pinned oracle speaks it is measured:
`tools/oracle/probe-status-request-v2.py` runs OpenSSL 3.5.7 and GnuTLS
3.8.9, in the images the interop gates use, against a socket of its own.
Asked for stapling (`s_client -status`, `gnutls-cli --ocsp`), each client's
ClientHello carries `status_request` and not `status_request_v2`. Each
server, holding a staple for its leaf, is sent three TLS 1.2 ClientHellos:
offered `status_request` alone, it acknowledges it and sends a
CertificateStatus (the control); offered `status_request_v2` alone, its
ServerHello acknowledges nothing and no CertificateStatus follows; offered
both, it answers `status_request` only. The script exits 1 if a control
fails or either peer sends or acknowledges extension 17.

## OCSP stapling

This end staples OCSP responses (RFC 6960) for its own certificates from a
`GTLS_StatusStore` (`status.h`) that `GTLS_ContextConfig::status_store`
points at. The caller fetches the responses; the store checks and holds
them; a handshake only compares times.

**The store.** It is separate from the context, which is immutable once
built, so that replacing a response needs no new context, and it may be
shared by contexts. It holds one response per certificate, keyed by the
SHA-256 of the certificate's DER, at most `GTLS_STATUS_STORE_ENTRIES_MAX`
(4096) certificates; a new certificate past that is `GTLS_ERR_LIMIT`, and
replacing one already held is not. `gtls_status_store_set` takes the
certificate, its issuer and the response, and refuses a response larger
than `GTLS_Limits::max_status_response_bytes` (`GTLS_ERR_LIMIT`). It runs
`certificate`'s `gcert_ocsp_check` as a peer would, under the policy given
(the clock skew, the age limit for an answer without nextUpdate,
`require_next_update`, and locally trusted responders; `soft_fail` and
`require_nonce` do not apply to a response kept to be sent). A response
that is not usable (from the wrong issuer, a signature that does not
verify, about another certificate, unknown, stale, not yet valid, or not an
OCSPResponse) is `GTLS_ERR_MISMATCH`, its reason reported, and what the
store held for the certificate stays. A good one, and a revoked one,
replaces the entry: a revoked response is kept and sent, because
withholding it would let a peer that accepts a missing status connect to a
revoked certificate. Two usable responses are refused all the same
(`GTLS_ERR_MISMATCH`, the held one kept), so that a set never puts in the
place of a response one that cannot be sent or says less: one whose
window below is empty or already over at the set's time (reason
`GCERT_REVOCATION_STALE` beside its status), and one whose thisUpdate is
earlier than the held one's (`older`). A response the parser refuses for
its size is `GTLS_ERR_LIMIT`, not a verdict on it.

**When a response is sent.** From its thisUpdate less the skew, and
strictly before its nextUpdate less the skew; without a nextUpdate, before
its thisUpdate plus the age limit, less the skew. Stopping a skew before
where a peer stops accepting it means a peer whose clock runs up to a skew
ahead is never sent a response it must refuse as stale. The set report,
and `gtls_status_store_get_report` later, give both times and a refresh
time, the middle of that window (so inside it however short the validity
is against the skew), and say whether the response is fresh and whether
it is due, so that a scheduler fetches the next one in between.

**Concurrency.** The store is safe to use from any number of threads at
once, with `cutil`'s mutex and atomics. An entry is immutable once
published and reference-counted: a handshake takes a reference under the
lock when it chooses a staple and drops it once its message is built, so a
replacement or a removal meanwhile never frees what is being sent; the last
reference wipes and frees it. A thread test runs handshakes while other
threads replace, remove and read the server's response.

**A server** staples for the identity it chose when the ClientHello's
`status_request` is of type ocsp (another type is treated as no request; a
malformed one is `decode_error`):

- Under TLS 1.2, the leaf's response alone, in a CertificateStatus right
  after the Certificate; the ServerHello echoes an empty `status_request`
  only when that message will follow (RFC 6066 section 8), so a client
  never waits for one that is not coming.
- Under TLS 1.3, each certificate of the chain carries its own response on
  its own CertificateEntry (RFC 8446 section 4.4.2.1).
- A resumed handshake sends no certificate, so no staple, and under TLS 1.2
  no echo.

**A client** staples its own identity's certificates the same way, under
TLS 1.3 only, when the server's handshake CertificateRequest carried
`status_request`. TLS 1.2 has no way for a client to staple, and an answer
to a request after the handshake carries none.

**What was sent.** `gtls_conn_staple_report` gives, for each certificate
this end sent, whether its response was sent or why not: none held, no
store, not asked for, stale, not yet valid, under TLS 1.2 an intermediate
(only the leaf's can be sent), or one that would not fit
`GTLS_Limits::max_output_bytes` beside the flight (or, under TLS 1.3, the
65527 bytes a CertificateEntry's extensions leave for it). The handshake
goes on in every case.

**Must-staple.** When the identity's leaf lists `status_request` in its TLS
feature extension (RFC 7633), the peer asked, and no fresh response for
the leaf went with it, the handshake still completes: refusing to serve
would leave the operator to learn of the outage from its peers. It is
reported (`GTLS_StapleReport::must_staple_missed`) and the store counts it
(`GTLS_StatusSetReport::must_staple_missed`, `GTLS_StatusStoreStats`), as
RFC 7633 section 4.3.2 asks. A peer that did not ask is not counted, since
nothing would have been sent; without a store it is reported and there is
nothing to count in.

## The record layer

This section is TLS 1.3's record layer. A TLS 1.2 connection uses the same
stream interface, framing and output buffer, the same `close_notify` and
truncation rules, and the same counter and `max_records_per_key`. Its
protection differs (an explicit GCM nonce, no inner content type or padding,
ChangeCipherSpec as a record of its own, the size bounds of RFC 5246) and is
described in [TLS 1.2 record protection](#tls-12-record-protection). Its
departures on the stream are under "After the handshake" in
[The TLS 1.2 client](#the-tls-12-client): no KeyUpdate (a key at its limit
closes the connection), and alert levels that count.

One record is a five-byte header (type, a legacy version, length) and a body.
Before keys exist (the first flight) the body is the message; from the first
key on, it is the AEAD sealing of `content || inner type || padding` with the
header as additional data, and the outer type says application data
(RFC 8446 section 5.2).

- **The nonce is not the caller's.** It is the static IV xor the 64-bit
  sequence number, built inside `gtls_record_seal` and `gtls_record_open` from
  a counter only they advance. A counter at its limit refuses the record. A
  failed open does not move the counter, so a forged record cannot desynchronise
  the stream.
- **Size**: content at most 2^14, ciphertext at most 2^14 + 256, refused at the
  header with `record_overflow` before the body is read; and under TLS 1.3 the
  content, its type and its padding at most 2^14 + 1 together (RFC 8446
  section 5.4), so padding does not stretch a record, refused with
  `record_overflow` once the record has authenticated, before its bytes
  are looked at (one too long is `record_overflow` even when it is all
  zeros and so has no content type). A handshake message
  may be split across records, but under TLS 1.3 nothing else may come
  between its pieces (no dummy change_cipher_spec, no alert, no application
  data: `unexpected_message`) and it may not span a key change; a KeyUpdate
  must be the last message of its record (RFC 8446 section 5.1). This end
  splits what it sends the same way, at every epoch: a handshake message
  longer than 2^14 bytes goes in as many records as it needs, one after
  another, a post-handshake CertificateRequest with a long CA list or an
  answer with a long chain as much as the handshake's own. TLS 1.2
  lets record types interleave (RFC 5246 section 6.2.1), so there an alert,
  and once connected application data, may come between the pieces of a
  handshake message (a renegotiating ClientHello, or a HelloRequest), which
  is answered once it is whole; a ChangeCipherSpec may not, since it is read
  only where it is due.
- **Padding** is never sent. It is accepted up to `max_record_padding` and a
  record that is nothing but padding has no content type: `unexpected_message`.
- **Keys follow the handshake.** The read keys are for the epoch the handshake
  is waiting for; the write keys change when the first record of a later epoch
  is made, so a record is always sealed under keys the peer has been told
  about. Before the Finished is sent an alert goes in the clear, with one
  exception: a TLS 1.3 client that has verified the server's Finished sends
  its alert under its handshake key (RFC 8446 appendix A.1 moves its send key
  there), after the compatibility ChangeCipherSpec in compatibility mode,
  even while its own flight is still queued, whatever refused the handshake
  there (a record, the revocation check, at once or once a fetch resumes it,
  or the peer policy). With early data the server accepted, EndOfEarlyData
  goes first under the early key, which the server reads nothing else but
  application data under (section 4.5); with early data it rejected, the
  alert goes under the handshake key, which is what the server reads. Otherwise what the server read
  would depend on whether the record that failed came in the same read as
  the Finished. The alert path installs the key through the same helpers as
  the flush, in a form that does not fail the connection again. A receiver under keys accepts such a plaintext alert of two
  bytes until its own
  handshake is done, **as a fatal alert and nothing else**: it is
  `GTLS_ERR_ALERT` whatever its description (`close_notify` included), never a
  clean close and never ignored, because nobody authenticated it. Once the
  handshake is done a plaintext alert is `unexpected_message`.
- **KeyUpdate** (section 4.6.3) is sent on request and answered when it asks
  to be, once. Its message is sealed under the old key and every record after
  it under the new one; the sequence number starts again. A key that has
  protected `max_records_per_key` records (default 2^24, under the AES-GCM
  limit of section 5.5) is replaced by the sending side by itself, one record
  before the counter would run out; a limit under 2 is `GTLS_ERR_LIMIT`
  for a write (handshake records are not counted against it). A request is
  answered once however many arrive before the answer goes out, and not at all
  once this end has sent `close_notify`. An update this end queued of its own,
  asking for one in return, is not an answer (section 4.6.3 answers with
  `update_not_requested`), so a request read while it waits gets its own.
  "Before the answer goes out" means before the output is next taken
  (`gtls_conn_stream_output`), so how many answers a peer sees for a run of
  requests depends on how its records were batched into reads: one for
  requests read together, one each for requests read apart (section 4.6.3
  allows either). `max_key_updates` caps the updates that arrive in a row (a
  flood), not a connection's life. Application data with content ends the
  run; nothing else does, an empty record included, or empty records would
  launder a flood.
- **Empty application data** is allowed, and worth nothing to whoever reads
  it, so at most `max_empty_records` (default 32) arrive in a row. Application
  data with content ends the run; nothing else does (a KeyUpdate, an alert or
  any other record between them does not).
- **Closing.** `close_notify` ends this end's writing and is read as the end of
  the peer's. Everything after it is ignored. Any other alert is fatal
  whatever its level says (`user_canceled` excepted), and is
  `GTLS_ERR_ALERT` with `gtls_conn_peer_alert`. `user_canceled` is ignored at
  most `max_warning_alerts` times (default 4) in a connection. A stream that
  ends without `close_notify` is `GTLS_ERR_TRUNCATED`, which is not `GTLS_ERR_CLOSED`, and
  fails the connection without an alert (there is no one to tell).
- **Compatibility mode** (RFC 8446 appendix D.4): a client that asked for it
  sends the dummy change_cipher_spec before its first protected record, and a
  server sends it after its first message when the client's session id was not
  empty. One is accepted from the peer between its hello and its Finished, at
  most twice, and anywhere else it is `unexpected_message`.
- **A short write is not a protocol event.** Output is a buffer: take any
  amount, consume what the socket took. A write takes only as much as
  `max_output_bytes` leaves room for; the caller drains and writes the rest.
  Decrypted data waits in at most `max_app_buffer` bytes, and when it is full
  `gtls_conn_stream_feed` takes no more until it is read.
- A failed connection discards what it had not yet delivered: `gtls_conn_read`
  returns `GTLS_ERR_FAILED`.
- **Running out of memory is the result of the call it happened in.** When
  the allocator returns NULL, the connection fails with `GTLS_ERR_OOM`, its
  secrets are wiped, and the call that was allocating returns
  `GTLS_ERR_OOM`; a later feed, read, write or close returns
  `GTLS_ERR_FAILED`, and `gtls_conn_failure` says `GTLS_ERR_OOM`. That includes
  `gtls_conn_stream_output`, which turns what the handshake queued into
  records and so allocates as the output grows: it returns the failure
  (with whatever was written, an alert if there was room for one) rather
  than `GTLS_OK` and no bytes. A caller told `GTLS_OK` with nothing to send
  would wait for the peer, which waits for it, until a deadline of the
  caller's own. Once the connection has failed, `gtls_conn_stream_output`
  returns `GTLS_OK` again, so the alert it holds can be sent.
  `StreamCallSweep` fails each allocation of a handshake (TLS 1.3, TLS 1.3
  after a HelloRetryRequest, and TLS 1.2), data both ways and a close in
  turn, and checks every call as it returns: the one that met the failure
  returns `GTLS_ERR_OOM` and left its connection failed and wiped, no call
  fails a connection and returns `GTLS_OK`, and nothing leaks. The control
  `stream-output-flush-swallowed` discards the flush's result in
  `gtls_conn_stream_output` again, and the sweep fails.

## What is checked, and the result for each

| Cause | Result | Alert |
| --- | --- | --- |
| Downgrade sentinel in ServerHello.random (checked first) | `GTLS_ERR_DOWNGRADE` | `illegal_parameter` |
| No `supported_versions`, i.e. an older server | `GTLS_ERR_UNSUPPORTED` | `protocol_version` |
| Wrong legacy version, compression, session id echo, suite not offered, key share not in the group sent, bad point, wrong point format | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| A HelloRetryRequest for a group the first ClientHello sent a share for | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| A hybrid server share of the wrong length, or a ciphertext of the wrong length (see [Hybrid key exchange](#hybrid-key-exchange)) | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| A hybrid share whose decapsulation fails for another reason | `GTLS_ERR_INTERNAL` | `internal_error` |
| Extension not offered, in any message | `GTLS_ERR_PROTOCOL` | `unsupported_extension` |
| Message out of order or at the wrong epoch | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| Truncated, trailing bytes, bad length | `GTLS_ERR_CORRUPT` | `decode_error` |
| Any cap in `GTLS_Limits` on what the peer sent | `GTLS_ERR_LIMIT` | `decode_error` |
| `max_output_bytes`, a cap on what this side queues | `GTLS_ERR_LIMIT` | `internal_error` |
| An empty Certificate list (RFC 8446 section 4.4.2) | `GTLS_ERR_CERT_INVALID` | `decode_error` |
| leaf's extendedKeyUsage excludes serverAuth | `GTLS_ERR_CERT_PURPOSE` | `bad_certificate` |
| no path to an anchor | `GTLS_ERR_CERT_ISSUER` | `unknown_ca` |
| only fitting path expired / not yet valid | `GTLS_ERR_CERT_EXPIRED` / `_NOT_YET_VALID` | `certificate_expired` |
| a path exists and policy or a signature refused it | `GTLS_ERR_CERT_INVALID` | `bad_certificate` |
| certificate does not name the host | `GTLS_ERR_CERT_HOST` | `bad_certificate` |
| CertificateVerify does not verify (wrong transcript, wrong key) | `GTLS_ERR_SIGNATURE` | `decrypt_error` |
| Finished does not verify | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (server) no version in common: `supported_versions` naming none the server enables; without it, a legacy version below TLS 1.2, or any hello at a server without 1.2 | `GTLS_ERR_UNSUPPORTED` | `protocol_version` |
| (server) `pre_shared_key` not last, or a binder count that differs | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server) `pre_shared_key` or `early_data` that does not parse | `GTLS_ERR_CORRUPT` | `decode_error` |
| (server) a binder that does not verify, or is the wrong length for the PSK | `GTLS_ERR_MISMATCH` | `decrypt_error` |
| (client) a ServerHello that selects a PSK never offered, an index out of range, or a suite of another hash | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server) more identities, or a longer one, than the limits | `GTLS_ERR_LIMIT` | `decode_error` |
| (server) more early-data bytes skipped than the limit | `GTLS_ERR_LIMIT` | `unexpected_message` |
| (server) more early data accepted than the allowance, an empty record counting one | `GTLS_ERR_LIMIT` | `unexpected_message` |
| (server) a record that does not open while early data is accepted | `GTLS_ERR_MISMATCH` | `bad_record_mac` |
| (server) the Finished (or anything under the handshake key) where `EndOfEarlyData` is due; any other message type there; application data in the middle of a handshake message; `EndOfEarlyData` when early data was not accepted | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server) an `EndOfEarlyData` with a body | `GTLS_ERR_CORRUPT` | `decode_error` |
| (client) `early_data` where none is offered, after a retry, or after a ServerHello that took no PSK | `GTLS_ERR_PROTOCOL` | `unsupported_extension` |
| (client) `early_data` accepted with another suite or ALPN protocol than the ticket's | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server) required extension missing | `GTLS_ERR_PROTOCOL` | `missing_extension` |
| (server, either version, `strict_server_name`) a `server_name` that none of the identities' names serves | `GTLS_ERR_SERVER_NAME` | `unrecognized_name` |
| (server, either version, `strict_server_name`) a recognized `server_name` none of whose identities can serve a full handshake | `GTLS_ERR_NO_COMMON` | `handshake_failure` |
| (server, `require_server_name`) no `server_name`, or a `host_name` that is an IP literal | `GTLS_ERR_SERVER_NAME` | `missing_extension` under TLS 1.3; `handshake_failure` under TLS 1.2 |
| (server, either version, `require_server_name`) a `server_name` that names no host (no `host_name` entry, or only a dot) | `GTLS_ERR_SERVER_NAME` | `illegal_parameter` |
| (server) a second ClientHello whose `server_name` is not the first's, under every setting | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server) no suite, group or signature scheme in common | `GTLS_ERR_NO_COMMON` | `handshake_failure` |
| (server) both ALPN lists and no overlap | `GTLS_ERR_ALPN` | `no_application_protocol` |
| (server) a second ClientHello that changes more than allowed, or asks for a group not offered | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server) a hybrid client share of the wrong length, an encapsulation key that fails FIPS 203's modulus check, or an ECDH part its group refuses | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server) a second ClientHello that still needs a retry | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server) the client's Finished does not verify | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (server, TLS 1.2) no `extended_master_secret`, neither renegotiation signal, no `supported_groups`, or no `signature_algorithms` | `GTLS_ERR_UNSUPPORTED` | `handshake_failure` |
| (server, TLS 1.2) a `renegotiation_info` that is not empty | `GTLS_ERR_PROTOCOL` | `handshake_failure` |
| (server, TLS 1.2) compression without the null method, `ec_point_formats` without uncompressed, a second ClientHello (after a HelloRetryRequest) that settles on 1.2, a ClientKeyExchange point of the wrong length or form or one the curve refuses | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server, TLS 1.2) an `extended_master_secret` with a body, a ClientKeyExchange that does not parse, a Finished of another length than 12 | `GTLS_ERR_CORRUPT` | `decode_error` |
| (server, TLS 1.2) no group in common, or no suite that some candidate identity can serve with a scheme the client listed (never MD5, SHA-1 or SHA-224) and, for an ECDSA key, on a curve the client listed | `GTLS_ERR_NO_COMMON` | `handshake_failure` |
| (server, TLS 1.2, not asking) anything but a ClientKeyExchange after the flight (a Certificate included), a message where the ChangeCipherSpec is due, a ChangeCipherSpec anywhere else, a second one, or one whose body is not the single byte 1; anything after ClientKeyExchange in its record; a post-handshake message that is not a ClientHello | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server, TLS 1.2) the client's Finished does not verify | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (server, TLS 1.2) more ClientHellos after the handshake than `max_renegotiations` | `GTLS_ERR_LIMIT` | `unexpected_message` |
| (client, TLS 1.2) a ServerHello below TLS 1.2 | `GTLS_ERR_UNSUPPORTED` | `protocol_version` |
| (client, TLS 1.2) the TLS 1.1 sentinel in the server's random, or the TLS 1.2 one from a client that offered 1.3 | `GTLS_ERR_DOWNGRADE` | `illegal_parameter` |
| (client, TLS 1.2) a legacy version above 1.2, the HelloRetryRequest random without `supported_versions`, `supported_versions` naming 1.2, compression, a suite not offered (a 1.3 or CBC one included), the client's own session id echoed, `ec_point_formats` without uncompressed, an ALPN protocol not offered, an extension twice | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (client, TLS 1.2) early data was sent and the server chose 1.2 | `GTLS_ERR_PROTOCOL` | `protocol_version` |
| (client, TLS 1.2) a 1.3 extension in the ServerHello (`key_share`, `pre_shared_key`, `cookie` and the like), `session_ticket`, ALPN or `server_name` not offered, or `supported_versions` to a client that offered only 1.2 (RFC 8446 section 4.2: an answer to an extension never sent); and under 1.3, any of the 1.2-only extensions | `GTLS_ERR_PROTOCOL` | `unsupported_extension` |
| (client, TLS 1.2) no `extended_master_secret` or no `renegotiation_info` | `GTLS_ERR_UNSUPPORTED` | `handshake_failure` |
| (client, TLS 1.2) a `renegotiation_info` that is not empty | `GTLS_ERR_PROTOCOL` | `handshake_failure` |
| (client, TLS 1.2) `extended_master_secret` or `server_name` with a body, `ec_point_formats` that does not parse, a ServerHelloDone or HelloRequest with a body, a Finished of another length than 12 | `GTLS_ERR_CORRUPT` | `decode_error` |
| (client, TLS 1.2) a leaf whose key the suite cannot use (RSA for ECDHE_RSA; ECDSA or Ed25519 for ECDHE_ECDSA) | `GTLS_ERR_CERT_INVALID` | `unsupported_certificate` |
| (client, either version) with `sig_algs_cert` set, a signature on the path that maps to no listed scheme | `GTLS_ERR_CERT_INVALID` | `unsupported_certificate` |
| (client, TLS 1.2) a ServerKeyExchange that is not a named curve, a curve unknown or not offered, a point of the wrong length or form or one the curve refuses, a scheme not offered (never MD5 or SHA-1) or one the leaf's key cannot make, or an ECDSA leaf on a curve not offered | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (client, TLS 1.2) a ServerKeyExchange signature that does not verify over the two randoms and the parameters | `GTLS_ERR_SIGNATURE` | `decrypt_error` |
| (client, TLS 1.2) a CertificateRequest anywhere but just before ServerHelloDone, or a second one | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server, asking, either version) an empty Certificate under `GTLS_CLIENT_AUTH_REQUIRE` | `GTLS_ERR_CERT_REQUIRED` | `certificate_required` (TLS 1.3); `handshake_failure` (TLS 1.2, which has no `certificate_required`) |
| (server, asking, either version) the client's chain: expired or not yet valid, no path to the trust store, a signature on it that does not verify | as a server's chain in the rows above: `GTLS_ERR_CERT_EXPIRED` or `GTLS_ERR_CERT_NOT_YET_VALID`, `GTLS_ERR_CERT_ISSUER`, `GTLS_ERR_CERT_INVALID` | `certificate_expired`, `unknown_ca`, `bad_certificate` |
| (server, asking, either version) a leaf whose extendedKeyUsage excludes clientAuth, whose keyUsage lacks digitalSignature, or whose key can make no scheme of `sig_algs` as the version reads them | `GTLS_ERR_CERT_PURPOSE` | `unsupported_certificate` |
| (server, asking, either version) with `sig_algs_cert` set, a signature on the client's path that maps to no listed scheme | `GTLS_ERR_CERT_INVALID` | `unsupported_certificate` |
| (either role, either version) the policy callback refuses the peer's chain | `GTLS_ERR_POLICY` | `access_denied` |
| (server, TLS 1.3, asking) anything but a Certificate after its flight, or anything but a CertificateVerify after a chain | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server, TLS 1.3, asking) a Certificate whose request context is not empty | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (either role, TLS 1.3) a Certificate entry's `status_request` that is not one whole CertificateStatus of type `ocsp` with a non-empty response; one past `max_status_response_bytes`, or more stapled entries than `max_status_responses` | `GTLS_ERR_CORRUPT`; `GTLS_ERR_LIMIT` | `decode_error` |
| (either role, TLS 1.3) a Certificate entry with an extension a Certificate may not carry (any but `status_request` and `signed_certificate_timestamp` among those this library names), or one extension twice | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server, TLS 1.3, asking) a Certificate entry with an extension (the request carried none to answer), after the two parse-time rows above have passed it: a well-formed staple, `signed_certificate_timestamp`, or a type this library does not name | `GTLS_ERR_PROTOCOL` | `unsupported_extension` |
| (client, TLS 1.3) a CertificateRequest whose `status_request` has a body (RFC 8446 section 4.4.2.1: it is empty there) | `GTLS_ERR_CORRUPT` | `decode_error` |
| (client, TLS 1.3) a `status_request` in the ServerHello (offered, and not specified there) | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (client, TLS 1.3) a server's Certificate entry carrying `signed_certificate_timestamp` or a type this library does not name (neither offered); a well-formed staple is kept for the revocation check | `GTLS_ERR_PROTOCOL` | `unsupported_extension` |
| (client, TLS 1.2) a `status_request` acknowledgement with a body (RFC 6066 section 8: it is empty) | `GTLS_ERR_CORRUPT` | `decode_error` |
| (client, TLS 1.2) a CertificateStatus without an acknowledgement, a second one, or one anywhere but right after the Certificate (before it, or after the ServerKeyExchange) | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (client, either version) a certificate on the server's validated path shown revoked, by a staple or the store, in either mode | `GTLS_ERR_CERT_REVOKED` | `certificate_revoked` |
| (client, either version) an unsatisfactory staple (unparseable, a bad signature, about another certificate, stale and stating no permanent revocation, not yet valid, unknown), beside a good answer from the store too, in either mode; a must-staple leaf whose staple is absent or judged unusable, whatever the store says | `GTLS_ERR_CERT_STATUS` | `bad_certificate_status_response` |
| (client, either version, `GTLS_REVOCATION_HARD`) a certificate in scope with no usable evidence; (either mode) a must-staple leaf whose staple `max_revocation_checks` left unjudged or that waits on its delegated responder's status, or a certificate in scope that evidence it left unread says is revoked | `GTLS_ERR_CERT_UNCHECKED` | `certificate_unknown` |
| (client, either version) the revocation check could not be made (the allocator failed, a path past the check's own bounds) | `GTLS_ERR_OOM`; `GTLS_ERR_LIMIT`; `GTLS_ERR_INTERNAL` | `internal_error` |
| (server, TLS 1.3, asking) a CertificateVerify under a scheme its `sig_algs` does not list, that TLS 1.3 does not allow there (PKCS#1, SHA-1), or that the leaf's key cannot make | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server, TLS 1.3, asking) a CertificateVerify that does not verify over the transcript through the client's Certificate under the client's context string | `GTLS_ERR_SIGNATURE` | `decrypt_error` |
| (client, TLS 1.3) in the handshake, a CertificateRequest whose context is not empty, or a second one | `GTLS_ERR_PROTOCOL` | `illegal_parameter`; `unexpected_message` |
| (client, TLS 1.3) after the handshake, a CertificateRequest without having offered `post_handshake_auth`, under ALPN `h2`, or over the message interface | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (client, TLS 1.3) after the handshake, a CertificateRequest past `max_post_handshake_auth` | `GTLS_ERR_LIMIT` | `unexpected_message` |
| (server, TLS 1.3, asked after the handshake) a Certificate, CertificateVerify or Finished with no request outstanding or out of its order; anything else (application data, a KeyUpdate, another message) between the client's Certificate and its Finished | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server, TLS 1.3, asked after the handshake) a Certificate whose context is not the request's | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server, TLS 1.3, asked after the handshake) the chain, its CertificateVerify, an empty Certificate under `GTLS_CLIENT_AUTH_REQUIRE`, the policy callback | as in the handshake (rows above) | as in the handshake |
| (server, TLS 1.3, asked after the handshake) a Finished that does not verify under the client's application traffic secret of its generation | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (server, TLS 1.2, asking) anything but a Certificate after its flight; a CertificateVerify after an empty Certificate; anything but a CertificateVerify after a chain's ClientKeyExchange (its ChangeCipherSpec included) | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server, TLS 1.2, asking) a CertificateVerify under MD5 or SHA-1, under a scheme its `sig_algs` does not list, or under one the leaf's key cannot make | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (server, TLS 1.2, asking) a CertificateVerify that does not verify over the handshake messages from the ClientHello to the ClientKeyExchange | `GTLS_ERR_SIGNATURE` | `decrypt_error` |
| (client, TLS 1.2) a ChangeCipherSpec anywhere but after the client's Finished has gone, a second one, one under keys, one whose body is not the single byte 1; anything after ServerHelloDone in its record; a post-handshake message that is not a HelloRequest | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (client, TLS 1.2) the server's Finished does not verify | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (TLS 1.2, either role) a record after the ServerHello that does not say 1.2 | `GTLS_ERR_PROTOCOL` | `protocol_version` |
| (client, TLS 1.2) more HelloRequests than `max_renegotiations` during the handshake, or more than that after it (two counts) | `GTLS_ERR_LIMIT` | `unexpected_message` |
| (client, TLS 1.2, resuming) a ServerHello that echoes the session id of the 1.2 session on offer with another suite or a `server_name` acknowledgement (another ALPN protocol, or none, is not an error: RFC 7301 section 3.1); the client's own session id echoed with no 1.2 session on offer | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| (client, TLS 1.2) a `session_ticket` in the ServerHello with a body, or a NewSessionTicket that does not parse | `GTLS_ERR_CORRUPT` | `decode_error` |
| (client, TLS 1.2) a NewSessionTicket ticket over `max_ticket_bytes` | `GTLS_ERR_LIMIT` | `decode_error` |
| (client, TLS 1.2) a NewSessionTicket when `session_ticket` was not acknowledged, or after the server's ChangeCipherSpec; anything but a NewSessionTicket where one was promised; in an abbreviated handshake, anything but the server's ChangeCipherSpec and then its Finished after the ServerHello (and NewSessionTicket), or a second ChangeCipherSpec | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (client, TLS 1.2, resuming) the server's Finished does not verify | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (server, TLS 1.2, resuming) anything but the client's ChangeCipherSpec and then its Finished after the abbreviated flight, or a second ChangeCipherSpec | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| (server, TLS 1.2, resuming) the client's Finished does not verify | `GTLS_ERR_FINISHED` | `decrypt_error` |
| (server, either version) a ticket that does not resume, for any reason: a server with no ticket keys or a `ticket_count` of 0; a ticket that does not open, is the other version's state, is older than its lifetime or than the server's current `ticket_lifetime`, names a suite not offered or not enabled, another server name or none, or an ALPN protocol not selected (1.2) or not offered (1.3); a client identity on a server without a client-authentication mode, past the earliest notAfter of its path or sealed under another client-authentication configuration, and a ticket without one under `GTLS_CLIENT_AUTH_REQUIRE`; under 1.3 also an age outside the window, and under 1.2 a ticket from the future or one whose session had no extended master secret | none: the full handshake | none |
| a record that does not authenticate | `GTLS_ERR_MISMATCH` | `bad_record_mac` |
| a record past its size (under 1.3, content, type and padding past 2^14 + 1 together), or padding past the cap | `GTLS_ERR_LIMIT` | `record_overflow` |
| a record of nothing but padding, an unknown content type, application data before the handshake is done, an empty handshake or alert record (RFC 8446 section 5.4) | `GTLS_ERR_PROTOCOL` | `unexpected_message` |
| an alert record that is not two bytes and not empty | `GTLS_ERR_CORRUPT` | `decode_error` |
| a KeyUpdate that is not 0 or 1 | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| more KeyUpdates than `max_key_updates` with no application data of non-zero length between them | `GTLS_ERR_LIMIT` | `unexpected_message` |
| more than `max_empty_records` empty application-data records in a row | `GTLS_ERR_LIMIT` | `unexpected_message` |
| more ignored warnings than `max_warning_alerts` in a connection (`user_canceled`; under TLS 1.2 also `unrecognized_name` and the certificate warnings) | `GTLS_ERR_LIMIT` | `unexpected_message` |
| (TLS 1.2, either role) a warning-level alert of an always-fatal type, of a type neither RFC 5246 nor RFC 6066 names, or `no_renegotiation` | `GTLS_ERR_ALERT` | none |
| the peer sent a fatal alert | `GTLS_ERR_ALERT` | none |
| the stream ended without close_notify | `GTLS_ERR_TRUNCATED` | none |

**A cap of zero.** In `GTLS_Limits` a field of 0 is that field's default, so zero
itself cannot be written. Nine fields can be asked for a true zero with
`GTLS_LIMIT_ZERO` (`0xffffffff`), which `gtls_limits_resolve` turns into 0 when the
context is made: `max_record_padding` (a record with any padding is
`GTLS_ERR_LIMIT`, `record_overflow`), `max_key_updates` (the first KeyUpdate
received is `GTLS_ERR_LIMIT`, `unexpected_message`), `max_empty_records` (the
first empty application-data record is `GTLS_ERR_LIMIT`, `unexpected_message`),
`max_warning_alerts` (the first ignored warning is `GTLS_ERR_LIMIT`,
`unexpected_message`), `max_renegotiations` (the first HelloRequest on a
TLS 1.2 connection, during the handshake or after it, or at a server the
first ClientHello after the handshake, is `GTLS_ERR_LIMIT`,
`unexpected_message`),
`max_ticket_bytes` (a client
keeps no ticket and a server tries no identity; a server with ticket keys is refused
at the context, as for any size below the largest ticket), `max_cookie_bytes` (a
HelloRetryRequest with a cookie is `GTLS_ERR_LIMIT`), `max_early_data_bytes` (no
context may allow early data) and `max_early_skip_bytes` (a server that does not
take early data fails on the first record of it that costs anything). A cap of
4294967295 cannot be written for those eight. The others have no use for a zero,
and `max_tickets` is left out on purpose: zero would make every client that
offers a ticket fatal to a server, which is not what turning resumption off means
(no ticket keys, or `ticket_count` 0).

The chain is built and validated by `gcert_chain_build`, whose verdict is
`gcert_x509_path`'s; the name by `gcert_x509_verify_host`; the signature by
`gcert_x509_verify_signature` over the 64-space context string and the
transcript hash, which this library builds. This library adds no judgement of
its own and has no mode that skips any of it. The leaf's purpose is asked
first so that a certificate meant for something else is said to be that.

## Secrets

Everything secret a connection holds is in one struct, wiped by one call: on
every failure, on free, and (the private key) the moment ServerHello has been
processed. Under TLS 1.2 the 1.3 key share is wiped at the ServerHello too,
and the 1.2 ephemeral key the moment the premaster secret is made from it, in
both roles. The record keys and the traffic secrets a key update advances are in
that struct too. A retried key share wipes the first. `gtls_conn_secret` refuses
after failure. The comparison of `Finished` is `gsec_equal`; `check-ct` runs
the code from the key to that call under Valgrind with the key marked
undefined and requires it silent, and requires a planted branch to be reported.
`tools/check-secret.py` rejects `memcmp` (and `__builtin_memcmp`), `bcmp`,
`strcmp`, `strcasecmp`, `printf` and the output calls (`puts`, `fputs`, `write`)
under `src/`, `include/` and `examples/`. A line under `examples/` may waive
the names on it, with a reason, in a comment on that line or the line above;
there is no file-wide waiver, and a waiver for `strcmp` does not cover
`strcasecmp`.

Ephemeral private keys are drawn by rejection sampling (zero and values at or
above the curve order are refused, compared without a branch on the value).
The first ClientHello carries a share for the first group in the context's
list and, when that group is a hybrid, a second for the first ECDH group after
it (X25519MLKEM768 and X25519 by default; see
[Hybrid key exchange](#hybrid-key-exchange)); a server that wants another
answers with a HelloRetryRequest, whose second ClientHello is the first with
the key_share replaced by one share, for the group asked for, the cookie
echoed before psk_key_exchange_modes (or last), and the padding recomputed. A
HelloRetryRequest for a group the first ClientHello already sent a share for
is `illegal_parameter` (RFC 8446 section 4.2.8), and so is a ServerHello in a
group it did not.

## Hybrid key exchange

The three hybrid groups of RFC 10024 are built, under TLS 1.3 alone, on
`security`'s ML-KEM-768 and -1024, X25519, P-256 and P-384, by the
concatenation of RFC 9954 section 3. Each part has a fixed length, so nothing
in a share or a secret marks where one part ends:

| Group | Client share | Server share | Shared secret |
| --- | --- | --- | --- |
| X25519MLKEM768 (0x11EC) | encapsulation key (1184) then X25519 key (32): 1216 | ciphertext (1088) then X25519 key (32): 1120 | ML-KEM's (32) then X25519's (32): 64 |
| SecP256r1MLKEM768 (0x11EB) | uncompressed P-256 point (65) then encapsulation key (1184): 1249 | point (65) then ciphertext (1088): 1153 | P-256's x-coordinate (32) then ML-KEM's (32): 64 |
| SecP384r1MLKEM1024 (0x11ED) | uncompressed P-384 point (97) then encapsulation key (1568): 1665 | point (97) then ciphertext (1568): 1665 | P-384's x-coordinate (48) then ML-KEM's (32): 80 |

The secret goes into the key schedule where an (EC)DHE secret goes (RFC 8446
section 7.1). The order of the parts is written in one place, two functions
that give the offset of each part in a share and in a secret, so the client's
share, the server's share and both secrets cannot disagree about it; which
ML-KEM set a group uses is one table. RFC 10024 publishes no test vectors, so
the layouts are checked against the peers described below and against OpenSSL.

**The checks, and what each answers** (RFC 10024 section 4.2):

| What is wrong | Who sees it | Result | Alert |
| --- | --- | --- | --- |
| A share of the wrong total length, either way | both | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| An encapsulation key a coefficient of which is not below q (FIPS 203 section 7.2) | server | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| A ciphertext of the wrong length | client | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| Any other failure to decapsulate (the decapsulation key's own hash check, FIPS 203 section 7.3) | client | `GTLS_ERR_INTERNAL` | `internal_error` |
| The ECDH part: an X25519 key whose secret is all zero, a P-256 or P-384 point not uncompressed or not on the curve | both | `GTLS_ERR_PROTOCOL` | `illegal_parameter` |
| A ciphertext that does not decrypt | client | (none at the share) | over the record layer, `bad_record_mac` at the first encrypted record; on the message interface, `decrypt_error` at the server's `Finished` |

The last row is not a check: ML-KEM's implicit rejection gives a key the
server does not hold, so the handshake keys differ, as for any key mismatch.
A stream client opens the server's first encrypted record with keys the
server did not seal it under, and fails there with `bad_record_mac`; a client
on the message interface, whose handshake messages arrive already opened,
fails at the `Finished` with `decrypt_error`. The length of a share is the
only thing a client checks of the ciphertext itself, and the server's own
encapsulation cannot fail on a well-formed key except for the generator.

**The defaults, and why.**

- **The default list** is X25519MLKEM768, SecP256r1MLKEM768, X25519, P-256,
  P-384. The hybrids come first because a key exchange recorded today can be
  decrypted by whoever later has a quantum computer able to solve the ECDH
  problem; ML-KEM's part closes that, and the ECDH part keeps today's
  assurance should ML-KEM fall. X25519MLKEM768 leads because it is the one the
  IANA registry marks Recommended (RFC 10024 section 7), and
  SecP256r1MLKEM768 follows for a peer that has only that one (the arrangement
  for an approved scheme carrying the secret; see the SP 800-52 paragraph
  under [Standards](#standards-implemented)).
- **SecP384r1MLKEM1024 is in no default list.** A context that wants it names
  it in `groups`. The registry marks it, unlike X25519MLKEM768, not
  Recommended, and RFC 10024 section 2 gives it to high-security environments
  that require approved mechanisms with a larger margin, which configure
  their groups. It costs 1665 bytes of share each way, and listing it by
  default would change what a default server does with a client that lists it:
  such a client would be retried into it. A deployment that requires it lists
  it first, or alone; its client then shares it, and a default peer, which
  does not have it, finds no group in common unless another is listed too.
- **A client's shares**: one for the first group of its list and, when that
  group is a hybrid, a second for the first ECDH group after it. The default
  client therefore sends X25519MLKEM768 and X25519 (1216 and 32 bytes), so a
  server without the hybrid answers without a HelloRetryRequest, at the cost
  of the extra 32 bytes. The two entries carry the same X25519 key, which
  RFC 9954 section 3.2 allows within one ClientHello; one scalar is
  drawn for both. An explicit list is taken as given: its order is the
  supported_groups list, and the same rule picks the shares (a list that
  starts with an ECDH group shares that group alone).
- **A server's choice** is the general rule of [The server](#the-server),
  with the exception there: when the first of the server's groups that the
  client lists is a hybrid, only a hybrid share is taken, and with none the
  server sends a HelloRetryRequest for that first group. A server whose list
  puts an ECDH group first keeps the general rule, so the client's X25519
  share is taken at once. The tests run both orders. The rule has a cost: a
  client that lists a hybrid but shares only a classical group (an explicit
  list that starts with one, for instance) gets a HelloRetryRequest from a
  default server, a round trip, and on a resumption the retry means early
  data is refused (RFC 8446 section 4.2.10). That is the price of settling on
  the hybrid whenever both ends have it, which is the point of listing it
  first; a server that would rather not pay it lists an ECDH group first.
- **TLS 1.2 never negotiates them.** A context without TLS 1.3 has the three
  ECDH groups by default and refuses a list that names a hybrid
  (`GTLS_ERR_INVALID`); a TLS 1.2 server passes over the hybrids in a
  client's list when it picks its curve, and a TLS 1.2 client takes a
  ServerKeyExchange only on X25519, P-256 or P-384. That curve check is not
  the only thing keeping the client's key in bounds: a key share holds up to
  a hybrid's 1665 bytes and the ClientKeyExchange keeps 97, so the copy has a
  length check of its own (`internal_error` should it ever fail), and the
  plant that removes the curve check (`tls12-ske-hybrid-curve`) fails the
  test rather than overrunning the buffer.

**Keys and randomness.** A client makes a fresh ML-KEM key pair for each
key share it makes, and never uses one for a second share (RFC 9954 section
2): a HelloRetryRequest that names a group gets a share, and a key pair, of
its own, of that group's ML-KEM set. A HelloRetryRequest that names no group (one that carries
only a cookie) is the exception, by RFC 8446 section 4.1.2: the second
ClientHello repeats the first's key_share unchanged, so it carries the same
encapsulation key and the client keeps the decapsulation key for it. That is
one share sent twice, not a key pair reused for another; the tests pin both
cases. The key pair and the server's encapsulation
draw from the kernel generator inside `security`, not through this library's
test seam for randomness, so a handshake in a hybrid group cannot be
replayed byte for byte. The tests that pin a ClientHello byte for byte, the
fuzzers that replay recordings, and the hellos sized to a buffer's capacity
set the ECDH groups; the default ClientHello is pinned but for its 1184-byte
key. The client fuzz harness has a hybrid client of its own (options bits
6-7: one of the three hybrids, or the default list), whose ML-KEM key pair is
the kernel's, since nothing it replays depends on it; its seeds are
ServerHellos in each hybrid, alone and followed by a flight, and one a byte
short. The server harness's server lists every group, and its seeds are
ClientHellos that list and share each hybrid, and one that lists
X25519MLKEM768 and shares only X25519. `FuzzSeeds.EachHybridSeedReachesTheHybridCode`
checks the state each reaches, past the ServerHello or to the server's flight;
it was seen to fail on every client seed while their ServerHellos echoed a
session id the client had not sent. The layouts are pinned against peers written from the RFC rather than
from this library: a simulated server that encapsulates and concatenates by
the RFC for the client, and ClientHellos built byte by byte, with the
handshake secret recomputed from the RFC's concatenation, for the server.
That recomputation is RFC 8446 section 7.1 written out over HKDF in the
test, not this library's key schedule, so a schedule that read only part of
the secret would be caught rather than agreed with; and a simulated server
whose secret differs from the client's only in its last byte must fail at the
`Finished` (plants `schedule-first-32-only` and `schedule-first-64-only`).

**BoGo.** BoringSSL's runner has X25519MLKEM768 tests and none for
SecP256r1MLKEM768 or SecP384r1MLKEM1024. Sixteen pass: each role completing in it, a share
truncated or padded, a low-order X25519 part and X25519's high bit, an
encapsulation key not reduced mod q, a TLS 1.2 client refusing it, a default
client and a default server negotiating it, a client configured with it alone, and
one sharing it alongside a classical group. Two fail, by the share policy above, with the
runner's own words "expected 2 key shares, but found 1": the runner lists
X25519MLKEM768 after a classical group and expects a share for it in the
first ClientHello, where this client shares only its first group (and the
first ECDH group after a hybrid). The explicit-list rule stays as built:
RFC 8446 section 4.2.8 lets a client choose which groups it shares, and a
server that wants the hybrid asks for it. Two are refused as configurations: a TLS
1.2-only context with a hybrid in its list. The pure ML-KEM-1024 tests name a
group that is not built, and so do `MultiplePQGroups-X25519MLKEM768` and
`TwoMLKEMs`, which configure it beside X25519MLKEM768.

**Wiped.** The decapsulation key (2400 bytes, or 3168 for ML-KEM-1024) has a
block of its own,
allocated when a client makes a hybrid share, so a server, and a client that
shares no hybrid, never carries it; a client that cannot allocate it fails
with `GTLS_ERR_OOM`. It is wiped and freed wherever the ECDH private keys are
wiped: once the ServerHello is read, when a HelloRetryRequest that names a
group replaces the share (one that carries only a cookie keeps it, with the
share it repeats), on failure and on free. Neither
part of the secret has a buffer of its own: the client decapsulates into,
and computes its ECDH part into, the scratch area that holds an (EC)DHE
secret, and the server encapsulates into its flight's, each part at its
offset, so the one wipe of that area after the schedule has taken the secret
covers both parts and their concatenation. The tests look for the
decapsulation key and both parts in the connection after the ServerHello, on
failure, and in every block freed: in each group, after a failure at the
share (including a decapsulation that fails once the ECDH part has been
computed, so that half the secret exists), at the `Finished` after a
ciphertext that does not decrypt, at every later message of the client's
handshake and at every stage of the server's, and after a default client is
answered in a classical group, which never uses the key.

## ML-DSA

`certificate` reads ML-DSA keys and certificates (RFC 9881) and signs and
verifies with them; this library negotiates their three schemes
(draft-ietf-tls-mldsa). A CertificateVerify is the pure ML-DSA signature, with
an empty context, over the RFC 8446 section 4.4.3 content, and the leaf's key
must be of the scheme's own parameter set.

ML-DSA allocates while it signs and while it verifies. Running out of memory in
either is `GTLS_ERR_OOM` with `internal_error`, never `GTLS_ERR_SIGNATURE`:
nothing has been learned about the signature.

**The signature limit.** `max_signature_bytes` bounds what a peer's
CertificateVerify or ServerKeyExchange may be. A scheme none of whose
signatures can fit is not asked for, so a server with ML-DSA and classical
identities does not pick one the client would then refuse. Only what is asked
for narrows: an end still signs with every scheme in `sig_algs`, and
certificate signatures, which the limit does not bound, are still listed, in
`signature_algorithms_cert` where the two lists then differ. A server's TLS 1.2
CertificateRequest cannot keep the two apart: it has the one list, which
governs the client's CertificateVerify and its chain (RFC 5246 sections 7.4.4
and 7.4.6). It lists what a CertificateVerify may use, since naming a scheme
the server would refuse there would invite the client to sign with it, so a
limit low enough to drop a scheme narrows the 1.2 client chains asked for too.
The server's own check of a chain follows its full list. A limit that
leaves nothing to ask for is `GTLS_ERR_LIMIT` when the context is made.

**Preference.** The default `sig_algs` puts ML-DSA-65, -87 and -44 ahead of
the classical schemes, as the default groups put the post-quantum hybrids
first. A server's order wins, so a server that holds identities of both kinds
signs with ML-DSA for a client that offers it. A client's chain check follows
`sig_algs_cert` as for any other scheme.

A server that serves TLS 1.2 clients as well gives its classical identity the
same names as its ML-DSA one: a 1.2 handshake takes the first identity, among
those the client's `server_name` selects, whose key it can use, and with no name
match only the default.

**TLS 1.2** has no ML-DSA scheme. A 1.2-only context's default list is without
them, and it refuses one that names them, or an ML-DSA identity
(`GTLS_ERR_INVALID`). A context that enables both versions offers them in its
one `signature_algorithms`, and then: a server signs a 1.2 ServerKeyExchange
with no ML-DSA key; its 1.2 CertificateRequest leaves the schemes out of
`supported_signature_algorithms` ([and needs another to list](#a-request-with-nothing-to-list)); a client refuses a 1.2 ServerKeyExchange
that names one (`illegal_parameter`); and a certificate signature made with
ML-DSA maps to no 1.2 scheme, so a `sig_algs_cert` that a 1.2 peer's chain is
held to does not list it.

**Size.** A public key is 1312 to 2592 bytes and a signature 2420 to 4627, so
a certificate is 4 to 8 KiB and a flight with an intermediate is past one
16 KiB record. The default limits hold ten such certificates
(`max_handshake_message`, `max_certificate_bytes`) and the flight
(`max_output_bytes`). A context with an ML-DSA identity needs
`max_output_bytes` to leave room for its signature: the check made when the
context is built grows with the kind of key.
Two default limits are set for it: `max_signature_bytes` (8192) takes the
largest signature, and `max_status_response_bytes` (32768) an OCSP response
signed with ML-DSA that carries its responder's certificate.

### A request with nothing to list

A server that enables TLS 1.2 and asks for client certificates (`client_auth`
request or require) must list a scheme TLS 1.2 has. A list of ML-DSA or
SLH-DSA schemes alone is `GTLS_ERR_INVALID` from `gtls_context_new`, with TLS
1.3 enabled too. A 1.2 CertificateRequest cannot carry an empty
`supported_signature_algorithms` (RFC 5246 section 7.4.4), and the other ways
out are worse: a server that left the request unsent to 1.2 clients would skip
the authentication it was configured for, and one that failed those
handshakes would hide the mistake until such a client arrived. Add a classical
scheme, or enable TLS 1.3 alone. Post-handshake authentication is TLS 1.3's,
so on its own it needs neither.

## SLH-DSA

FIPS 205 signatures are read in certificates (RFC 9909, pure and HashSLH-DSA,
all twelve sets) by `certificate`, and signed and verified in handshakes under
the twelve `SignatureScheme` code points of draft-reddy-tls-slhdsa-02, 0x0911
to 0x091C (`slhdsa_sha2_128s` to `slhdsa_shake_256f`): pure SLH-DSA with the
empty context over RFC 8446 section 4.4.3's content, TLS 1.3 alone.

**Off by default, and why.** No default list names any of them, so a context
offers, requests, accepts and signs with none until the application lists it,
and no default limit changes to make room for one. The specification is an
individual Internet-Draft, which has expired at version 02 without becoming a
working group document or an RFC; its code points are in the IANA registry,
marked not recommended, and a later text may change them or what is signed. A
signature is 7,856 to 49,856 bytes and can take seconds to make, which is more
than the default limits allow and more than most handshakes should carry.

**Turning them on.** List the schemes in `sig_algs`: an end signs with its key
under them and takes its peer's `CertificateVerify` under them. List the
schemes a peer's chain is signed with in `sig_algs_cert` where that list is
checked: on a server it defaults to `sig_algs`, on a client to none. Then
raise the limits for the sets in use:

| Limit | Default | What needs more |
| --- | --- | --- |
| `max_signature_bytes` | 8192 | every set but the two 128s ones; 65536 takes all |
| `max_certificate_bytes` | 16384 | a certificate an SLH-DSA CA signed, past 128s (up to about 50 KB) |
| `max_handshake_message` | 262144 | a chain of more than five of the largest |
| `max_output_bytes` | 65536 | sending a chain and a signature that together pass it |

- **Signature limit.** A scheme whose signature cannot fit
  `max_signature_bytes` is left out of what is asked for, as for ML-DSA, and a
  list that leaves nothing is `GTLS_ERR_LIMIT`. The room an identity needs
  beside its `Certificate` grows with its signature, and a context that has
  not got it is `GTLS_ERR_LIMIT`.
- **An identity with an SLH-DSA leaf key** is taken only when `sig_algs` names
  its set's scheme, and is otherwise `GTLS_ERR_UNSUPPORTED` when the context
  is made. A HashSLH-DSA key has no scheme and is always that.
- **TLS 1.2** has no code point for them. A context with TLS 1.2 alone refuses
  a list that names one (`GTLS_ERR_INVALID`) and an identity with such a key;
  a 1.2 `CertificateRequest` lists none
  ([and needs another scheme to list](#a-request-with-nothing-to-list)); and a `ServerKeyExchange` or
  `CertificateVerify` of TLS 1.2 that names one is `illegal_parameter`, as the
  draft's section 3 requires.
- **A server's chain** with SLH-DSA CA signatures is sent whether or not the
  client listed them (RFC 8446 section 4.4.2.2), and a client with no
  `sig_algs_cert` verifies it, under TLS 1.3 and 1.2: that needs nothing
  turned on.
- **A client's chain** with such signatures authenticates only when the server
  listed every one of them (RFC 8446 section 4.4.2.3, RFC 5246 section 7.4.6),
  so a server names its client CAs' schemes, and TLS 1.3 is what carries them.
  Under the defaults, and under TLS 1.2, the client's choice of identity does
  not send such a chain (`GTLS_FIT_CHAIN` is clear) and a server here refuses
  one sent anyway with `unsupported_certificate`. A client needs no setting of
  its own to send its chain to a server that asks for these schemes.
- **`sig_algs_cert`** is read as the negotiated version reads the code points,
  so under TLS 1.2 a list refuses a path with an SLH-DSA signature below the
  anchor. The anchor's own signature is not checked.
- **Large statuses and chains.** An OCSP response signed with SLH-DSA may pass
  `max_status_response_bytes` (32768). A chain so long that a client's
  certificate does not fit a ticket is resumed by no ticket
  (`gtls_conn_ticket_withheld`).

**What a peer can make an end sign.** The `s` sets take seconds a signature
and the peer chooses when one is made. A server with such a key signs once in
each full TLS 1.3 handshake, before the client has proved anything, so anyone
who can send a ClientHello can ask for one (a resumed handshake signs none).
A client with such a key signs when the server asks: once in the handshake,
and, where `post_handshake_auth` is set, once for each later request up to
`max_post_handshake_auth` (16 by default) on the connection. This library
rate-limits none of it; limit connections ahead of it.

**Signatures per key.** FIPS 205's sets are designed for at most 2^64
signatures under one key, and section 5.1 of the draft requires deployments to
rotate keys well inside that and to count the signatures each key makes. This
library counts none. A key shared by several servers is counted across them.

**What is tested against what.** `certificate` compares signing and
verification of all twelve sets with OpenSSL, both ways, and the chains and
leaves of these tests are OpenSSL's. OpenSSL 3.5 has no TLS code point for
SLH-DSA, so the handshakes under these schemes have only this library at both
ends: what interoperates with another implementation is that a peer which does
not know the code points passes over them.

## What is wiped, and what can be seen

A wipe that no test can see is a wipe that can be deleted. A secret on the stack
cannot be looked at once the function has returned (a scan of the stack finds mostly
the callees' own copies), so the temporaries that hold or derive a secret are not on
the stack: they are members of an object the caller of the function owns, and a test
asks whether that object is zero after the call.

- **`GTLS_Scratch`, in the connection**: the transcript hashes, the (EC)DHE shared
  secret, the binder and Finished this end computed, the keys and traffic secret
  copied for a look at a record, the next traffic secret of a key update, the server's
  flight (`ecdhe`, `th`, `verify`, the CertificateVerify content and signature, the
  hash through the ClientHello), what the opened ticket gave, and the ticket being
  issued (its state, its wire form, its nonce and `age_add`). **`rec_scratch`**
  is the plaintext of one record, allocated when the first protected record is read
  and wiped after each. `gtls_conn_scratch_is_wiped` is true between any two calls
  into a connection, whether the call failed or not, and `gtls_conn_fail` deliberately
  does not wipe it: a wipe that only a failure's blanket would have made would not
  be seen. Every test that drives a connection (the loopback, the simulated server,
  the stream and message pairs) asks after each call, and so does each fuzzer after
  each input.
- **The post-handshake transcript** (`pha_transcript`, in the connection's
  secrets): the copy of the handshake's hash state a post-handshake answer is
  checked over. It is a hash over handshake messages, not key material, but it
  is wiped when the answer completes and once a client has sent its answer, and
  a failure's wipe of the secrets covers it otherwise
  (`Pha.AClientAnswersWithItsIdentity`, `Pha.ADeclineThenAnIdentity`; plants
  `mtls-pha-server-transcript-kept`, `mtls-pha-client-transcript-kept`).
- **Work areas of the pure functions**, owned by their callers: `GTLS_MacScratch`
  (finished key, binder key, expected MAC, a binder's early stage), `GTLS_Prf12Scratch`
  (the TLS 1.2 PRF's keyed HMAC state, A(i) and output block, the key block before its
  split, the expected `Finished`; a connection's is `GTLS_Scratch::prf12`), `GTLS_TicketScratch`
  (a ticket's state in the clear, its additional data, the state as decoded), the
  `derived` secret in `GTLS_Schedule`, the nonce in `GTLS_RecordKeys` and the
  `tmp` of `gtls_record_next_secret`. The tests call these through wrappers that
  require the area to be zero going in and coming out.
- **No temporary at all** where one can be avoided: `gtls_record_seal` copies the
  plaintext into the output buffer and seals it there; `gtls_record_keys_from_secret`
  derives the key and IV into the structure that keeps them.
- Each function that uses a member wipes it in **one** place, which every path out
  of it reaches (a wrapper around the handler where it has several exits). A second
  wipe of the same bytes would hide the first from a test, so there is not one.
- **What reaches freed memory** is looked at too: the tests copy each block a
  connection frees and search the copies for the record keys and IVs of both ends
  and the master secret, over a TLS 1.3 conversation (`WipeStream`), a TLS 1.2 full
  and resumed one, and a TLS 1.2 server that fails holding its master secret and
  keys (`WipeTls12`); a control plants a secret in a freed block and requires the
  scan to find it, and another requires each secret looked for to be present, while
  the conversation runs, in a block the scan will see. `gtls_conn_free` wipes the
  whole connection in one call, secrets included, and so does not wipe them
  separately first.
- **Plaintext is wiped as well as keys.** `gtls_buf_free` wipes every buffer it
  frees (a connection's input, stored ClientHello and outputs, the stream's record,
  application and early-data buffers, each message built in a temporary), and
  growth wipes too: it allocates the larger block, copies, and wipes and frees the
  old one, because a reallocation would free the old contents unwiped. The peer's
  certificate is wiped before its free, and so is every other block that says
  who an end is or what its peer's path was found to be: the whole block an
  identity came out of a ticket in (the certificate, the policies and the
  revocation identifiers), the server name, a context's identity chains and
  names, the revocation report and the table of fetched answers, and the block a
  long signature was made in. Tests require each of these to be zero from end to
  end when it is freed. `WipePlaintext` searches every freed block
  for an ALPN name from the handshake, slices of application data in both
  directions and the middle of the server's certificate, and requires none; a
  control shows each is present in a live block first.

What is still on the stack, and is not claimed to be seen: values that are not secrets
(hello parameters and key shares, the hash of nothing, the all-zero IKM, the
CertificateVerify content and the hash it covers, the SHA-256 of a ticket identity, a
session blob's digest, the known-answer values of the self test), hash states over
handshake messages (`gtls_transcript_snapshot` and `gtls_binder_transcript` copy one
and wipe the copy; the transcript is the handshake's bytes, so neither is key material),
the HKDF label buffer, and whatever `security` and `certificate` keep inside their own
calls. The public TLS 1.2 functions of `schedule.h` take no work area, so each passes
one on its own stack to the internal function that does the work, which wipes every
member it writes there before it returns (a call refused for its arguments writes none);
the tests see that through the internal function. The PRF's HMAC state is wiped by
`security`'s `gsec_hmac_final`, which every reachable path calls; the PRF's own wipe of
it is for an update that fails, which no argument it passes can cause, so that wipe has
no plant (planted, it survived). The cost of this arrangement is a few kilobytes per connection and one 16 KB
buffer per stream connection that has read a protected record.

## Threads

The library starts no thread, takes no lock and keeps no global or static
state that changes. What it promises:

- **A context is read-only once `gtls_context_new` returns.** Every
  connection holds it as `const`, and nothing in the library writes through
  it (the CertificateRequest, the client-authentication fingerprint and the
  lists are built when it is made). Connections from one context may run on
  any number of threads at once. Its trust store, keys and allocator are the
  caller's and are shared the same way: `certificate` documents a trust
  store as safe for any number of readers once nothing adds to it, and a key
  as safe to sign with from several threads; the allocator has to be safe to
  call from them.
- **A connection is used by one thread at a time.** It holds the handshake,
  the keys and the queues, and takes no lock; a caller that moves a
  connection between threads orders the moves itself.
- **A session is read-only once made.** `gtls_conn_set_session` copies what
  it offers, so one session may be offered by connections on several threads
  at once; `gtls_session_free` must not race with them.
- **A callback runs on the thread of the connection it is about**, inside
  the call that fed that connection. Callbacks of different connections from
  one context run at once, so `peer_policy`, `select_identity`, `anti_replay`
  and a random source shared through `gtls_conn_set_hooks` must be safe to
  call from several threads, and the `user` pointer they share is the
  caller's to guard.

`testThreads` holds that up: four threads each run full and resumed
handshakes, both versions, between connections from one client context and
one server context, the server requiring a client certificate, tickets from
one keyring, every thread offering the same session, and a peer policy and
identity selection shared by all; each handshake must end as one thread
alone would see it, and every callback must have been called once per
handshake. `make test-tsan` builds the library and the tests with
ThreadSanitizer and runs every test binary under it (the single-threaded
ones too: the test that matters is the one that grows a thread later), and
refuses to run unless every Ghoti.io library the tests load is built with
ThreadSanitizer as well (`tools/tsan/require-tsan-deps.sh`), because a race
in the part of each call that runs inside an uninstrumented dependency is
invisible to it. `make check-tsan-plants` (`tools/tsan/check-tsan-plants.sh`)
shows the gate can fail: a same-value write to a shared context's field at
each server start, and to a shared session's at each offer, must each end the
run with a ThreadSanitizer report, and the unplanted tree must run clean.

## The TLS 1.2 key schedule

`schedule.h` exports the TLS 1.2 key schedule beside the TLS 1.3 one. The
TLS 1.2 client (below) drives it.

- **`gtls_tls12_prf`** is P_hash of RFC 5246 section 5 over HMAC-SHA-256 or
  HMAC-SHA-384, the only two hashes `GTLS_Hash` has: every TLS 1.2 suite built
  here names one of them. Each HMAC starts from the secret afresh (a keyed
  context is never copied), and the output is cut at any length. The output
  must not overlap the inputs.
- **`gtls_tls12_master_secret`** is the extended master secret of RFC 7627
  section 4: the PRF over the pre-master secret with the label
  "extended master secret" and the session hash, the transcript hash through
  ClientKeyExchange, as the seed. **It is the only master secret derived.** The
  RFC 5246 master secret, seeded with the two randoms only, does not bind the
  master secret to the handshake that made it, which is the triple-handshake
  attack; so a peer without the extension cannot be served, and there is no
  function that derives the older secret. A test drives the PRF with the
  "master secret" label directly to check NIST's vectors for it.
- **`gtls_tls12_key_block`** is the PRF over the master secret with
  "key expansion" and the server's random **before** the client's (RFC 5246
  section 6.3), the reverse of the order in the older master secret.
- **`gtls_tls12_traffic_keys`** splits the key block of one of the six suites,
  `GTLS_Tls12Suite`: ECDHE_ECDSA and ECDHE_RSA with AES-128-GCM-SHA256 (0xC02B,
  0xC02F), AES-256-GCM-SHA384 (0xC02C, 0xC030) and ChaCha20-Poly1305-SHA256
  (0xCCA9, 0xCCA8). An AEAD suite has no MAC keys, so the block is the client's
  write key, the server's, the client's IV and the server's. AES-GCM's IV is the
  4-byte implicit salt of RFC 5288 section 3, to which each record adds an
  8-byte explicit part; ChaCha20-Poly1305's is 12 bytes, XORed with the
  sequence number (RFC 7905 section 2). Any other suite, a TLS 1.3 one
  included, is `GTLS_ERR_INVALID`, and `gtls_suite_valid` still answers for
  TLS 1.3 only.
- **`Finished`** is internal, beside the TLS 1.3 one: twelve bytes of the PRF
  over the master secret with "client finished" or "server finished" and the
  transcript hash of every handshake message before it (RFC 5246 section
  7.4.9). The check compares with `gsec_equal`; a `Finished` that differs, or
  is not twelve bytes long (the length is public), is `GTLS_ERR_FINISHED`.

Every function wipes its output when it fails and its secret temporaries on
every path; the temporaries are in a `GTLS_Prf12Scratch` (see "What is wiped,
and what can be seen"), so a test sees each wipe. A `NULL` pointer with a non-zero length, `GTLS_HASH_NONE`, an
unknown suite and an empty output are `GTLS_ERR_INVALID`; `NULL` with a length
of 0 is an empty input, which the PRF takes (HMAC allows an empty key).

Two independent known answers check it, and each is described in
[oracles.md](oracles.md): NIST's published vectors, and three recorded OpenSSL
TLS 1.2 handshakes (AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305) whose key
block, both `Finished` messages and every encrypted record are reproduced byte
for byte. `tools/controls.sh` plants a
defect in each part (the key block's seed order, the labels, the split, the
IV lengths, the PRF's A(i) chaining, the "key expansion" label and the
extended master secret's seed, the `Finished` comparison and length, the wipes
of the outputs on failure and of each temporary on every path)
and requires the
test meant to catch it to fail.

## TLS 1.2 record protection

`src/record/` protects TLS 1.2 records as well, with the AEAD record of
RFC 5246 section 6.2.3.3. These are internal functions; the stream interface
calls them for a TLS 1.2 connection (below).

- **One structure, two readings.** `GTLS_RecordKeys` records at install which
  version its keys are for. `gtls_record12_keys_install` installs one
  direction's write key and IV from a `GTLS_Tls12Keys` and the suite, and the
  TLS 1.2 functions refuse keys installed for TLS 1.3, and the reverse, with
  `GTLS_ERR_INVALID`. Both readings share the one AEAD dispatch, the counter,
  its limit and the wipes, so those rules are written once.
- **The record.** The header is `type, 0x03 0x03, length`. For AES-GCM an
  8-byte explicit nonce follows, then the ciphertext and the 16-byte tag; for
  ChaCha20-Poly1305 the ciphertext and tag. There is no inner content type and
  no padding. The additional data is `seq_num || type || version || length`,
  the length being the plaintext's.
- **The nonce.** For AES-GCM it is the 4-byte salt and the explicit part, and
  **the explicit part sent is the 64-bit sequence number** (RFC 9325 section
  7.2.1): no two records under one key share a nonce, and no function lets a
  caller choose one. A received record's explicit part is read from it and need
  not be the sequence number, because a peer may choose its own (OpenSSL counts
  from a value of its own). For ChaCha20-Poly1305 the nonce is the 12-byte IV
  XOR the sequence number, as in TLS 1.3 (RFC 7905 section 2).
- **Opening** builds the additional data from the type and version bytes as
  received. A body too short for the nonce and tag is `GTLS_ERR_MISMATCH`; one
  whose plaintext would pass 2^14 bytes is `GTLS_ERR_LIMIT` (`record_overflow`)
  before anything is decrypted. Whatever type the header carries is
  authenticated, ChangeCipherSpec and unknown types included, and an empty
  plaintext opens: refusing a protected ChangeCipherSpec, an unknown type, or
  an empty handshake or alert fragment is the caller's job.
- **Sealing** takes only alert, handshake and application data. A
  ChangeCipherSpec is never protected, because nothing renegotiates.
- **The ChangeCipherSpec switch**, at the record level, is installing the next
  keys: the sequence number starts at 0 (RFC 5246 section 6.1), and a failed
  install wipes the structure rather than leave the old keys in use. Whether a
  ChangeCipherSpec may arrive where it does (the early-CCS attack,
  CVE-2014-0224, and one out of place) is the handshake's decision, made with
  the TLS 1.2 state machine.
- **The counter and the failures** follow TLS 1.3's: the sequence number
  advances only on success, and a counter at its limit is `GTLS_ERR_LIMIT`. A
  failed open wipes what it decrypted, a failed seal leaves the output buffer
  as it was, and the nonce work area is wiped after every call.
- **The key-usage limit is the caller's.** The limit given at install is the
  only one applied; a limit of 0 means the counter's own bound (2^64 - 2
  records), not any AEAD's key-usage limit. So a caller sealing with AES-GCM
  passes `max_records_per_key`, as the TLS 1.3 connection does. Its default,
  2^24, is below the 2^24.5 records RFC 9325 section 4.4 allows AES-GCM.
  ChaCha20-Poly1305 has no such need, and gets the same cap so that there is
  one rule. The library does not lower a caller's limit for either AEAD, and
  neither does TLS 1.3's record layer.

The three recorded OpenSSL handshakes check it: every protected record of both
directions opens to the plaintext an independent reference in the test finds,
and every byte of each, header included, flipped is refused. The reference
calls the AEADs directly. A ChaCha20-Poly1305 record sealed again is OpenSSL's
byte for byte; an AES-GCM one is the reference's record with the explicit part
set to the sequence number. `tools/controls.sh` plants a defect in each field
of the additional data, the explicit part, the salt, the ChaCha20 nonce, the
size cap and the short-body check, the counter limits, the refusal of the
other reading's keys, the types sealed, the install's checks of the key and IV
lengths, its wipe and its counter, the header-length check and the nonce
wipes, and requires the test meant to catch it to fail. Two wipes have no
plant, because no test can see them fail: the wipe of the plaintext after an
open whose tag does not verify (`security`'s AEADs already zero their output
on a bad tag, as with TLS 1.3), and the wipe of the record's space after a
seal fails (the AEAD refuses only a key or nonce this code did not make, so
the path cannot be reached).

## The TLS 1.2 client

A client context enables TLS 1.2 with `GTLS_ContextConfig::versions`, beside
TLS 1.3 or alone; a server's is [below](#the-tls-12-server). A connection of such a context
is the stream interface's only: TLS 1.2 has no epochs to hand out, and QUIC is
1.3 only (RFC 9001 section 4.2), so the message interface answers
`GTLS_ERR_INVALID`. `GCERT_SIG_ECDSA_SHA512` (0x0603) is accepted in
`sig_algs` or `sig_algs_cert` only by a 1.2-only context: one ClientHello
carries both lists for both versions, and 1.3 reads that code as ECDSA with a
P-521 key, which is not built, so a context that also enables 1.3 refuses it
(`GTLS_ERR_INVALID`).
A TLS 1.2 suite list on a context without 1.2, a server's included, is
refused rather than ignored, as is a TLS 1.3 list on a context without 1.3,
and so is a 1.2-only context whose suites and
schemes cannot pair (no suite whose key kind, ECDSA or Ed25519 for
ECDHE_ECDSA and RSA for ECDHE_RSA, some listed scheme can sign with): no
server could complete with it. With 1.3 enabled as well, 1.3 still can, and
the pairing is not asked.

**The hello.** A 1.3-only hello is what it was, byte for byte (a test pins
it). Offering 1.2 as well adds the 1.2 suites after the 1.3 ones (by default
the six ECDHE AEAD suites, ECDSA before RSA within each AEAD) and
`ec_point_formats` (uncompressed), `extended_master_secret` and
`renegotiation_info` (empty) after the key share. A 1.2-only hello has no
`supported_versions`, no key share and nothing for a PSK.
`signature_algorithms_cert` follows `signature_algorithms` when it is
configured, under either version.

**The version is chosen by the ServerHello.** One without
`supported_versions` is a 1.2 one and is judged by the 1.2 rules, its
legacy version and then its downgrade sentinel before anything else; one with it goes down the 1.3 path, which is
unchanged except that it now refuses the 1.2-only extensions. A client that
offered both prefers 1.3, so the TLS 1.2 sentinel from its server is a
downgrade; a 1.2-only client takes that sentinel as what it is.

**The states.** After the ServerHello: `WAIT_CERT12`, `WAIT_SKE`, `WAIT_SHD`.
ServerHelloDone is answered at once with the client's flight: ClientKeyExchange
in the clear, the extended master secret over the session hash (the transcript
through ClientKeyExchange; RFC 7627 section 4), both directions' keys
installed, ChangeCipherSpec, and the client's Finished under the new keys.
Then, if the ServerHello acknowledged `session_ticket`, `WAIT_NST12` for the
NewSessionTicket (see [TLS 1.2 resumption](#tls-12-resumption)); then
`WAIT_CCS12` for the server's ChangeCipherSpec, which alone switches the read
keys, and `WAIT_FIN12` for its Finished. Each waiting state takes one
message type; anything else is `unexpected_message`, and a ChangeCipherSpec
anywhere else (before the client's flight is the early-CCS attack,
CVE-2014-0224) is too. A HelloRequest during the handshake, in any of these
states (`WAIT_FIN12` included), is ignored and left out of the transcript
(RFC 5246 section 7.4.1.1), and counted, apart from the ones after it, against
a cap of the same number, `max_renegotiations`; a CertificateRequest is taken only in `WAIT_SHD`, once
([TLS 1.2 client authentication](#tls-12-client-authentication)).
`test_state` counts the six states with the rest, and so does the fuzz-seed
denominator.

**What the server's messages must be.** The Certificate's chain is checked
exactly as under 1.3, and its leaf's key must be one the suite can use. The
ServerKeyExchange must name a curve the client offered, carry a point of that
curve's length and form, and be signed, over both randoms and the parameters,
with a scheme the client offered that the leaf's key can make; an ECDSA leaf
must be on a curve the client offered (RFC 8422 section 5.1.3). The table
above has every refusal and its alert.

**After the handshake.** Every record after the ServerHello must say 1.2.
Before ChangeCipherSpec an alert goes in the clear, after it under the keys.
There is no KeyUpdate: when the next record would reach
`max_records_per_key`, a write sends `close_notify` under the last number the
key may use and returns `GTLS_ERR_LIMIT`, and the caller reconnects. A
`close_notify` the output has no room for goes on the next write, a write of
nothing included; a key with no number left at all (nothing here spends the
last one on anything else) is `GTLS_ERR_LIMIT` with this end closed, from a
write or from `gtls_conn_close`, never a write that takes nothing for ever. A
HelloRequest is answered with a warning `no_renegotiation` (owed until the
next flush when the output has no room for it, never an internal error; and
never under the key's last number, which is `close_notify`'s), up to
`max_renegotiations` (default 4); past that the connection fails. The count
of those, `gtls_conn_renegotiation_attempts` as at a server, is of attempts
after the handshake only: one ignored during the handshake (once the
ServerHello has settled on 1.2; before it a HelloRequest is
`unexpected_message`) asks for nothing not already under way, and those have
a cap of their own, the same number. Under 1.2
alert levels mean something, and a server may warn and go on: a warning-level
alert of a type RFC 5246 section 7.2.2 and RFC 6066 leave to the warning
level (`user_canceled`, `unrecognized_name`, and the certificate complaints
42 to 46) is ignored and counted against `max_warning_alerts`, in the clear
during the handshake as well as under the keys (ignoring needs no
authentication). A client that offered 1.2 reads alerts this way from the
start, before the server has chosen a version: `s_server` sends a warning
`unrecognized_name` for a name it has no identity for while it reads the
ClientHello, ahead of its ServerHello. After a HelloRetryRequest, which means
1.3, it does not. An always-fatal type sent as a warning is fatal, and so
is a warning `no_renegotiation`, since this client never asks; so is any type
neither RFC names, and every fatal alert.

**Secrets.** The premaster secret is wiped once the master secret is made,
the key block once both directions are installed, and the connection's master
secret once the handshake is done: a session kept for resumption has its own
copy (see [TLS 1.2 resumption](#tls-12-resumption)), so the connection does
not need it again.

**Where these choices are not the RFC's words.** An extension that appears
twice in a ServerHello is `illegal_parameter` under 1.2, as under 1.3: it is
the parser's rule for both. A missing `renegotiation_info` is
`GTLS_ERR_UNSUPPORTED` with `handshake_failure` (RFC 5746 section 3.4 leaves
ending the handshake to the client and names no alert; the server lacks
something this client requires), and a non-empty `extended_master_secret` is
a `decode_error` (RFC 7627 section 5.1 says it is empty and names no alert).
A missing `extended_master_secret` is the RFC's own words: RFC 7627 section
5.2 says to abort the handshake, which it defines as a fatal
`handshake_failure`; it is `GTLS_ERR_UNSUPPORTED`.

**The scripted server.** `tests/sim.h` has a TLS 1.2 server built from this
library's own key schedule, record functions and `certificate`'s signing, with
a knob per defect; `test_client12` runs every suite, group and fitting scheme
over every key kind and the record rules, and `test_negative12` every refusal
in the table, each with the alert seen on the wire. That peer is not circular
for what it tests: the pieces it is built from are each pinned against
independent references, and the state machine against OpenSSL in the interop
population.

The point checks of the ServerKeyExchange refuse what the key agreement
would refuse anyway, with the same alert; what they add is the order. They
come before the signature is verified, so a malformed point under a bad
signature is `illegal_parameter`, not `decrypt_error`, and that is what
their plants are seen to fail on.

## The TLS 1.2 server

A server context enables TLS 1.2 with `GTLS_ContextConfig::versions`, beside
TLS 1.3 or alone, under the same rules as a client's (the stream interface
only; `GCERT_SIG_ECDSA_SHA512` only with 1.2 alone). Its `tls12_suites` are
the ones it accepts, in its own order, which wins. With 1.2 alone, some suite
must pair with a listed scheme and with the key of one of its identities, or
no client could complete. A server's `sig_algs_cert` is the list a client's
chain is held to when it asks for one, under either version.

**The version.** `supported_versions` governs when it is there: 1.3 if the
client offers it and the server enables it, else 1.2 on the same terms. A
hello without it is a 1.2 hello if its legacy version is 1.2 or above. No
version in common is `protocol_version`; a second ClientHello, after a
HelloRetryRequest (which means 1.3), that would settle on 1.2 is
`illegal_parameter`. A server that enables both therefore answers 1.3 to
every client that offers it, and 1.2 to one that offers only 1.2, with the
downgrade sentinel of RFC 8446 section 4.1.3 in the last eight bytes of its
random; a 1.2-only server writes none. `gtls_conn_version` reports 0x0303
from the moment the ServerHello is built. Compression: a server without 1.2
requires exactly the null method before anything else, as it always did; one
with 1.2 judges by the version the hello settles on: null among the client's
methods for 1.2 (RFC 5246 section 7.4.1.2), exactly null for 1.3.

**What the hello must carry.** `extended_master_secret` (RFC 7627 section
5.3 lets a server abort a full handshake without it); the renegotiation
signal, either the empty `renegotiation_info` or
`TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 section 3.6; with both, the
extension governs, and it must be empty); `supported_groups`, since every
suite here is ECDHE and RFC 8422 section 5.1 forbids an ECC suite the server
cannot hold to the client's curves; and `signature_algorithms` (RFC 9155
section 2). Missing, each is `GTLS_ERR_UNSUPPORTED` with
`handshake_failure`. A hello without the extensions field at all is
accepted as one (RFC 5246 section 7.4.1.2 requires it) and so is refused for
what it lacks, with `handshake_failure` at a server with 1.2 and
`protocol_version` at one without, never as a truncation.
`ec_point_formats`, when sent, must include uncompressed. What 1.3 alone defines (`key_share`, `pre_shared_key`,
`psk_key_exchange_modes`, `early_data`, `cookie`, `post_handshake_auth`) is
ignored, as a 1.2 server ignores any extension it does not know: refusing
them would refuse the dual clients 1.2 exists to serve. Nothing is early
data. A ticket in `session_ticket` may resume the session (see
[TLS 1.2 resumption](#tls-12-resumption)); in a full handshake the session id
sent back is empty, since no session id is kept to resume. `TLS_FALLBACK_SCSV` is ignored as an unknown suite: RFC 8996 section 1.1
retires it in favor of the downgrade sentinel, which this server writes.

**The joint choice.** The group is the first of the server's that the client
offered. The identity, the suite and the scheme are chosen together, because
a 1.2 suite names the kind of key that signs. The candidates are the
identities whose names match the client's `server_name` exactly, then those
a wildcard serves, then the default, as under 1.3 (and as there, never the
default for a name sent under `strict_server_name`); a set none of which can
serve gives way to the next. Within a set the server's suites are walked in
its order, and the first that some candidate (in configured order) can serve
is taken: the key must be of the suite's kind, an ECDSA key's curve must be
among the client's groups (RFC 8422 section 5.1.3), and the scheme is the
first of the server's own list that the client offered and the key can make
as 1.2 reads it, which is never MD5, SHA-1 or SHA-224. Under 1.2 an ECDSA
code names the hash alone, so a P-384 key signs with 0x0403 when that comes
first. With more than one identity, one whose chain the client listed the
signatures of (`signature_algorithms_cert`, else `signature_algorithms`) is
preferred, and failing that, any; with one identity the list decides nothing
and is not read. Each signature on a chain is mapped to a scheme under both
versions' readings once, when the context is made. A self-issued
certificate at the top of a chain is taken for the anchor and left
unchecked; one below the top (a key rollover) is checked like any link, and
a signature no scheme names is listed by nothing, even by a client that
lists 0x0000. ALPN and the `server_name` acknowledgement are as under 1.3.

**The flight and the states.** ServerHello, Certificate, ServerKeyExchange
(a fresh point on the group, signed over both randoms and the parameters,
RFC 8422 section 5.4) and ServerHelloDone go out together in the clear; then
`S_WAIT_CKE`. The ClientKeyExchange must carry a point of exactly the group's
length and form (`illegal_parameter`); the premaster secret, the extended
master secret over the session hash (the transcript through
ClientKeyExchange) and both directions' keys follow, and the premaster
secret is wiped. Then `S_WAIT_CCS12`, where only the client's
ChangeCipherSpec may come (a message there, or anything after the
ClientKeyExchange in its record, is `unexpected_message`), and which alone
switches the read keys; then `S_WAIT_FIN12` for the client's Finished under
them. A Finished that verifies is answered with a NewSessionTicket when the
hello asked for one (sealing the master secret; see
[TLS 1.2 resumption](#tls-12-resumption)), the server's ChangeCipherSpec and
its Finished under its own keys; then the master secret is wiped, since the
ticket holds its own copy and the server keeps no other, and the connection is
connected. `test_state` counts the
three states with the rest, and so does the fuzz-seed denominator. A server
that asks for the client's certificate adds a CertificateRequest to the
flight and two states
([TLS 1.2 client authentication](#tls-12-client-authentication)).

**After the handshake** it is the client's rules, seen from the other side:
every record says 1.2, alert levels count from the ServerHello on, and the
key-usage close ends the connection where 1.3 would update. A ClientHello
asks to renegotiate, which this server never does: it is answered with a
warning `no_renegotiation` (RFC 5246 section 7.2.2 defines it for a server
answering a ClientHello after the handshake; RFC 5746 sections 4.3 and 5
recommend refusing to renegotiate at all) and discarded unread, so
that a malformed one costs its sender no more than a well-formed one, up to
`max_renegotiations`, past which it is `GTLS_ERR_LIMIT` with
`unexpected_message`. The count is readable, `gtls_conn_renegotiation_attempts`,
from the feed that delivered the attempt's last byte (once, however many
feeds it came in) on, and after a failure (where it stops at the cap plus
one), so a caller can end
the connection at the first one where its own protocol forbids renegotiation:
HTTP/2 over TLS 1.2 "MUST treat a TLS renegotiation as a connection error"
(RFC 9113 section 9.2.1), and a refused attempt is the only renegotiation a
peer can make here. The warning is owed, never sent, until the server's own
ChangeCipherSpec and Finished have gone: a client's Finished and a
renegotiating ClientHello can arrive in one feed, and the warning then follows
the server's flight, sealed under its keys (the client's warning has the same
rule, though a HelloRequest it answers can only come after its flight). Any
other handshake message is `unexpected_message`.
A NewSessionTicket goes out in the handshake or not at all (see
[TLS 1.2 resumption](#tls-12-resumption)); `gtls_server_issue_tickets` on a
1.2 connection is `GTLS_ERR_INVALID`.

**The scripted client.** `tests/sim.h` has a TLS 1.2 client built from this
library's own key schedule and record functions, as the scripted server is,
that answers a server's flight from a ClientHello the test builds, with a
knob per defect. `test_server12` runs every suite, group, scheme and key kind
in loopback with this library's client, the choice and the hello's rules,
and the client's flight record by record; `test_server12sim` runs every row
of the server's table against the scripted client, each with the alert seen
on the wire, the sentinel included as a real downgrade.

The point checks of the ClientKeyExchange refuse what the key agreement
would refuse anyway, with the same alert, and unlike the client's they come
before nothing that could tell the two apart, so no plant of theirs can be
seen to fail; the tests pin the refusal of every malformed shape either way.

## TLS 1.2 client authentication

The configuration, the identity rule, the chain check, the policy callback,
the results and the alerts are client authentication's under TLS 1.3
(`context.h`); what follows is what TLS 1.2 changes (RFC 5246 sections
7.4.4, 7.4.6 and 7.4.8).

**The request.** A server with a `client_auth` mode builds its TLS 1.2
CertificateRequest once, when the context is made, beside the TLS 1.3 one:
`certificate_types` from its `sig_algs` (rsa_sign when a scheme fits an RSA
key under 1.2, ecdsa_sign when one fits a P-256 or P-384 key or Ed25519,
which RFC 8422 section 5.5 puts under ecdsa_sign), `sig_algs` without its
ML-DSA schemes as `supported_signature_algorithms`, and the same `certificate_authorities` as
1.3's, under the same limit. It goes after the ServerKeyExchange, in full
handshakes only: a resumption asks for nothing.

**The server's states.** `S_WAIT_CERT12` takes only the client's Certificate.
An empty one under `GTLS_CLIENT_AUTH_REQUIRE` is `GTLS_ERR_CERT_REQUIRED`
with `handshake_failure` (RFC 5246 section 7.4.6; TLS 1.3 has its own
alert); under `GTLS_CLIENT_AUTH_REQUEST` the client has declined. A chain gets
the TLS 1.3 check, the leaf's key read under 1.2's scheme rules, and is held
to `sig_algs_cert` (1.2 has one list on the wire, so that list is the one the
request sends, and a server that narrows `sig_algs_cert` still refuses what
it would refuse under 1.3). After the ClientKeyExchange comes
`S_WAIT_CV12` when a chain came, where a ChangeCipherSpec is
`unexpected_message`, as is a CertificateVerify after an empty Certificate.
The CertificateVerify's scheme must be one the server's `sig_algs` lists,
which never holds MD5 or SHA-1 (RFC 9155 section 5: such a scheme is
`illegal_parameter`, and the listing check is what refuses it), and one the
leaf's key can make; its signature is checked over every handshake message
from the ClientHello to the ClientKeyExchange, as sent. The policy callback
runs once the client's Finished has verified, before the NewSessionTicket and
the server's Finished.

**The client.** A CertificateRequest is taken in `WAIT_SHD`, once; it may
share a record with the ServerHelloDone. The identity rule reads the request
under 1.2: an identity's key fits when its type is in `certificate_types`
and some scheme of the client's own `sig_algs` that the request lists fits
the key under 1.2 and the key can make; its chain fits when every signature
on it is in `supported_signature_algorithms`; filters always fit. At the
ServerHelloDone the client first runs its policy callback on the server's
chain, so that its certificate never goes to a server it refuses, then sends
its Certificate (the chain, or none), its ClientKeyExchange, its
CertificateVerify, its ChangeCipherSpec and its Finished. The extended master
secret's session hash runs through the ClientKeyExchange and so covers the
client's Certificate (RFC 7627 section 3); the Finished covers the
CertificateVerify.

**The bytes signed.** 1.2's CertificateVerify signs the handshake messages
themselves, not a hash of them, so both ends keep them: a server from the
ClientHello of a full handshake in which it will ask, a client from its
ClientHello when it has an identity and TLS 1.2 enabled. The buffer is
capped at `max_handshake_total` plus twice `max_output_bytes`, and it is
dropped, and wiped, as soon as it cannot be needed: at a 1.3 ServerHello or
HelloRetryRequest, a resumed 1.2 ServerHello, a ServerHelloDone with no
request, an answer without a chain, once the CertificateVerify is made or
checked, on failure, and when the connection is freed.

**Tickets.** A server with a mode acknowledges `session_ticket` as any
other, and the ticket of an authenticated client carries its identity, as
under TLS 1.3 ([A client's identity](#a-clients-identity)); one whose client
declined gets an ordinary ticket, which resumes without a request under
`GTLS_CLIENT_AUTH_REQUEST`, reported as `GTLS_CLIENT_AUTH_NOT_REQUESTED`, and
is passed over under `GTLS_CLIENT_AUTH_REQUIRE`. A resumed identity is
installed at the ClientHello and reported, after the caller's policy has seen
it again, at the client's Finished.

## TLS 1.2 resumption

TLS 1.2 resumes by RFC 5077 ticket in both roles, and a client also resumes by
the session id of a server that sends no ticket (RFC 5246 section 7.3). The
handshake that resumes is the abbreviated one: ClientHello; ServerHello, the
server's ChangeCipherSpec and Finished; the client's ChangeCipherSpec and
Finished. There is no Certificate and no key exchange, and the traffic keys are
the session's master secret over the two new randoms. Every master secret
here is an extended one (RFC 7627), since a 1.2 handshake without the
extension is refused, which is what RFC 7627 section 5.3 asks of a resumption.

**The session.** A 1.2 `GTLS_Session` (`GTLS_SessionInfo::version` 0x0303)
holds the master secret, the suite, the server name and the ALPN protocol, and
the ticket or, without one, the session id. A full handshake keeps the session
from the NewSessionTicket, or, when there is none and the server's session id
is not empty, a session-id session with `GTLS_SESSION12_ID_LIFETIME` of life. An
abbreviated handshake keeps a new session only from a NewSessionTicket sent in
it (a renewal, RFC 5077 section 3.4; this library's server sends none), and
an empty ticket keeps nothing. The ticket's lifetime is the server's
hint, at most seven days, or `GTLS_SESSION12_ID_LIFETIME` when the hint is 0.
The session blob carries the version, and a blob of the layout before TLS 1.2
sessions is refused.

**The client.** A 1.2 session is offered on a context with TLS 1.2 (its suite
must be one the connection offers). A ticket goes in `session_ticket` with a
fresh random 32-byte session id, so that the echo of that id is the
acceptance (RFC 5077 section 3.4). A session-id session sends the id the
server issued. A hello that also offers 1.3 carries the 1.2 offer and no PSK,
and a HelloRetryRequest drops it. A ServerHello that echoes the id resumes, and
must name the session's suite and must not acknowledge `server_name`. Its ALPN
protocol is any the hello offered, or none: on resumption the previous one is
irrelevant (RFC 7301 section 3.1), and the connection reports the one selected
now, as does a ticket that comes in that handshake. Any other ServerHello is a full handshake, which is the
fallback. The client's ChangeCipherSpec and Finished go only after the
server's Finished has verified.

**The server.** It keeps no session ids: its session id in a full handshake is
empty. With a keyring holding a key that seals now and a `ticket_count` above
0, it acknowledges `session_ticket` to a client that sent the extension. It
then sends one NewSessionTicket, whatever the count above 1, after the client's
Finished and ahead of its own ChangeCipherSpec, with a lifetime hint of
`ticket_lifetime`. The ticket seals the master secret, suite, server name and
ALPN protocol under the TLS 1.3 keyring, in a state that says 1.2, so a 1.3
ticket never resumes 1.2 and a 1.2 ticket never resumes 1.3. A ticket that
cannot be sealed by then (its key ran out) or that is over the connection's
`max_ticket_bytes` is sent empty, which RFC 5077 section 3.3 allows. A ticket
in a 1.2 ClientHello resumes when all of these hold:
- it opens under an unexpired key, as a 1.2 state whose session had an
  extended master secret (RFC 7627 section 5.3);
- it was issued no later than now;
- it is younger than its own lifetime and than the server's current
  `ticket_lifetime`;
- its suite is one the client offers and the server enables;
- it was issued for the same server name (or none for none);
- the ALPN protocol the new hello selects (judged without an alert, so a hello
  that does not resume meets the full handshake's refusals in their order) is
  the ticket's, or none for none. This is the server's policy, stricter than
  what RFC 7301 section 3.1 asks of a client, which accepts any protocol it
  offered on a resumption.
Anything else is a full handshake, never an alert. The abbreviated ServerHello
echoes the client's session id and acknowledges neither `server_name` (RFC
6066 section 3) nor `session_ticket`: no ticket is renewed, since a renewed
ticket would carry a session past the age its first allowed. The identity is
the one the server name selects, as for a 1.3 resumption, and is what
`gtls_conn_identity` reports. It signs nothing.

**Forward secrecy, and the keys.** An abbreviated handshake makes no new
ECDHE, so its forward secrecy is the ticket key's. Whoever holds a key that
sealed a ticket can open the ticket, take the master secret, and read the
connection it came from and every connection resumed from it. RFC 9325 section
3.4 is written for exactly this: ticket keys changed regularly (its example is
once a week) and old ones destroyed at the end of their validity, ticket
validity limited, and no resumption of a session older than two key-rotation
periods. The ticket's lifetime and `ticket_lifetime` bound the age of a session
a server resumes, and the keyring's windows bound how long a ticket opens at
all. So rotate the keys regularly, weekly or sooner, and destroy a key once the
tickets it sealed have run out: the window of the oldest key the server holds is the bound on how old a
resumable session can be. A session-id session is the server's own affair;
this server issues none.

## Known answers and the seams

RFC 8448 is downloaded once by `tools/fetch.sh`, checked against its SHA-256
pin, committed under `tests/data/rfc8448/`, and parsed by
`tools/extract-rfc8448.py` into `simple-1rtt.vec` and `hrr.vec`. **No value in
those files was typed.** `make check-foundation` re-runs the extractor offline
and fails if a committed vector differs, or if the pin in either script is not
the text's digest. The self test's two constants and the fuzz seeds are
generated from the same vectors.

The tests drive the connection with the RFC's ClientHello and ephemeral keys,
through two seams declared only in `src/client/client_internal.h` and so
neither exported nor reachable by a caller:

1. `gtls_conn_start_raw` hands over a ClientHello this library did not build,
   because the trace's is not the one it builds (the trace offers extensions
   this library does not), and the transcript hash depends on every byte.
2. `gtls_conn_set_hooks` lets a test supply the random source and the verdict
   on the chain. The trace's certificate is a 1024-bit RSA key in a
   certificate whose basicConstraints says it is not a CA; `certificate`
   refuses both, correctly, and `test_rfc8448` shows that the default does
   refuse this certificate (`Rfc8448Chain.TheRealCheckRefusesTheRfcsCertificate`).
   Everything else in the handshake, including verifying the trace's
   CertificateVerify with its 1024-bit key, is the shipped code. The verdict
   stands in for the whole default check, `signature_algorithms_cert`'s
   included: that check reads the path the default check validated, and a
   test that replaces the default check has no such path. Every test of
   `signature_algorithms_cert` runs the default check.

The server is checked against the same traces the other way round, through a
third seam (`gtls_conn_set_server_hooks`, also internal): RFC 8448's
certificate is a 1024-bit RSA key whose private half the RFC does not print,
its CertificateVerify is an RSA-PSS signature with a salt this library cannot
be told to reuse, and its EncryptedExtensions carries extensions a server does
not send. So the test supplies the RFC's chain in place of an identity's, a
signer that **checks the RFC's signature against the content the server built**
(under the RFC's public key) and hands it back, and the RFC's extensions to put
first. Fed the RFC's ClientHello with the RFC's random and ephemeral key
scripted, the server's ServerHello, its flight, every secret, and then as
records (the ServerHello as a plain record, the flight as one protected one,
its application data and its `close_notify` at the sequence numbers the trace
used) are the trace's byte for byte. The client is fed the trace's server
records and produces the trace's ClientHello record, its Finished record, its
data and its alert.

**RFC 8448's 0-RTT trace** (section 4, the resumed handshake with early data) is
read by the same extractor into `resumed.vec`. The early secret, the transcript
hash it is derived over (which has to be the whole ClientHello, binders
included, and the test says that hash is not the one over the hello cut before
them), `client_early_traffic_secret`, its key and IV, the sealed early record
and the sealed `EndOfEarlyData` (the second record under that key) are the
trace's, byte for byte, and the server opens them with the keys it derives. A
label of another name, a secret over another range of the transcript, or a
sequence number that does not start at 0 changes the bytes and fails the same
tests.

Negative handshakes use a simulated server (`tests/sim.h`) that builds real
chains in memory and signs with Ed25519. It derives its schedule with this
library's own functions, which is safe because the schedule is the part the
RFC vectors check. The loopback tests (`tests/loop.h`) need no simulation: a
real client and a real server, joined by a pump that carries bytes in pieces of
any size, on credentials `certificate` really validates (`tests/data/pki`).
The independence of a check from the code it checks is kept where it matters:
the nonce and the next traffic secret are re-derived in the tests from
`security`'s AEAD and HKDF directly.

## Controls

Every gate is seen to fail against a planted defect before it is believed.
`tools/controls.sh` plants each one, one at a time, in a scratch copy of the
tree and requires the named test to fail: the `Finished` check, the
CertificateVerify check, the downgrade check, the host check, the purpose
check, the label of a traffic secret, the HelloRetryRequest restart of the
transcript, the message-size cap, the wipe on failure, the epoch rule, and, for
the record layer and the server, the nonce (and its byte order), the label of the next
traffic secret, padding (stripped, and capped), the sequence limit, the
authentication of a record, the size cap, truncation, the dummy-record limit,
the answer to a KeyUpdate, the automatic update, the alert on a bad record, the
ALPN overlap, the SNI match, the client's Finished, a second retry, the PSK and early-data rules,
the version check, and the key-fits-scheme choice; and, from review, the
server-name settings (an unrecognized name refused, a recognized one never
given the default under either version, a resumption credited to the name's
identity, a hello without a name served by default and refused when required,
with each version's alert, a client context that sets either, the name's
trailing dot, an IP literal, an extension that names no host, identity names
and both settings with no named identity refused, a refused name readable,
a retry compared before the name, and a ticket never opened for a refused
name), the
plaintext-alert rules, the fragments rule, KeyUpdate's record and its answers
(and the run an empty record does not end), the caps on empty records and on
ignored warnings,
the key of a server's alert, the client's dummy record, ALPN names compared by
their bytes, what a second ClientHello may change, a context's checks on a chain,
which identity a name picks, the wire's room for a record, and the result of an
allocation failure; and for tickets, the binder (its check, its length, the transcript
it covers), the key name, expiry and choice of a ticket key, the freshness
arithmetic (lifetime, window, `age_add`, a ticket from the future), each of the
checks that passes a ticket over (name, ALPN protocol, suite, `psk_dhe_ke`,
the retry's suite), the suite the ticket chooses, the abbreviated flight (no
Certificate; no signature scheme needed), the number and the nonce of the
tickets, the client's binder (first hello and retry), the age it reports, the hash
it drops an offer for, what it takes of a ServerHello's PSK, what a session is
bound to, and every check of a session blob and of a ticket configuration;
and for the TLS 1.2 client, each check of the ServerHello (its legacy
version below 1.2 and above it, both sentinels, early data, a
ChangeCipherSpec ahead of it, suite, compression, the extension set,
ALPN and `server_name` not offered, `supported_versions` to a 1.2-only
client, both halves of the extended master secret and of
`renegotiation_info`, point formats, the name's empty body, the session id),
the 1.2-only extensions on the 1.3 path, the leaf's fit to the suite, each
check of the ServerKeyExchange (the curve offered, the point's length and
form on each of the three curves, the scheme offered and fitting, both
halves of the ECDSA leaf's curve, the signature and the randoms it covers),
the end of the record that carries
ServerHelloDone, the session hash, the wipes of the premaster and master
secrets, the server's Finished, the ChangeCipherSpec's state and its sending,
the record version, the HelloRequest rules (ignored in every handshake state,
answered, deferred at a full output and kept off the key's last number, every
one counted and capped), the warning alerts 1.2 ignores and the ones it does
not (their level, their types, before the ServerHello and not after a
retry, their cap), the key-usage close (deferred at a full output, sent on a
write of nothing, and at a key with no number left a limit and a closed end
from a write and from a close), the 1.2 seal, `signature_algorithms_cert`
(and the issuer curve each 1.3 ECDSA scheme names, over test chains whose
curve and hash disagree), and the context's rules (the message interface, a
server, QUIC, ECDSA with SHA-512 and only in a 1.2-only context, the
handshake-scheme rule, a session offer, 1.2 suites without 1.2, and the
suite-scheme pairing); and for the TLS 1.2 server, the version rules (the
legacy version, `supported_versions` over it, no 1.2 after a retry), each
requirement of the hello (extended master secret, the renegotiation signal
and its empty value, point formats, compression), both halves of the
sentinel (written by a dual server, not by a 1.2-only one), each part of the
joint choice (the suite and group offered, the key's fit to the suite, both
ECDSA curves, the scheme offered and fitting, the preferred chain and the
version its signatures are read under, the list left unread with one identity, the name's acknowledgement), the
ServerKeyExchange's randoms, the ClientKeyExchange's key agreement, the
session hash, the read half of the key block and the write key's limit, both
Finished labels, the client's Finished check and the transcript the server's
covers, the wipes of the premaster and master secrets, the message each
waiting state takes (and none where the ChangeCipherSpec is due), the
ChangeCipherSpec's state and the end of the ClientKeyExchange's record, the
alert levels at a server, the renegotiation refusal and its cap, any other
post-handshake message, `gtls_server_issue_tickets` on a 1.2 connection, and
each condition a 1.2 ticket is issued, offered, accepted or passed over under
(the version binding, the age and both lifetimes, the suite offered and
enabled, the name, the ALPN protocol, the ticket count, a key that seals now,
the limit and the empty ticket), the abbreviated flight (the echoed session id,
the master secret, no `server_name` acknowledgement and no renewal) and the
client's acceptance of it (the echo, the suite, the ALPN protocol, the name);
and for revocation, the offer in every hello, the check at each version's
possession point, the issuer each staple is checked against (the
intermediates' order, and an intermediate's staple not judged against the
leaf), an unsatisfactory staple refused under soft, must-staple (honored,
whichever source decided, and a delegated responder's status from the store
counted for the staple), each rule of a TLS 1.2
CertificateStatus (the acknowledgement, once, never before the Certificate)
and the acknowledgement's empty body, leaf scope (passed to the check, and
the outcome that says what it left out), both modes on no evidence (hard
refuses, a zeroed context connects), the context's refusals (a server's
before its values are judged), must-staple's unchecked cases (a staple
the budget left unjudged, or one waiting on its responder, is unchecked,
not bad, and the leaf's outcome says which), the summary (partly checked, a bad staple), the report
zeroed when the check itself fails and shown to the policy callback, and
the wipes of the kept staples and of the parsed path.
A planted copy that does not compile has caught nothing, and `controls.sh` says
so rather than counting it. The one check on a ticket with no plant is the AEAD
tag: `security` wipes the plaintext of a ciphertext whose tag fails, so the
strict decode of the state refuses it with the check removed or not. A test
pins that dependency (each of the three AEADs this library uses returns an
error and zeroes its output on a bad tag) and the tests that change every bit
of a ticket exercise the check, but no plant can be seen to fail. The decode's
bounds checks on a short authentic state are the same kind: removed, the state
is still refused (the later checks catch an over-read), and only a memory
checker sees the read; their plants run the test under Valgrind.

For the TLS 1.2 checks the same rule is set out item by item below: each check,
the plants that remove it, and the test that fails when they do. A test named
`Failures12/X` is the `X` case of `Matrix/Failures12.FailWithTheirOwnResultAndAlert`
in `testNegative12`; `AbbreviatedFailures/X` is the same in `testResume12`.
Every name in the middle column is a row of `tools/controls.sh`, which
`make check-controls` plants one at a time and requires its test to fail with
the plant in place. That gate is not part of `make test`, which checks only
that each plant still applies; every row of the table was caught in a full
run of it on 2026-12-05, built with GCC 16.2.0, but the attempt count's and
the server-name settings' (2026-12-10), and the hybrid groups' below
(2026-12-10, and SecP384r1MLKEM1024's 2026-12-25), whose plants were run by
name, and caught, when they were added.

A plant marked *same edit as* another makes the same change to code that both
roles or both flows run (the shared secret's point check, the table of
ignorable warnings, the one handler of a state); it is a row of its own so that
each test that must catch it is seen to. Where each role also reaches that code
from a call site of its own, the call site has its own plant: the point checks
are `tls12-ske-shared-secret` in the client and `server12-cke-shared-secret` in
the server. The warning table and the state handlers have no such site.

| Check | Plants | Test that catches it |
|---|---|---|
| Extended master secret: offered, required and empty from a server, required and empty from a client, acknowledged, and the derivation | `tls12-hello-ems`, `tls12-ems-required`, `tls12-ems-empty`, `server12-ems-required`, `server12-ems-empty`, `server12-hello-ems`, `tls12-ems-label`, `tls12-ems-seed`, `tls12-session-hash`, `server12-session-hash` | `Handshake12.TheClientHelloOffersExtendedMasterSecretAndAnEmptyRenegotiationInfo`; `Failures12/NoExtendedMasterSecret`, `/ExtendedMasterSecretWithABody`; `Matrix12Server.TheClientHellosRequirementsAgainstTheScriptedClient`; `Server12Hello.WhatA12HelloMustCarry`; `Server12Flight.AnRsaServerAnswersWithTheWholeFirstFlight`; `Schedule12Nist.Acvp*`; `Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind`; `Server12Loopback.EverySuiteGroupSchemeAndKeyKind` |
| A session without it is not resumed, stored or sealed | `server-resume12-ems`, `session12-ems`, `ticket12-ems-read`, `ticket12-seal-ems` | `Fallbacks12/ASessionWithoutExtendedMasterSecret`; `SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest`; `Ticket12.AnAuthentic12StateTheSealerWouldNotHaveWrittenIsRefusedAtEveryLength`, `Ticket12.SealingRefusesA12StateItCannotEncode` |
| The downgrade sentinel, read by the client (1.1's always, 1.2's by a dual client only) | `tls12-downgrade-sentinel`, `tls12-sentinel-tls11`, `tls12-sentinel-tls12`, `tls12-sentinel-gate` | `Failures12/Tls11SentinelToADualClient`, `/Tls11SentinelToATls12OnlyClient`, `/Tls12SentinelToADualClient`; `Failures12.TheTls12SentinelIsNoDowngradeForATls12OnlyClient` |
| The downgrade sentinel, written by a dual server and not by a 1.2-only one | `server12-sentinel`, `server12-sentinel-only-dual` | `Matrix12Server.SentinelADualServerWritesItAndADualClientRefusesIt`, `Matrix12Server.NoSentinelFromA12OnlyServer` |
| A HelloRequest: ignored in every handshake state under a cap of its own, answered with `no_renegotiation` after it (deferred at a full output, never on the key's last number), capped | `tls12-hello-request-ignored`, `tls12-hello-request-ignored-in-fin`, `tls12-hello-request-counted`, `tls12-no-renegotiation-warning`, `tls12-noreneg-deferred`, `tls12-noreneg-flushed`, `tls12-noreneg-not-last`, `tls12-renegotiation-cap` | `Records12.AHelloRequestInEveryHandshakeStateIsIgnored`, `Records12.HelloRequestsIgnoredDuringTheHandshakeHaveACapOfTheirOwn`, `Records12.AHelloRequestAfterTheHandshakeIsAnsweredWithAWarningUpToTheCap`, `Records12.ANoRenegotiationTheOutputHasNoRoomForWaitsForTheNextFlush`, `Records12.NoNoRenegotiationTakesTheKeysLastRecordNumber` |
| A peer's warning `no_renegotiation` is fatal in both roles | `tls12-warning-no-renegotiation`, `server12-warning-no-renegotiation` (same edit as `tls12-warning-no-renegotiation`) | `Records12.AlertsUnderKeysFollowTheLevelRules`; `Server12ClientFlight.AWarningTheServerCanIgnoreIsIgnored` |
| A server refuses a renegotiating ClientHello with a warning, up to a cap | `server12-renegotiation-refused`, `server12-renegotiation-cap`, `tls12-noreneg-after-flight` | `Server12After.AClientHelloIsRefusedWithAWarningAndCountedUpToTheCap`, `Server12After.ARenegotiationInTheFeedThatFinishesWaitsForTheServersFlight` |
| The count of refused attempts is kept and readable in both roles, from the first and after a failure, and is of attempts after the handshake only (a client's ignored HelloRequests are not attempts) | `server12-renegotiation-counted`, `renegotiation-attempts-read`, `tls12-renegotiation-counted`, `tls12-ignored-not-attempts`, `renegotiation-attempts-read-client` (same edit as `renegotiation-attempts-read`) | `Server12After.TheCountOfAttemptsIsReadableFromTheFirst`, `Records12.OnlyHelloRequestsAfterTheHandshakeAreCountedAsAttempts` |
| The key-usage limit: full handshake and resumed, in both roles, and the close it sends | `tls12-write-key-limit`, `resume12-write-key-limit`, `server12-write-key-limit`, `tls12-write-limit-close`, `tls12-seal-seq-limit`, `tls12-open-seq-limit` | `Records12.AtTheKeyUsageLimitTheClientSendsCloseNotifyAndTheWriteIsALimit`; `Resume12.ResumedTheClientsWriteKeyHasTheKeyUsageLimit`; `Server12After.TheKeyUsageLimitClosesTheServersSide`; `Record12.TheCounterAtItsLimit*` |
| `renegotiation_info`: offered empty, required and empty from a server; the client's extension or SCSV required, its value empty, the answer sent | `tls12-hello-renegotiation-info`, `tls12-renegotiation-info-required`, `tls12-renegotiation-info-empty`, `server12-renegotiation-signal`, `server12-renegotiation-scsv`, `server12-renegotiation-empty`, `server12-hello-renegotiation-info` | `Handshake12.TheClientHelloOffersExtendedMasterSecretAndAnEmptyRenegotiationInfo`; `Failures12/NoRenegotiationInfo`, `/RenegotiationInfoNotEmpty`; `Matrix12Server.TheClientHellosRequirementsAgainstTheScriptedClient`, `Matrix12Server.TheRenegotiationScsvAloneConnectsAndIsAnsweredWithTheExtension`; `Server12Hello.WhatA12HelloMustCarry` |
| What the ServerKeyExchange signature covers (both randoms, the parameters), read and written | `tls12-ske-signature`, `tls12-ske-signed-randoms`, `tls12-ske-signed-client-random`, `tls12-ske-signed-server-random`, `tls12-ske-signed-params`, `server12-ske-signed-randoms`, `server12-ske-signed-client-random`, `server12-ske-signed-server-random`, `server12-ske-signed-params` | `Failures12/Sign*`; `Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind`; `Server12Flight.ThisLibrarysClientAcceptsTheFlight` |
| The signature scheme offered and fitting the key | `tls12-ske-scheme-offered`, `tls12-ske-scheme-fits`, `server12-scheme-offered`, `server12-scheme-fits` | `Failures12/UnofferedScheme`, `/SchemeNotFittingTheKey`; `Matrix12Server.OnlyMd5AndSha1SchemesFindNothing`; `Server12Flight.EachKeyKindSignsItsSuitesKeyExchange` |
| Curve and suite fit: the leaf to the suite, the curve offered, an ECDSA key's curve, the suite and group offered | `tls12-leaf-fits-suite`, `tls12-ske-curve-offered`, `tls12-ske-ecdsa-curve`, `tls12-ske-ecdsa-curve-p256`, `tls12-suite-offered`, `server12-key-fits-suite`, `server12-ecdsa-curve-p256`, `server12-ecdsa-curve-p384`, `server12-suite-offered`, `server12-group-offered` | `Failures12/*LeafWithA*Suite`, `/UnofferedCurve`, `/EcdsaKeyOnACurveNotOffered`, `/P256KeyOnACurveNotOffered`, `/*Suite`; `Server12Flight.EachKeyKindSignsItsSuitesKeyExchange`, `Server12Flight.EverySuiteAndGroupTheClientNamesAlone`; `Server12Hello.WhatA12HelloMustCarry`; `Server12Choice.AP384KeyNeedsP384AmongTheClientsGroups` |
| Point validation: length and form on each curve, on the curve, not of small order, in both roles | `tls12-ske-x25519-length`, `tls12-ske-p256-length`, `tls12-ske-p384-length`, `tls12-ske-shared-secret`, `tls12-ske-point-on-curve`, `server12-cke-shared-secret`, `server12-cke-point-on-curve` (same edit as `tls12-ske-point-on-curve`) | `Handshake12.AServerKeyExchangePointOfTheWrongLengthOrFormIsRefusedBeforeItsSignatureIsRead`; `Failures12/X25519AllZero`, `/P256OffTheCurve`; `Matrix12Server.ABadClientKeyExchangePointIsIllegal`; `Server12ClientFlight.APointOfTheWrongShapeIsIllegal` |
| The PRF and its labels | `tls12-prf-chaining`, `tls12-key-expansion-label`, `tls12-ems-label`, `tls12-finished-label`, `tls12-server-finished-label`, `server12-client-finished-label`, `server12-server-finished-label` | `Schedule12Nist.*`; `Traces/Schedule12Trace.Keys*`; `Server12Loopback.EverySuiteGroupSchemeAndKeyKind` |
| The key block: its seed, each slice, which half each end reads and writes | `tls12-key-block-seed-order`, `tls12-key-split`, `tls12-key-block-client-key`, `tls12-key-block-client-iv`, `tls12-key-block-server-iv`, `tls12-gcm-salt-length`, `tls12-chacha-iv-length`, `tls12-install-key-direction`, `tls12-install-iv-direction`, `tls12-key-direction`, `resume12-key-direction`, `server12-read-key-half` | `Traces/Schedule12Trace.Keys*`; `Traces/Record12Trace.EveryRecordOpens*`; `Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind`; `Resume12.ATicketResumesInAnAbbreviatedHandshakeForEverySuite`; `Server12Loopback.EverySuiteGroupSchemeAndKeyKind` |
| The nonce: GCM's salt and explicit part (written from the sequence number, read from the record), ChaCha20's XOR | `tls12-gcm-salt`, `tls12-explicit-from-seq`, `tls12-explicit-read`, `tls12-chacha-nonce-xor` | `Traces/Record12Trace.EveryRecordOpens*`; `Record12.TheExplicitPart*`; `Record12.AnExplicitPartThatIsNotTheSequenceNumberOpens` |
| The additional data: sequence number, type, version, length | `tls12-aad-seq`, `tls12-aad-type`, `tls12-aad-version`, `tls12-aad-length` | `Traces/Record12Trace.EveryRecordOpens*`, `Traces/Record12Trace.EveryByteFlipped*` |
| ChangeCipherSpec order: none before the ServerHello, none early or twice, alone at the end of its record, sent in place | `tls12-ccs-before-hello`, `tls12-ccs-state`, `tls12-ccs12-record-end`, `tls12-ccs-sent`, `server12-ccs-state`, `server12-message-before-ccs`, `server12-ccs-record-end` | `Failures12.ACcsBeforeATls12ServerHelloIsUnexpected`; `Failures12/Ccs*`; `AbbreviatedFailures/MoreAfterThe*InItsRecord`; `Records12.TheClientsFlightIsPlainKeyExchangeThenChangeCipherSpecThenSealedFinished`; `Matrix12Server.AnEarlyOrSecondChangeCipherSpecIsUnexpected`; `Server12ClientFlight.AChangeCipherSpecOutOfPlaceIsUnexpected` |
| `Finished`: its length, its check, its labels, the transcript it covers | `tls12-finished-length`, `tls12-finished-check`, `tls12-server-finished-check`, `server12-client-finished-check`, `server12-server-finished-transcript`, `resume12-client-finished`, `resume12-client-finished-sender` (and the label plants above) | `Traces/Schedule12Trace.WrongFinished*`; `Failures12/FinishedFlipped`; `Matrix12Server.ABadClientFinishedIsRefused`; `Server12Loopback.EverySuiteGroupSchemeAndKeyKind`; `Resume12.*` |
| The version binding of sessions and tickets: sealed, opened, offered and issued only under their own version | `ticket12-binds-13`, `ticket12-binds-12`, `ticket12-protocol-version`, `ticket12-seal-version`, `session12-version-known`, `session-version-before-length`, `offer12-version`, `offer13-version`, `issue12-version`, `server-resume12-open-version` | `Ticket12.EverySuitesStateComesBackExactlyAndOnlyAsTls12`, `Ticket12.AnAuthentic12StateTheSealerWouldNotHaveWrittenIsRefusedAtEveryLength`, `Ticket12.SealingRefusesA12StateItCannotEncode`; `Resume12.ASessionOfAnotherProtocolVersionIsNotOffered`; `ServerResume12Loopback.ASessionThroughItsBlob*`; `testResume`, `Resume12.*`; `ServerIssue12.One*`; `ServerResume12.*` |
| The suite and group HTTP/2 requires (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, P-256) stay in the defaults | `tls12-h2-suite-default`, `tls12-h2-group-default` | `Context12.Http2NeedsAndHasC02fAndP256AmongTheDefaults` |
| A CBC or `TLS_RSA_*` suite: not configurable, refused when a server chooses one, never chosen by a server that is offered only those | `tls12-suite-known`, `tls12-suite-offered`, `server12-suite-offered-cbc` (same edit as `server12-suite-offered`) | `Context12.TheTls12SuiteListIsCheckedAndBelongsOnlyToATls12Context`; `Failures12/RsaKeyTransportSuite`, `/RsaKeyTransportCbcSuite`; `Server12Hello.WhatA12HelloMustCarry` |

Two of the server's checks have plants that survive, and are left out of the
table for that reason: the length checks on the ClientKeyExchange's point
repeat checks the shared-secret step makes with the same result, so removing
either copy alone changes nothing. The shared-secret plants above are the
control for both.

The hybrid groups' checks, the same way (`testHybrid`; see
[Hybrid key exchange](#hybrid-key-exchange)):

| Check | Plants | Test that catches it |
|---|---|---|
| X25519MLKEM768's order, ML-KEM first in each share and in the secret | `hybrid-order-swapped` (both ends at once, so this library still agrees with itself) | `HybridDefaults.AClientListsBothHybridsFirstAndSharesX25519MLKEM768ThenX25519`, `HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc`, `HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout` |
| The order of the secret's parts, each end alone | `hybrid-client-secret-order`, `hybrid-server-secret-order` | `HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc`; `HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout` |
| The server's encapsulation-key check (FIPS 203 section 7.2) becomes `illegal_parameter` | `mlkem-ek-check-skipped` | `HybridServer.AnEncapsulationKeyThatFailsTheModulusCheckIsIllegalParameter` |
| The client's length check on the server's share (one comparison of the whole, so a share shorter than its ECDH part fails it too), each direction, and its alert | `mlkem-ct-length-longer`, `mlkem-ct-length-shorter`, `mlkem-ct-length-alert` | `HybridClient.EachWrongServerShareLengthIsIllegalParameter` |
| The server's length check on the client's share, each direction | `mlkem-ek-length-longer`, `mlkem-ek-length-shorter` | `HybridServer.EachWrongClientShareLengthIsIllegalParameter` |
| A decapsulation that fails is `internal_error` | `mlkem-decaps-failure-alert` | `HybridClient.ADecapsulationThatFailsIsInternalError` |
| The ECDH part inside a hybrid is checked as for its group, each end | `hybrid-client-ecdh-part`, `hybrid-server-ecdh-part` | `HybridClient.AnEcdhPartTheCurveRefusesIsIllegalParameter`; `HybridServer.AnEcdhPartTheCurveRefusesIsIllegalParameter` |
| The NIST hybrids' order, the point first (both ends at once) | `hybrid-p256-order-swapped` | `HybridClientShares.SecP256r1MLKEM768IsThePointThenTheKeyAndSharesItsP256Key`, `HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc`, `HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout` |
| The default second share, the first ECDH group after a hybrid | `hybrid-default-second-share` | `HybridDefaults.AClientListsBothHybridsFirstAndSharesX25519MLKEM768ThenX25519`, `HybridLoopback.AClassicalOnlyServerTakesTheDefaultClientsSecondShare` |
| At most one hybrid share in a hello, since one decapsulation key is kept | `hybrid-one-kem-share` | `HybridClientShares.TwoHybridSharesInOneHelloAreRefused` |
| A context without TLS 1.3 refuses a hybrid in its list | `hybrid-tls12-context` | `HybridDefaults.AContextWithoutTls13HasNoHybridAndRefusesOne` |
| A TLS 1.2 client takes a ServerKeyExchange only on an ECDH curve | `tls12-ske-hybrid-curve` | `testNegative12`, `*HybridCurve*` |
| A HelloRetryRequest for a group the first ClientHello already shared, either share | `hrr-group-already-shared` | `HybridClientRetry.ARetryForAGroupAlreadySharedIsIllegal` |
| SecP384r1MLKEM1024's ECDH secret is 48 bytes | `p384-hybrid-secret-length` | `HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout` |
| SecP384r1MLKEM1024 uses ML-KEM-1024 | `p384-hybrid-kem-set` | `HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc`, `HybridClientShares.*` |
| SecP384r1MLKEM1024 is a hybrid to every rule that asks | `p384-hybrid-not-a-hybrid` | `HybridDefaults.AContextWithoutTls13HasNoHybridAndRefusesOne` |
| The handshake secret is taken over the whole secret | `schedule-first-32-only`, `schedule-first-64-only` | `HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout`, `HybridClient.AServerThatDisagreesOnlyInTheSecondHalfIsNotAgreedWith` |
| A hybrid is never a TLS 1.2 curve | `hybrid-under-tls12` | `HybridTls12.AServerNeverPicksAHybridForAServerKeyExchange`, `HybridTls12.AServerWithOnlyHybridsInCommonHasNoTls12Group` |
| A server that ranks a hybrid first takes only a hybrid share | `hybrid-preferred` | `HybridServerChoice.AServerThatRanksTheHybridFirstRetriesForIt`, `HybridLoopback.AClientThatSharesOnlyX25519IsRetriedIntoTheHybridByADefaultServer` |
| Both parts of the secret wiped, in each role (the wipe cut to 32 bytes leaves the second part) | `wipe-client-hybrid-partial`, `wipe-server-hybrid-partial` | `HybridClientWipe.*`; `HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout` |
| The same, on failure: at the share, at the `Finished`, at each message of the client's handshake, at each stage of the server's | `wipe-client-hybrid-partial-failure`, `wipe-hybrid-any-message-client`, `wipe-hybrid-any-stage-server` (the same edits, run against those tests) | `HybridClientWipe.EveryFailureAtTheShareLeavesNothing`, `HybridClient.ACiphertextThatDoesNotDecryptFailsAtTheFinishedNotAtTheShare`; `Wipe.NoSecretReachesAFreedBlockWhenTheHandshakeFailsAtAnyMessage`; `WipeStream.AServerThatFailsAtAnyStageHoldsNothingAfterwards` |
| The decapsulation key dropped when a default client is answered in a classical group | `wipe-client-mlkem-dk-classical` (the edit of `wipe-client-mlkem-dk`) | `HybridClientWipe.ADefaultClientAnsweredInAClassicalGroupDropsTheKey` |
| The decapsulation key wiped and freed with the ECDH keys, on failure, and on free; allocated only by a client that shares a hybrid | `wipe-client-mlkem-dk`, `mlkem-dk-wiped-not-freed`, `mlkem-dk-kept-on-failure`, `mlkem-dk-leaked-on-free` | `HybridClientWipe.*`; `HybridDecapsulationKey.*` |
| A ServerHello in a group the client sent no share for (`share_sent`, now over two shares) | `share-group` | `testNegative` |

`make check-controls` runs all of it (slow: it builds a copy per plant; needs
`PREFIX`). `make test` runs `check-controls-anchors`, which needs no build and
fails if a plant's text no longer occurs in the tree exactly once: the code moved
and the plant would otherwise go quietly unmeasured.

The second gate is **interop** (`make check-interop`, `tools/oracle/`): OpenSSL
`s_server` and `s_client` in a podman container, not linked, against
`examples/echo.c` in both roles, over loopback sockets. See below.

## Interop

`tools/oracle/interop.py` runs OpenSSL in the pinned container image of the
`certificate` oracle, with host networking on the loopback, against
`examples/echo.c`. In both roles, a population of one handshake per suite,
group, signature scheme, ALPN case, HelloRetryRequest, key update and
`close_notify`, each over a real chain from `tests/data/pki`. A handshake the
peer refuses is counted in the denominator, with the reason, and declared
differences are written down in `tools/oracle/DIFFERENCES`. A planted defect
(`make interop-plants`, `interop.py --plant`) must make the cases it names fail:
four damage what is sent, and five remove a check or a rule (the ALPN failure,
the `supported_versions` check, the no-common-scheme refusal, the plaintext-alert
rule, the identity choice).

The container engine, not the gate, owns a running reference, so a gate that is
killed would leave it running. Each container therefore runs with `--init`,
its command under `timeout --signal=KILL`, and `tools/oracle/lifetime.py`
removes by name the ones a gate registered when it exits or gets SIGTERM or
SIGINT. `make test` checks without an engine that the two safeguards' plants
still apply; `make check-container-lifetime` kills a harness holding a
container, requires the container to go, and removes each safeguard in turn to
see that control fail.

**TLS 1.2 is in the population for this library's client**, against
`s_server -tls1_2`: each of the six suites, each group, each signature scheme
on the key kind it needs (PKCS#1 among them, and ECDSA with SHA-256 from a
P-384 key, which 1.2 allows), a client offering both versions to a server with
1.2 alone, ALPN, the `server_name` acknowledgement (which `s_server` sends
only when it has a second identity to choose by name), and a name `s_server`
has no identity for, which it answers with a warning `unrecognized_name`
ahead of its ServerHello and then completes with its default identity. A
client with 1.2 alone also meets a default `s_server`, which has both
versions and so answers 1.2 with the 1.2 downgrade sentinel in its random,
which such a client takes as what it is. `signature_algorithms_cert` is run
under both versions: listed, the path passes; unlisted, `s_server` itself
finds no chain it may send and refuses with `handshake_failure` before this
client could, which shows it read the extension as sent (the client's own
refusal of such a path is in the unit tests). The version and suite
`s_server` reports must be the ones the client reports; its 1.2 report does
not name the group, so a group case gives the server that group alone. The
refusals: a server without extended master secret (this client's
`handshake_failure`), a server with TLS 1.1 at most (OpenSSL refuses first,
with `handshake_failure` for a 1.2-only hello and `protocol_version` for one
that also offers 1.3, so a 1.1 ServerHello never reaches the client; the unit
tests have that), a server that renegotiates (the client's warning
`no_renegotiation` shows in OpenSSL's report, and OpenSSL then ends the
connection with `handshake_failure`, which RFC 5246 leaves to the server), no
common scheme or suite, a name that does not match and an unknown anchor. A
client with TLS 1.3 alone still refuses a 1.2 server (`refuse-tls12-only`).
Five interop plants are for 1.2: a client Finished under the server's label,
the ServerKeyExchange signature checked over the wrong random, a ServerHello
without extended master secret taken, a HelloRequest left unanswered, and
the 1.2 sentinel taken as a downgrade by a client that offered 1.2 alone.

**TLS 1.2 is in the population for this library's server too**, against
`s_client -tls1_2`: each suite, each group, each signature scheme on its key
kind (ECDSA with SHA-256 from a P-384 key among them), a server with both
versions meeting a client with 1.2 alone (the sentinel in its random, which
that client takes as what it is), a 1.2-only server meeting an `s_client`
with both versions (no sentinel, which that client would refuse), ALPN, and
the identity the client's name picks among several, seen by the chain
OpenSSL verifies the name against. `s_client` names a 1.2 ECDSA scheme by a
curve (`ecdsa_secp256r1_sha256` for 0x0403 whatever the key) and prints no
`Ciphersuite:` line for 1.2, so those cases read the scheme from its 1.2 name
and the suite from `Cipher is`. A client with 1.2 alone does not check the
sentinel, so every 1.2 server case that completes also reads the server's
random from `s_client -msg`: its last eight bytes must be the 1.2 sentinel
exactly when the server enables 1.3. The refusals: a client without extended
master secret (this server's `handshake_failure`), a client with TLS 1.1 at
most (`protocol_version`), a client offering SHA-1 signatures alone and one
with no suite in common (`handshake_failure`), a name that does not match
(OpenSSL's `bad_certificate`), no ALPN overlap (`no_application_protocol`),
and a client that renegotiates (OpenSSL reports the warning
`no_renegotiation` and ends the connection with `handshake_failure`). Six
more interop plants are for the 1.2 server: its Finished under the client's
label, its ServerKeyExchange signed over the randoms in the wrong order, a
ClientHello without extended master secret taken, a ClientHello after the
handshake left unanswered, the sentinel left out by a server that could have
done 1.3, and written by one that cannot.

**The hybrid groups are in the population, in both roles**, against
OpenSSL 3.5.7, which builds all three: X25519MLKEM768, SecP256r1MLKEM768 and
SecP384r1MLKEM1024 each as the one group in common, each reached by a HelloRetryRequest from a
client that lists X25519 first and shares it, and each under resumption and
early data. Two cases check the
defaults against OpenSSL's: a default client meeting an `s_server` that
ranks X25519 ahead of X25519MLKEM768 in groups of their own (`-groups
X25519/X25519MLKEM768`) completes on X25519 from its second share without a
retry, and a default server meeting an `s_client` that shares X25519 alone
but lists X25519MLKEM768 retries into the hybrid. Every default case
(`default-*`) must settle on X25519MLKEM768, both stacks' first group.
OpenSSL's own report of the group is read from the line that names the
negotiated one ("Negotiated TLS1.3 group:", "Peer Temp Key:" or "Server
Temp Key:", or an `s_server`'s "Shared groups:" when it was given one
group), the name compared whole: "X25519" is a substring of
"X25519MLKEM768", so a search for the name anywhere in the output could not
tell a hybrid from its ECDH part. `--anchors` runs the matcher on both sides
of that line. GnuTLS 3.8.9, as its image is built, lists no ML-KEM group, so
the second population has no hybrid case; it becomes an oracle for them once
the image is built with an ML-KEM provider (leancrypto).

**Resumption is in the population, in both roles.** This library's server
issues tickets under a key the example program draws, and a first `s_client`
saves its session (`-sess_out`) for a second connection to offer (`-sess_in`).
This library's client keeps what an `s_server` sends and offers it on a second
connection. Every suite, every group, a HelloRetryRequest (the ticket is looked
at twice, once in each hello) and ALPN are each a case that must resume, with
the evidence from the other stack (`Reused, TLSv1.3` and the PSK in its
ClientHello and ServerHello; or the server's session-cache hits). Six cases
must not resume and must still complete in full, with the ticket offered
and refused: a server whose key changed, one whose key kept its bytes and took
a new name, a server clock a hundred seconds ahead, an ALPN protocol not
offered again, a connection with no server name, and a client whose second
server is a different process. A planted binder (computed wrongly by the
client, or read over the wrong transcript by the server) breaks every
resumption; a removed age window, name match, ALPN match or key-name check
breaks the case that depends on it, and so does a client that takes the PSK for
granted when the server did not select it. (A ticket under a key the server no
longer has is refused by the lookup and by the AEAD alike, so no one plant
breaks that case; `tools/controls.sh` plants the unit tests.)

**What the harness types into OpenSSL waits for OpenSSL, not for a clock.**
Each line typed into `s_client` or `s_server` goes in once the output it
depends on has appeared (the echo of the line before, `KEYUPDATE`, the
negotiated cipher, the warning a refused renegotiation draws, or the saved
session file), or once the program has exited, or after a bounded wait of 15
seconds, past which the case goes on and its verdict says what happened. A
fixed delay before closing the input is what it replaced: a container slower
to start than the delay could have its input closed before its handshake was done,
and the case would fail for a reason that was not in the library.

**Early data is in the population, in both roles** (25 cases; with TLS 1.2
resumption, 25 cases more, the population is 237, of which 211 interoperate and
26 are refused for their declared reasons).
The second connection of a resumption sends bytes ahead of the server's answer:
accepted for every suite and group, with ALPN and in compatibility mode; refused
by a HelloRetryRequest, by a replay (the third connection offers the first's
ticket again; this library's server refuses it through its in-memory store, and
OpenSSL's cache has already had the ticket so its server does not even resume),
by a callback that says no, by another ALPN protocol than the ticket's, and by a
clock or a key that took the ticket out. The evidence is OpenSSL's own (`Early
data was accepted` / `rejected` from `s_client`; the early data an `s_server`
received, and the client's next line arriving under the application keys, which
only happens if it verified a Finished that covers `EndOfEarlyData`) beside
what each end reports (the status, the bytes delivered or handed back and sent
again, how often the replay decision was asked). `s_server` will not take early
data with `-rev`, so these cases print what arrives and the example client does
not wait for an echo. OpenSSL's server does not insist that `EndOfEarlyData` be
sent, so the interop plants break it by leaving the message out of the
transcript the Finished covers; six plants in all (a server that never accepts,
never asks the callback, does not tie the ALPN protocol, does not wait for the
message; a client that leaves it out of the transcript or keeps `early_data` in
the retry's second hello).

**TLS 1.2 resumption is in the population, in both roles** (25 cases). The
client, against `s_server -tls1_2`, resumes under each of the six 1.2 suites,
by session id from a server that sends no ticket (`-no_ticket`), with ALPN,
and from a hello that also offers 1.3; and it does not resume against a server
that is another process, by ticket and by session id. The server, against
`s_client -tls1_2 -sess_out`/`-sess_in`, resumes under each of the six suites,
with ALPN, and with both versions enabled; and it gives a full handshake, with
a new ticket, to a ticket sealed under a key it rotated out, under another key
name, past its lifetime by the clock, for another ALPN protocol than the
session's, or for another server name, and it sends no ticket when it has no
ticket keys. The evidence is OpenSSL's own (`Reused, TLSv1.2` or `New,
TLSv1.2`; the server's session cache hits; the lengths of the `session_ticket`
extensions in the second ClientHello and ServerHello of the `-msg` trace, which
must show the ticket itself offered, a resumption with no ticket acknowledged,
and none at all in a hello from a client told `-no_ticket`) beside what each
end reports. Six interop plants are for it: a client that resumes without
the session's master secret, a client that takes a session id echoed by a new
server as a resumption, a server that resumes without the session's master secret,
one that ignores a ticket's age, one that ignores its ALPN protocol, and one
that sends a ticket to a client that did not ask; `resume-sni` and
`resume-key-name` break the 1.2 cases beside the 1.3 ones. The rotated-key case
has no plant of its own, as in 1.3: the key name and the AEAD refuse it alike.

**Revocation and OCSP stapling are in the population, in both roles and both
versions** (63 cases, 31 per version and one resumption). They run on a PKI of
their own, `tests/data/revocation-oracle`, which
`tools/oracle/make-revocation-pki.sh` makes with OpenSSL in the same image
(nothing is fetched; its `SOURCE` lists every file): a root, an intermediate
and an intermediate the root's CRL revokes; good, revoked and must-staple
server leaves, an RSA server leaf (for tlsfuzzer), and a server leaf under the
revoked intermediate; good and revoked client leaves; the intermediate's OCSP
responses for each of its six leaves (good, or revoked for the two revoked
ones), a stale one (fresh for ten minutes) and an unknown one for the good
server leaf; and the three CAs' CRLs. Every revocation, in the responses and
the lists alike, is dated 2023-01-01. The
harness reads every time it needs from the files, so the fixtures may be made
again on any date. This library's client, against `s_server -status_file`,
takes a good staple and refuses a revoked one with `certificate_revoked`, a
stale, unknown or other certificate's one, and a must-staple leaf with none,
with `bad_certificate_status_response`; with no staple it completes in the
soft mode and refuses with `certificate_unknown` in the hard one, unless the
store's CRL settles the leaf (in the path scope the intermediate must be
settled too, and in the leaf scope it is not checked); the store's CRLs
refuse a revoked leaf and a revoked intermediate; and an OCSP response in the
store (`--ocsp`), with nothing stapled, settles a good leaf in the hard mode
and refuses a revoked one with `certificate_revoked`. Its server, against
`s_client -status`, staples the store's response for its leaf (good or
revoked, which `s_client` shows), withholds a stale one, sends nothing to a
client that did not ask or from a context with no store, sends a must-staple
leaf's staple and reports the miss when it has none, and sends no
CertificateStatus on a TLS 1.2 resumption. In both roles a revoked client
certificate is refused with `certificate_revoked`, by this library's server
from its store and by `s_server -crl_check_all`, and `s_client
-crl_check_all` refuses this library's server when the CRLs revoke its leaf or
its intermediate. Each case reads both ends' revocation report as
`examples/echo` prints it (the summary, the result, each path certificate's
status, source and staple, and what the server stapled), beside OpenSSL's own
(`OCSP Response Status`, `Cert Status: good` or `revoked`, `OCSP response: no
response sent`, its verify error and the alert it sent or received). An
OpenSSL client cannot staple its own status in TLS 1.3 (`s_client` has no
option for it), so a client's staple is measured by the unit tests alone, and
`tools/oracle/DIFFERENCES` says so. Fifteen interop plants are for it: a stale
staple sent, a revoked one withheld, the TLS 1.2 CertificateStatus left out, a
staple sent unasked, a staple reported but not sent, a must-staple miss not
reported, a context without a store reported as holding nothing, a revoked
leaf taken by the client and a revoked client certificate by the server, an
unsatisfactory staple taken as though it were absent (the handshake goes on
past it), must-staple not enforced, the soft and hard modes swapped, the
scope ignored, and the staples or the evidence store not read. Every
revocation case is broken by one of them except six, three per version, in
which OpenSSL is the one that judges the chain: a revoked client certificate
refused by `s_server`, and a revoked server leaf or intermediate refused by
`s_client`. Nothing this library does can turn those refusals into
completions, so no plant of its code can break them, and each carries that
reason (`unplanted`). A client stapling its own status is checked between two
`examples/echo` processes in `make test` (`tools/check-echo.py`), and `make
echo-plants` shows that check failing when the client staples nothing. With
them, the hybrid groups' cases and the rest the population is 413 cases (203
with this library as the client, 210 as the server), of which 336
interoperate and 77 are refused for their declared reasons, and those are the floors.

A refusal is judged on **this side's own result**, not on a string: the case
says which alert the library sent (or was sent), and a different alert, or the
right alert for the wrong reason, fails. A full run has a floor on the cases that
ran and the cases that interoperated, so a population that shrank, or an `--only`
that matched nothing, is not a pass. The server role is run with several
identities against `s_client` (the name picks the chain OpenSSL verifies) and
with a requested KeyUpdate (OpenSSL reports the update it was answered with).

**GnuTLS is a second population** (`make check-interop-gnutls`,
`tools/oracle/interop_gnutls.py`), so that a defect OpenSSL tolerates, or
shares, has a second chance to be seen. `gnutls-cli` and `gnutls-serv` 3.8.9
run in an image built from `tools/oracle/containers/gnutls`
(`make oracle-build-gnutls`): Debian 13 pinned by digest; GnuTLS and the
libraries it loads (nettle, hogweed, libtasn1, p11-kit, libidn2 and what its
DANE library brings) by full apt version; every package in the finished image
by the image's `packages.lock`, which the build compares with what is
installed and refuses to differ from; and a version probe, naming GnuTLS and
nettle, that the harness checks before it runs a case (another version is
refused, naming both). The harness is a sibling of the
OpenSSL one and uses its sockets, credentials, parsing and planted defects;
GnuTLS is used only through its command lines and documented options, and each
case names the priority string that selects it. In both roles and in TLS 1.3
and 1.2: each suite, group and signature scheme the two share (ECDSA with
SHA-512 on a P-384 key under 1.2 among them), ALPN, the server name,
HelloRetryRequest (1.3, including a share GnuTLS was told to send for one group
alone), resumption by ticket in each version and, for this library's client, by
the session id of a `gnutls-serv` that sends no tickets (`--noticket`), a key
update (1.3), the 1.2 sentinel in both directions, and the refusals: no
extended master secret (`%NO_SESSION_HASH`), TLS 1.1, no common suite, group,
scheme or ALPN protocol, a name that does not match, a server that requires the
name it serves (`--sni-hostname-fatal`), and `gnutls-cli -e`, which
renegotiates and meets four `no_renegotiation` warnings and then
`unexpected_message` once `max_renegotiations` is spent. OCSP stapling runs in
both directions and versions on the OpenSSL harness's revocation PKI:
`gnutls-serv --ocsp-response` staples a good, a revoked, a stale and an
unknown response to this library's client, which takes the first and refuses
the others with `certificate_revoked` and `bad_certificate_status_response`
(`gnutls-serv` loads the last three only with `--ignore-ocsp-response-errors`),
refuses a must-staple leaf with no staple and takes it with one, and in the
hard mode takes a leaf its staple settles and an intermediate the root's CRL
settles; and `gnutls-cli
--ocsp --save-ocsp` asks this library's server, which staples its store's
good or revoked response, the bytes `gnutls-cli` saves being the fixture's,
and which `gnutls-cli` refuses with `bad_certificate` when it says revoked;
without `--ocsp` nothing is stapled (`gnutls-cli --ocsp` with no staple would
look for a responder to fetch from, so no case asks that). For the same reason
the server's other outcomes, a stale response withheld and a must-staple leaf
with nothing to staple, are not GnuTLS cases: `gnutls-cli` could see either
only as no staple, which only `--ocsp` asks about; the OpenSSL population
measures them. A full run is 235
cases (119 with this library as the client, 116 as the server), of which 176
interoperate and 59 are refused for their declared reasons. There are two
floors: a full run must run 235 cases, and 176 of them must interoperate;
`--anchors`, in `make test`, requires the population to have exactly that
many cases and cases expected to interoperate, so that a case taken out
fails there rather than only when the gate runs. The evidence is GnuTLS's own (the version, cipher, key
exchange and group it reports, `This is a resumed session`, the echo it
received) beside what this side reports, and a refusal is judged on the alert
this side sent or was sent, as with OpenSSL.

No difference is declared in `tools/oracle/DIFFERENCES.gnutls`. `gnutls-serv`
asks for a client certificate unless told not to (`-a`); a case in each
version runs it without `-a`, and this library's client, with no identity,
answers with an empty Certificate and completes, as RFC 8446 section 4.4.2
and RFC 5246 section 7.4.6 require. Every other case runs `gnutls-serv -a`. What GnuTLS has no documented way
to make happen is not a case: `gnutls-serv` has no option to send a
HelloRequest, so this library's client refusing a renegotiation is measured
against OpenSSL alone. Thirty-eight interop plants are run against the GnuTLS
cases (`make interop-gnutls-plants`), each breaking cases in both versions or
roles it names. Twenty-one are the handshake's: the record nonce, the client Finished, the server's
CertificateVerify label, the KeyUpdate label, the ALPN failure, the
no-common-scheme refusal, the `supported_versions` check, the binder (three
ways), and under 1.2 the client and server Finished, the ServerKeyExchange
signature checked and signed over the wrong randoms, extended master secret
not required by either end, the sentinel taken as a downgrade by a client that
offered 1.2 alone and written by a server that cannot do 1.3, a renegotiation
left unanswered, and a resumption without the session's master secret at either
end. Eight are client authentication's: the client CertificateVerify's context
string, a TLS 1.2 client CertificateVerify over a short transcript, a server
that takes a chain its checks refused, a missing certificate refused with the
wrong alert, a resumed session's identity lost by the server (in each version)
and by the client, and the server's post-handshake transcript. Nine are
stapling's and revocation's: the staples not read, a revoked leaf taken, an
unsatisfactory staple taken, must-staple not enforced, the evidence store not
read, a staple reported but not sent, a revoked one withheld, the TLS 1.2
CertificateStatus left out, and a context without a store reported as holding
nothing. (A server that leaves the sentinel out is not among them: `gnutls-cli`
with 1.2 alone does not look for it, as `s_client` does not.)

**tlsfuzzer runs against the server** (`make check-tlsfuzzer`,
`tools/oracle/tlsfuzzer_gate.py`). Its scripts run as published, in an image
built from `tools/oracle/containers/tlsfuzzer` (`make oracle-build-tlsfuzzer`):
Debian 13 by digest with its Python, `python3-ecdsa` and `ca-certificates` by
full apt version and every package in the finished image by its
`packages.lock`, as for GnuTLS, and tlsfuzzer and tlslite-ng checked out at
pinned commits whose tree hashes the build verifies.
`tools/oracle/tlsfuzzer-scripts.txt` lists 174 runs, each against a fresh
`examples/echo` server (`--keep-serving`, since a script opens a connection per
probe and expects many to be refused; `--http`, a short web answer, since the
scripts are written against web servers, or the plain echo for the length
scripts), with the script's documented options and the result pinned: the probe
counts, every probe that fails with the word its failure shows (the alert this
server sent, `closed`, `timeout`, the handshake message it sent instead by its
type, or else the failure's whole text), and for each word the reason, with the
RFC section that allows this library's answer. A result that differs in any way
fails the gate, naming the script and the probe and printing the end of the
server's output: a pinned failure that passes, a pass that fails, a failure for
another reason, a count that moved, a server that died. tlsfuzzer's own
expected-failure flag is not used, since it would accept a failure for any
reason; a script that marks its own probes as expected to fail
(`test-sslv2-connection.py`, whose probes are SSL 2.0 connections) has that
count pinned with `xfail` and each failure pinned as any other.
`test-tls13-dhe-shared-secret-padding.py` repeats each probe until the shared
secret it draws has leading zero bytes, so how many connections pass is random:
its totals and failures are pinned and its passes are not (`*`). Every other
script in the image has a `notrun` line with its reason (16: three helpers that
are not tests, four timing measurements that need a capture interface and a
statistical run, and nine written for what is not built here: DSA (two
scripts), a brainpool or an ML-DSA client key, certificate compression, a
separate MAC, fuzzed CBC plaintext, ML-KEM, or a server without TLS 1.3; the
client-certificate scripts run, against a server in a client-authentication
mode), and the gate fails when the image holds a script the list neither runs
nor names. Every script that samples its probes at random is given `-n 0`, so a
run is the same run each time. A script is stopped when it has printed nothing
for 300 seconds, which is a probe that stopped answering, and not at a
wall-clock cap (four hours remain as a backstop): the two length scripts run
every probe and take 800 to 1,013 seconds on an idle host and longer under
load. Under a load average of 14 to 28 on a 12-thread host, a 1,200-second
cap stopped `test-tls13-lengths.py` with every probe answered so far (and let
`test-lengths.py` finish at 1,179 seconds), while the same scripts ran to
their pinned results in 1,272 and 1,353 seconds, the longest silence in
either 7 seconds. Each result line reports the script's longest silence. Three probes are left out (`exclude`, which
passes `-e` and carries the reason; the script must then report exactly that
many skipped), all in `test-tls13-multiple-ccs-messages.py`: each sends the
ClientHello and a ChangeCipherSpec the server refuses without waiting for the
server's flight, so whether the flight goes out before the alert depends on how
the bytes arrive, and a refusal discards a flight not yet sent. Both outcomes
are the refusal; a probe that always sends them together pins it without the
race. A full run on 2026-12-09 reported 73034 probes, all as pinned, with
63448 passes (the passes of the padding script move from run to run, and the
figures do not add up to the totals because the `*-random.py` and padding
scripts count each repetition of a probe in their passes and failures and not
in their totals). The floors are 174 runs matching their pins and 62727
passing probes over the runs whose passes are pinned; `--anchors`, in `make
test`, requires the list to hold exactly 174 runs whose totals pin 62727
passes. It also requires
the image tag each `make oracle-build-*` rule builds to be the one
`containers/IMAGES` pins.

The list covers the 1.2 and 1.3 sanity scripts, extended master secret,
renegotiation, the ClientHello fuzzers (version, extensions, cipher list,
compression, size), ChangeCipherSpec order, Finished tampering, record sizes
and every record length in both versions, alerts, ECDHE point validation,
signature_algorithms, HelloRetryRequest and key_share, resumption, key update,
and the ROBOT and Bleichenbacher scripts. Most pinned failures are one of a few
decisions: many TLS 1.2 scripts offer only RSA key transport or CBC, or have no
option for extended master secret, so every probe is refused at the hello with
`handshake_failure` (which still pins that the refusal stays the documented
one; the ROBOT and Bleichenbacher scripts are among them); features not built
(TLS 1.1 and below, the CCM suites, X448, P-521, the finite-field groups,
Ed448, brainpool, RSASSA-PSS certificates, `psk_ke`, RFC 8449's
`record_size_limit`, the SSLv2-compatible hello, a session-id cache); and the
caps in `GTLS_Limits` (32 extensions, a 16384-byte ClientHello, 128 entries in
a list), refused with `decode_error`. Where tlsfuzzer expects another alert
than the one sent and the RFC allows both, the reason says so: an empty
key_exchange is `decode_error` (RFC 8446 section 4.2.8 bounds it below at one
byte), hellos with only groups TLS 1.3 retired get `handshake_failure` (no
group in common, section 4.1.1), and two dummy ChangeCipherSpec records are
dropped as section 5 requires (a third is refused, which a second run with
`--ccs 3` shows). The SSL 2.0, SSLv2-compatible-hello, export, DHE, CCM,
encrypt-then-MAC and certificate compression scripts run too, pinned as the
refusals or omissions they meet; `test-tls13-keyupdate-from-server.py`
expects a KeyUpdate the server sends of its own accord, which RFC 8446
section 4.6.3 leaves optional; and a ClientHello whose header alone declares
more than the 16384-byte cap is refused at the header, before its body.

tlsfuzzer found five defects, each fixed with a unit test that failed first: a
ClientHello without the extensions field refused as malformed (RFC 5246
section 7.4.1.2 allows it; it is now refused for want of extended master
secret, with `handshake_failure`), an empty alert record answered with
`decode_error` instead of `unexpected_message` (RFC 8446 section 5.4), record
padding not counted toward the 2^14 + 1 bytes of a TLS 1.3 inner plaintext
(section 5.4), a second ClientHello whose extensions had changed order
accepted (section 4.1.2), and, under TLS 1.2, application data between the
pieces of a renegotiating ClientHello refused with `unexpected_message`, the
TLS 1.3 rule, where RFC 5246 section 6.2.1 lets record types interleave.

Five plants must each make named scripts differ from their pins
(`make tlsfuzzer-plants`, `tlsfuzzer_gate.py --plant`): extended master secret
no longer required of a 1.2 client (seen by `test-renegotiation-disabled.py`,
whose hellos carry no extended_master_secret), a 1.2 ChangeCipherSpec taken
while the server waits for the client's key exchange, even between two of its
fragments (CVE-2014-0224, seen by `test-interleaved-CKE-with-CCS.py`), a 1.3
dummy ChangeCipherSpec taken in every state, and the server's Finished made
with the wrong label in 1.2 and from the wrong secret in 1.3. No plant leaves
out the 1.2 downgrade sentinel, and none is aimed at
`test-extended-master-secret-extension.py`: that script and
`test-downgrade-protection.py` offer only RSA key transport or CBC suites in
their 1.2 hellos and have no option for the suite, so against this server
every such probe ends at `handshake_failure` before the sentinel or the
extension is looked at. The interop plants cover the sentinel.

OCSP stapling shows in two places. This server's TLS 1.3 CertificateRequest
carries `status_request`, which lets the client staple (RFC 8446 section
4.4.2.1), so `test-tls13-certificate-request.py` is told to expect it (`-E
status_request:CR`). `test-ocsp-stapling.py` runs against a server that holds
its leaf's OCSP response in a status store (the server kind `rev-rsa`, an RSA
leaf of the revocation PKI with its intermediate), but every hello it sends
offers only RSA key transport or CBC suites, and the script has no option for
the suite, so its four probes are refused at the hello and none reaches the
staple. The switch to a server that holds a staple therefore measures nothing
yet: the result is pinned as before, no plant can change it, and it will mean
something only when the script can offer an AEAD suite. The interop gates and
the BoringSSL runner measure stapling.

### BoringSSL's test runner

`make check-bogo` runs BoringSSL's protocol test runner (the Go program in
its `ssl/test/runner`, known as bogo) against `tests/bogo/shim.c`, a shim
written for this library from the runner's published documentation (its
porting guide, its README, and the documentation of its flags and shim
configuration). The runner plays the peer, misbehaving on purpose case by
case, and starts the shim once per connection with flags saying what to
offer, what to expect and what to check. The shim is built only by that
target and by `make bogo-plants`; `make test` builds none of it.

**The pins.** `tools/fetch.sh --bogo` downloads GitHub's archive of
BoringSSL commit `28b35f3b3e55ea27a855a513bfe68bace2d56d66` and refuses it
unless its SHA-256 is
`de7ee70acb96e5fb2c6beacdfcf94ad0ee285614f6a3e1b03084c598216a56a8`. From it
only `go.mod`, `go.sum`, `ssl/test/runner` and `util/testresult` are
unpacked; no BoringSSL C source is kept. The Go modules the runner imports
are then downloaded in the Go image pinned by digest
(`golang:1.27.4-trixie@sha256:4309855421…`), with `go.sum` as the hash check.
The fetch writes a SHA-256 manifest of every file it unpacked and
downloaded; `tools/fetch.sh --bogo --offline` checks the cache against it,
and `make check-bogo` does so before it builds anything, so a runner changed
after the fetch is refused. `make check-bogo` builds the runner offline and
runs it in that image with the network off and at most four workers, under
podman or docker, as the calling user. `tools/oracle/bogo_gate.py` carries
the same three pins as `fetch.sh`, and `make test` holds them equal.

**What is pinned.** `tests/bogo/results.txt` pins every one of the
runner's 8116 tests as `PASS`, `FAIL` or `UNIMPLEMENTED`: 963
pass, 745 fail and 6408 are unimplemented. A test is
unimplemented when the shim is asked for something this library does not
have and exits with status 89, which the runner reads as "skip"; the shim
names the flag and gives its reason, and every reason it can give is in
`tests/bogo/reasons.txt`. The runner tells the shim the test's name when it
is given a transcript directory, and the shim logs its reason under that
name, so the gate requires exactly one reason for each unimplemented test,
and none for any other. Each failure is pinned with its signature: how it
failed (an unexpected success, a crash, a timeout, a failure where success
was expected, the wrong error) and the shim's own error line, which names
the library's result and the alerts sent and received, and the shim's exit
status. The runner's own read error is left out where the shim has spoken,
because which it meets first, a reset or the alert, depends on timing, and
so is the step the shim was at when the library failed (the handshake, a
shutdown, a read), which depends on how far it had got when the peer's
alert arrived.
`make check-bogo` fails, naming the test, on any result that differs from
its pin, on a pinned failure whose signature changed, and on fewer passes
than the floor,
963 (`PASS_FLOOR` in the gate, which `make test` holds equal to the
passes `results.txt` pins). Every pinned failure is matched by a `fail`
line in `reasons.txt` that says why; a line may name tests by a glob, and a
glob that matches a pinned pass is an error.

**The configuration.** `tests/bogo/config.json` gives the runner three
things. `ErrorMap` maps each BoringSSL error the runner expects to the
library's result and the alert it sends or receives in that case
(`result=GTLS_ERR_CORRUPT sent=decode_error`), because the shim prints
those, not BoringSSL's error names; each entry lists exactly the pairs the
library gives in the tests that expect that error, so a refusal for another
reason that happens to send the same alert does not pass, and each has a
`map` line in `reasons.txt` citing the RFC section that names that alert.
Where several of the runner's errors share one pair the library does not
tell them apart, since its results name classes of failure rather than
BoringSSL's individual checks: `GTLS_ERR_PROTOCOL` with `illegal_parameter`
stands for twenty-one of them, with `unexpected_message` for nine and with
`missing_extension` for three, `GTLS_ERR_CORRUPT` with `decode_error` for
five, and six more pairs for two or three each; `reasons.txt` lists them.
`HalfRTTTickets` is 0: this server sends its NewSessionTicket messages
after the client's Finished, not with its first flight.
`DisabledTests` holds one test, `KeyUpdate-Requested`: the library answers
each requested KeyUpdate whose answer is not already waiting, so how many
answers go out depends on how the runner's five KeyUpdate records are split
across reads, and the runner wants exactly one.

**Why the rest fail or are skipped.** Most failures and almost every skip
are features this library does not have: TLS 1.0 and 1.1 (433
of the 745 failures), DTLS and QUIC, RSA key exchange and CBC suites,
renegotiation, session-id resumption, Encrypted ClientHello, raw public
keys, signed certificate timestamps, certificate compression, PAKE and
external PSKs, ALPS, Channel ID, NPN, keying material exporters, and
BoringSSL's own callbacks, compliance policies and workarounds. Client
certificates (in both roles) and early data on the server are built; their
tests that are skipped ask for TLS 1.0 or 1.1 or for one of BoringSSL's own
options (a client certificate kept only as its SHA-256, a callback the API
does not have, a reason for refusing early data it does not report), and
those that fail are named one by one in `tests/bogo/reasons.txt`. Some are policy: a server chooses its identity by
`server_name` alone, the default otherwise, never by suite or signature
algorithm among several; a TLS 1.2 peer must offer extended master secret
(RFC 7627 section 5.4 lets it be required); SHA-1 signatures are neither
made nor taken; a warning alert other than `close_notify` is fatal; and
Ed25519 is offered by default. The rest are places where the RFCs allow, or
require, what this library does:

- Before the server's Finished, a TLS 1.3 client still sends with the
  plaintext keys (RFC 8446 appendix A.1 moves its send key to the handshake
  key only after it receives the server's Finished), so its alert in that
  window is unencrypted and the runner, reading under the handshake key,
  reports `bad record MAC` instead of the alert (the runner's own
  `UnexpectedUnencryptedExtension-Client-TLS13` notes the same). Each such
  test is listed by name, its pinned signature names the alert it sent,
  and the gate holds that alert to the one the runner wanted, read from its
  error: an ErrorMap pair it lists, or the alert it expected to read.
- The server sends its compatibility ChangeCipherSpec only when the
  client's session id says it is in middlebox compatibility mode (RFC 8446
  appendix D.4).
- Where an RFC names the alert, the library sends that one and the runner
  wants another: an encrypted record with no content type is
  `unexpected_message` (RFC 8446 section 5.4), a bad KeyUpdate request is
  `illegal_parameter` (section 4.6.3), a TLS 1.3 ClientHello without
  `signature_algorithms` is `missing_extension` (section 9.2), and a
  `supported_versions` selecting an unoffered or older version is
  `illegal_parameter` (section 4.2.1).
- No limit on KeyUpdates (RFC 8446 section 4.6.3 sets none), a
  `legacy_record_version` ignored (section 5.1), and `server_name`
  acknowledged only when the server chose its identity by it (RFC 6066
  section 3).

**What it found.** The runner found five defects, each fixed with a
unit test that failed first: a TLS 1.3 client wrote
`psk_key_exchange_modes` only in a hello that offered a session, and a server
that follows RFC 8446 section 4.2.9 sends a client that advertised no mode no
ticket, so the client never had a session to resume; the server sent tickets to a client that listed no
`psk_dhe_ke` mode, which nothing could resume with (section 4.2.9); after a
HelloRetryRequest the client's compatibility ChangeCipherSpec followed the
second ClientHello instead of preceding it (appendix D.4); an extension the
client had sent, arriving in a ServerHello or EncryptedExtensions that does
not take it, was answered with `unsupported_extension` where section 4.2
requires `illegal_parameter` (`unsupported_extension` is for one never sent);
and a server certificate whose keyUsage leaves out digitalSignature was
accepted, where section 4.4.2.2 requires that a present keyUsage allow
signing.

Going over the pins found five more, each fixed with a unit test that
failed first and a control: an extension the client had offered that the
ServerHello parser does not name (`supported_groups`,
`signature_algorithms`, `psk_key_exchange_modes`), in a ServerHello or
HelloRetryRequest, was answered with `unsupported_extension` where section
4.2 requires `illegal_parameter`; after a HelloRetryRequest the second
ServerHello was judged against the first ClientHello, so a cookie the
client had echoed counted as never offered; a second ServerHello without
`supported_versions` was answered with `protocol_version` where section
4.1.4 makes the changed version an `illegal_parameter`; the server chose an
RSA-PSS scheme its key was too short to carry (`RSA-PSS-Large`: a 1024-bit
key cannot carry PSS with SHA-512, RFC 8017 section 9.1.1), and failed with
`internal_error` at signing where another scheme, or `handshake_failure`
at selection, is right; and a caller could not ask whether a connection
used the extended master secret, which `gtls_conn_extended_master_secret`
now reports.

No known defect is pinned. `Resume-Server-TLS12-TLS13-TLS` fails because
the runner offers its TLS 1.2 session as a TLS 1.3 PSK too, with a 12-byte
binder (the length of a TLS 1.2 verify_data); section 4.2.11 defines
`PskBinderEntry` as `<32..255>`, so the ClientHello does not parse, and
section 6.2 makes that a `decode_error`, where the runner expects the PSK
to be ignored and a full handshake.

**The plants.** `make bogo-plants` builds the shim with one defect planted
at a time and requires the runner tests each names, pinned as passes, to
fail: the record nonce (without the sequence number, every TLS 1.3 record
after the first under a key sealed wrong),
the server's TLS 1.2 downgrade sentinel left out, the client's check for it
removed, the extended master secret's label, TLS 1.2's server Finished
label, and TLS 1.3's finished key label; for client authentication, the
client CertificateVerify's context string, a TLS 1.2 client CertificateVerify
over a short transcript, a server that takes a chain its checks refused, and
a missing certificate refused with the wrong alert; and for OCSP stapling, a
TLS 1.2 client that takes a CertificateStatus with bytes after its response,
one that takes an empty response, one that reads a message of another type as
the CertificateStatus, and one that takes a ServerHello `status_request` with
a body; and a TLS 1.2 server that acknowledges `status_request` with nothing
to staple, named against two of the eight TLS 1.2
`ServerOCSPCallback-Decline` tests (the others differ only in how the runner
writes its records). The TLS 1.3 `ServerOCSPCallback-Decline` tests have no plant: with
no status store there is nothing a TLS 1.3 server could staple, so no
single edit makes it send a staple there. `make test` checks that each
plant's text still occurs exactly once and that the rule runs every plant.

**OCSP stapling.** The runner's responses are a few fixed bytes, not OCSP
responses, so they cannot be what this library staples or takes: a status
store takes only a response it has checked against the certificate's issuer,
and a client checks every staple it is sent. The shim maps the flags to what
the API has. `-enable-ocsp-stapling` changes nothing, since a client always
asks; `-ocsp-response` sets the credential's response into a status store,
and the test is unimplemented when the store refuses it, which the runner's
bytes always are; `-expect-ocsp-response` checks the revocation report's
`stapled` flag for the peer's leaf, since the API reports what the check made
of a staple and not its bytes, on every full handshake; a server's
`-use-ocsp-callback` and `-set-ocsp-in-callback` change nothing, because the
status store already staples what it holds, which is what that callback does,
and with the callback installed `-decline-ocsp-callback` is a context with no
store; a client's OCSP callbacks (one that would judge the staple in the
library's place, one that fails over it), a server's callback options given to
a client, a server callback that fails the handshake, a response for the
legacy credential with no certificate to staple it to, and one longer than
the status store takes are unimplemented, each with its reason. So the
server's no-staple tests (`ServerOCSPCallback-Decline-*`) and the client's
parsing tests (`TrailingMessageData-CertificateStatus-TLS`,
`WrongMessageType-CertificateStatus-TLS`, the TLS 1.2
`RejectEmptyOCSPResponse` and `ExtensionTrailingData-StatusRequest-Client`)
pass, and the client's `OCSPStapling-Client-*` and
`SendOCSPResponseOnResume-TLS12` fail with `bad_certificate_status_response`,
because this client refuses a staple that is not an OCSP response where
BoringSSL's hands the bytes to the application. Two TLS 1.3 tests that passed
before stapling was built now fail, each with its reason: the client offers
`status_request` in every ClientHello and the server's CertificateRequest
carries it, so the runner's staple on a Certificate entry
(`SendUnsolicitedOCSPOnCertificate-TLS13`,
`SendExtensionOnClientCertificate-TLS13`) is solicited rather than an
unexpected extension, and is refused as an unsatisfactory staple
(`bad_certificate_status_response` from a client, `bad_certificate` from a
server).

A plant counts as caught only when the test fails with the shim's own error
line, or as an unexpected success, where the shim completed a handshake it
should have refused (a plant that removes a check makes the shim accept, not
complain): a shim that crashed, never started or said nothing has not shown
the defect.

`make check-bogo` needs `PREFIX`, the fetched runner as fetched and the Go
image; with any of them missing it says which, says that the gate was not
run, and fails.

## Constant time

What this library compares of a secret is the `Finished` (`gsec_equal`, in
`gtls_finished_check`, for both roles: a server checks the client's with the
same function), a PSK binder (`gtls_binder_check`, the same shape: a MAC under a key
derived from the PSK, compared with `gsec_equal`; the `check-ct` gate runs it
beside `Finished`), the TLS 1.2 `Finished` (`gtls_tls12_finished_check`: the
PRF under the master secret, compared with `gsec_equal`; also under the gate,
with the master secret marked undefined) and the AEAD tag, which `security` compares itself. The review:
`tools/check-secret.py` forbids `memcmp` and kin under `src/`; the padding scan
in `gtls_record_open` runs only on a record that has already authenticated, so
what it learns an attacker chose nothing of; the ALPN and SNI comparisons are of
public names and may branch. Under the `check-ct` gate is the check of `Finished`
(from the key up to `gsec_equal`; the server's check is the same function): not
the key schedule, the record nonce or the AEAD dispatch, which touch a secret but
never branch on one, and which the review of the source (no branch or index on
secret data, enforced for nothing but `memcmp` by `check-secret`) is all that
covers here. The tag comparison is `security`'s, with its own gate there.

The gate's own control (`tools/ct/leak.c`) shows that memcheck reports a
branch on a byte marked undefined; it does not show that each check is
watched. `make ct-plants` does: it makes each of the three checks (the 1.3
`Finished`, the binder, the 1.2 `Finished`) compare with an early-exit loop
ahead of the point where tracking stops, one at a time in a scratch copy, and
requires `check-ct` to report the branch. Their anchors are checked in
`make test`.

## Known TLS 1.2 attacks

One row per published attack on TLS 1.2 or the versions before it: what it
needs, why it fails against this library, and the evidence. The evidence is
either a test that shows the attack refused, which `tools/controls.sh` has
seen fail with the defense removed (the plants follow in parentheses), or a
decision that leaves the attack nothing to work with, recorded under
[Not here](#not-here) or in the sections above. Test names are shortened as
in the Controls table: `Failures12/X` is the `X` case of
`Matrix/Failures12.FailWithTheirOwnResultAndAlert`.

| Attack | What it needs | Why it fails here | Evidence |
| --- | --- | --- | --- |
| Triple handshake (2014) | Two connections with the same master secret (a key exchange the attacker relays, then resumption), followed by renegotiation, which binds only to the previous Finished | The master secret is the extended one, over the session hash, in both roles, and a session without it is never resumed (RFC 7627 sections 5.2 and 5.3); and nothing renegotiates | `Failures12/NoExtendedMasterSecret` (plant `tls12-ems-required`), `Server12Hello.WhatA12HelloMustCarry` (`server12-ems-required`, `server12-ems-empty`), `AbbreviatedFailures/NoExtendedMasterSecret`, `Fallbacks12.AHelloWithoutExtendedMasterSecretIsRefusedNotResumed` (`server-resume12-ems`); the master secret's label and seed (`tls12-ems-label`, `tls12-ems-seed`); decision: no renegotiation; tlsfuzzer `test-renegotiation-disabled.py` (plant `tls12-server-ems-required`) |
| Renegotiation injection (2009) | A peer that renegotiates, so the attacker's prefix and the victim's handshake become one connection | No renegotiation in either role: a HelloRequest after the handshake, or a ClientHello after it, is answered with a warning `no_renegotiation` and counted against a cap; `renegotiation_info` is sent empty and required back empty (RFC 5746) | `Records12.AHelloRequestAfterTheHandshakeIsAnsweredWithAWarningUpToTheCap` (`tls12-no-renegotiation-warning`, `tls12-renegotiation-cap`), `Server12After.AClientHelloIsRefusedWithAWarningAndCountedUpToTheCap` (`server12-renegotiation-refused`, `server12-renegotiation-cap`), `Failures12/NoRenegotiationInfo`, `Failures12/RenegotiationInfoNotEmpty` (`tls12-renegotiation-info-required`, `tls12-renegotiation-info-empty`), `Matrix12Server.TheClientHellosRequirementsAgainstTheScriptedClient` (`server12-renegotiation-signal`); tlsfuzzer `test-renegotiation-disabled.py`, `test-legacy-renegotiation.py`, `test-interleaved-application-data-in-renegotiation.py` |
| Early ChangeCipherSpec (CVE-2014-0224) | A ChangeCipherSpec accepted before the master secret exists, so the keys are derived from an empty one | A ChangeCipherSpec is read only in `WAIT_CCS12` and `S_WAIT_CCS12`, only as one record of the one byte 1, only at the end of the record before it; anywhere else it is `unexpected_message` | `Failures12/CcsAfterTheServerHello`, `Failures12/CcsBeforeTheKeyExchange`, `Failures12/CcsBeforeServerHelloDone`, `Failures12/TwoCcs`, `Failures12.ACcsBeforeATls12ServerHelloIsUnexpected` (`tls12-ccs-state`, `tls12-ccs-before-hello`), `Server12ClientFlight.AChangeCipherSpecOutOfPlaceIsUnexpected`, `Matrix12Server.AnEarlyOrSecondChangeCipherSpecIsUnexpected` (`server12-ccs-state`, `server12-ccs-record-end`), `AbbreviatedFailures/AChangeCipherSpecAheadOfTheServerHello`; tlsfuzzer `test-interleaved-CKE-with-CCS.py` (plant `tls12-early-ccs`), `test-ccs.py` |
| SKIP-TLS, FREAK (2015) | A state machine that lets a message be skipped (the ServerKeyExchange, the ChangeCipherSpec, the Finished) or accepts one out of order | Each waiting state takes one message type, and nothing else, in both roles and in the abbreviated flows; a message where the ChangeCipherSpec is due is refused; FREAK's export RSA does not exist here | `StateTable12.EveryMessageTypeInEveryWaitingState` (client; `tls12-wait-cert12-type`, `tls12-wait-ske-type`, `tls12-wait-shd-type`, `nst12-type`, `tls12-wait-ccs-message`), `Resume12.EveryMessageTypeInEachStateOfTheAbbreviatedHandshake` (`tls12-wait-fin12-type`, `abbrev12-wait-ccs-message`, same edit as `tls12-wait-ccs-message`), `Server12State.EveryMessageTypeInEveryStateOfTheFullHandshake` (`server12-wait-cke-type`, `server12-wait-ccs12-message`, `server12-post-handshake-unexpected`), `Server12State.TheClientsFinishedAloneMayComeUnderItsKeys` (`server12-finished-only`), `ServerResume12.EveryMessageTypeInEachStateOfTheAbbreviatedHandshake` (`abbrev12-server-finished-only`, same edit as `server12-finished-only`) |
| Logjam (2015) | Finite-field Diffie-Hellman, export-grade or with small groups the server signs | No DHE suite and no FFDHE group: every suite is ECDHE over X25519, P-256 or P-384, named curves only | decision: no DHE (Not here); `Failures12/ExplicitCurve`, `Failures12/UnknownCurve` |
| Raccoon (2020) | A DH premaster secret whose leading zero bytes are stripped, so the time to hash it leaks | No DHE; an ECDHE premaster is the fixed-length x-coordinate (RFC 8422 section 5.10), never stripped | decision: no DHE (Not here) |
| ROBOT, Bleichenbacher (1998, 2017) | RSA key transport, whose PKCS#1 v1.5 decryption is an oracle | No `TLS_RSA_*` suite in either role: a server offered only those finds nothing to pick, and a client refuses a ServerHello that picks one | `Server12Hello.WhatA12HelloMustCarry` ("only CBC and RSA key transport suites", `server12-suite-offered-cbc`, same edit as `server12-suite-offered`), `Failures12/RsaKeyTransportSuite`, `Failures12/RsaKeyTransportCbcSuite` (`tls12-suite-offered`); decision: no RSA key transport; tlsfuzzer `test-bleichenbacher-workaround.py`, `test-invalid-rsa-key-exchange-messages.py`, `test-truncating-of-kRSA-client-key-exchange.py`, each refused at the hello |
| Lucky Thirteen (2013) | A CBC suite whose MAC-then-encrypt padding check takes time that depends on the padding | No CBC suite: the six suites are AEAD (AES-GCM, ChaCha20-Poly1305), whose tag is checked before any plaintext is used | `Failures12/CbcSuite` (`tls12-suite-offered`), `Server12Hello.WhatA12HelloMustCarry` (`server12-suite-offered-cbc`); decision: no CBC |
| POODLE (2014) | SSL 3.0, whose CBC padding is not covered by the MAC, reached by a version fallback | Nothing below TLS 1.2 is spoken: a ServerHello below 1.2 is `protocol_version`, and a server never settles below 1.2; no CBC | `Failures12/Tls11Server` (`tls12-legacy-version`), `Server12Version.WhatCannotSettleIsProtocolVersion` (`server12-legacy-version`), `Matrix12Server.VersionsThatCannotSettleAreProtocolVersion` |
| BEAST (2011) | TLS 1.0 CBC with a predictable IV | No TLS 1.0 and no CBC, as above | as POODLE; decision: no CBC |
| Sweet32 (2016) | A 64-bit block cipher (3DES, Blowfish) used for some 2^32 blocks | No 64-bit block cipher; and each write key is retired at `max_records_per_key` records, below the AES-GCM limit of RFC 9325 section 4.4, in both roles | `Records12.AtTheKeyUsageLimitTheClientSendsCloseNotifyAndTheWriteIsALimit` (`tls12-write-key-limit`), `Server12After.TheKeyUsageLimitClosesTheServersSide` (`server12-write-key-limit`) |
| SLOTH (2016) | MD5 or SHA-1 in a signature or a transcript, for a collision | No MD5 or SHA-1 signature scheme is offered or accepted under 1.2 (RFC 9155); the PRF and the session hash are SHA-256 or SHA-384 | `Failures12/Md5Scheme`, `Failures12/Sha1RsaScheme`, `Failures12/Sha1EcdsaScheme`, `Failures12/UnofferedScheme` (`tls12-ske-scheme-offered`), `Matrix12Server.OnlyMd5AndSha1SchemesFindNothing` (`server12-scheme-offered`) |
| CRIME (2012) | TLS compression, whose output length leaks the secret it compresses beside chosen text | No compression: a ServerHello that picks a method other than null is refused, and a server picks null or refuses a hello without it | `Failures12/Compression` (`tls12-compression`), `Server12Hello.WhatA12HelloMustCarry` ("compression without null", `server12-compression`) |
| Heartbleed (2014) | The heartbeat extension (RFC 6520), with a length the reader trusts | No heartbeat: the extension is never sent, and a record of the heartbeat type is `unexpected_message` | `Records12.AProtectedChangeCipherSpecOrAnUnknownTypeIsUnexpected` (type 24); decision: no heartbeat (Not here); tlsfuzzer `test-heartbeat.py`, `test-no-heartbeat.py` |
| Invalid curve (2015) | An ECDHE point not on the curve, or of small order, accepted, so the private scalar leaks modulo small orders | Every received point is checked: its length and form for the curve, on the curve (security's ECDH refuses one that is not), and an X25519 result of all zeros refused; the result is `illegal_parameter`, in both roles | `Failures12/P256OffTheCurve`, `Failures12/X25519AllZero` (`tls12-ske-shared-secret`, `tls12-ske-point-on-curve`), `Handshake12.AServerKeyExchangePointOfTheWrongLengthOrFormIsRefusedBeforeItsSignatureIsRead` (`tls12-ske-x25519-length`, `tls12-ske-p256-length`, `tls12-ske-p384-length`), `Server12ClientFlight.APointOfTheWrongShapeIsIllegal` (`server12-cke-point-on-curve`, same edit as `tls12-ske-point-on-curve`), `Matrix12Server.ABadClientKeyExchangePointIsIllegal` (`server12-cke-shared-secret`); tlsfuzzer `test-x25519.py`, `test-tls13-ecdhe-curves.py`, `test-tls13-crfg-curves.py` |
| Downgrade: version rollback | A ClientHello or ServerHello rewritten to a lower version, which both ends then accept | The highest common version is chosen (`supported_versions` over the legacy version); a dual server answering 1.2 writes the RFC 8446 section 4.1.3 sentinel in its random, and a client that offered 1.3 refuses that sentinel (and the one for 1.1 and below from anyone); the Finished covers the whole transcript | Server half: `Server12Flight.AServerThatCanDoTls13WritesTheDowngradeSentinel`, `Matrix12Server.SentinelADualServerWritesItAndADualClientRefusesIt` (`server12-sentinel`), `Matrix12Server.NoSentinelFromA12OnlyServer` (`server12-sentinel-only-dual`), `Server12Version.Tls13IsStillPreferredWhenBothEndsCanDoIt`; client half: `Failures12/Tls12SentinelToADualClient` (`tls12-sentinel-tls12`), `Failures12/Tls11SentinelToADualClient`, `Failures12/Tls11SentinelToATls12OnlyClient` (`tls12-sentinel-tls11`), `Failures12.TheTls12SentinelIsNoDowngradeForATls12OnlyClient` (`tls12-sentinel-gate`), `Tls13Unchanged.ADualClientStillPrefersTls13`; decision: `TLS_FALLBACK_SCSV` not built (Not here); tlsfuzzer `test-tls13-version-negotiation.py` |
| Downgrade: suite or group | A ServerHello or ServerKeyExchange rewritten to a weaker choice | The ServerKeyExchange signature covers both randoms and the curve and point; the suite must be one the client offered; the Finished covers everything | `Failures12/SignedOverAnotherClientRandom`, `Failures12/SignedOverAnotherServerRandom`, `Failures12/SignedOverOtherParams`, and `Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind` (`tls12-ske-signed-client-random`, `tls12-ske-signed-server-random`, `tls12-ske-signed-params`: a slot left out of the signed content fails every handshake, which only a handshake that should succeed can see), `Failures12/UnofferedTls12Suite` (`tls12-suite-offered`), `Failures12/UnofferedCurve` (`tls12-ske-curve-offered`), `Server12Flight.ThisLibrarysClientAcceptsTheFlight` (`server12-ske-signed-client-random`, `server12-ske-signed-server-random`, `server12-ske-signed-params`) |
| ALPACA (2021) | A connection redirected to another service on a certificate valid for both, which accepts it because neither ALPN nor the name is enforced | ALPN is strict: a client refuses a protocol it did not offer, and a server with a list and no overlap refuses (`no_application_protocol`); a client checks the certificate against its name; a server picks its identity by the name | `Failures12/AlpnNotOffered`, `Failures12/AlpnProtocolNotOffered`, `Failures12/WrongHost`, `Server12Flight.AlpnIsChosenAsUnderTls13`, `Server12Choice.TheSuiteChoosesAmongIdentitiesForOneName` |

## Coverage

`make coverage` builds the library instrumented (`--coverage -O0`), runs every
test binary, and reports line coverage of `src/` (`tools/coverage.sh`). With
`GTLS_COVERAGE_LINES=1` it lists every line that never executed. The figure
alone says little, so every such line is classified:

- **reachable, tested elsewhere:** executed by a test whose objects are not
  instrumented;
- **defensive, unreachable:** a check that no input can reach, kept because
  it guards a contract held elsewhere, with the reason it cannot be reached.

A line that was reachable and had no test got one, and code that could not
be reached and guarded nothing was removed (the signer's out-of-memory arm in
`sign_cv`: certificate's signer never returns that result), so neither kind
appears below.

At 6da3496, after revocation (the status messages, stapling, the
evidence store, fetching by suspension, revocation across resumption),
97.7% of the 9,758 lines of `src/` executed. The 226 lines that did not are
205 defensive and unreachable and 21 reachable and tested elsewhere (the
same `gtls_from_gsec` lines); none is reachable without a test.
Classifying the run before the last fix found a defect: the issuer of a
want for an indirect CRL's signer below the certificate it speaks for was
never named, and the line returning none was among the three left without
a reason (fixed with a test; the other two are defensive and in the table). The pass also added tests of failure arms no
test had reached: the growth of a TLS 1.2 client's queue for its
ClientKeyExchange, an EndOfEarlyData and a dummy ChangeCipherSpec that
cannot be written ahead of an alert, the status store's checks limit passed
through, and a chain longer than the bound offered for stapling.
The table below is that commit's.

The previous pass, at 4172e92, measured 97.7% of the 8,157 lines of
`src/`. The 184 lines that did not are 163 defensive and unreachable, and 21 reachable and tested
elsewhere (`gtls_from_gsec`, an inline mapping that `testCore` checks case by
case); none is reachable without a test. Each reason names the lines it
classifies, and the script that builds this table refuses a never-executed
line no reason names and a named line that executed, so a reason cannot come
to cover a line it was not written for. The first run of this pass, at
26aab6a (the same `src/`, before the tests below), measured 97.2%: 243 lines,
92 of them not yet classified, most in code added since the earlier pass
(client authentication under both versions, post-handshake authentication,
tickets that carry the client's identity).

The earlier pass, at 6a4db22 (97.7% of 6,498 lines), added tests for each
growth of the output, each random draw and each allocation of a TLS 1.2
handshake, and for the parsers' refusals, and removed the signer's
out-of-memory arm in `sign_cv`, which certificate's signer never returns.

What this pass added, each a test of a line that was reachable and had none:

- the failure of the growth of the bytes a TLS 1.2 end holds for the
  CertificateVerify, at each message that can be the one to grow them: the
  client's at the ServerHello, ServerKeyExchange, CertificateRequest and
  ServerHelloDone, and the server's at its CertificateRequest and at the
  client's Certificate (empty) and ClientKeyExchange
  (`ClientAuth12Buffer.AGrowthOfTheHeldBytesThatFailsAtEachMessageFailsThatEnd`).
  ALPN names the server does not take place the crossing, and a 255-byte name
  it does take moves the ServerHello along so that every crossing is in
  reach; each case fails the one allocation of the next capacity and checks
  that the end failed for want of memory, with `internal_error`, the held
  bytes let go of and the secrets wiped;
- the failure of the growth of the server's handshake queue for its
  CertificateRequest, and of the client's for its CertificateVerify
  (`AllocAuthGrowth`), of the application queue for a post-handshake request
  (`Pha.TheQueueCannotGrowForTheRequest`), of the block a ticket carrying a
  long leaf is sealed into (`ResumeAuthIssue`), and of opening a ticket that
  carries an identity after a HelloRetryRequest
  (`PskRetry.OpeningALeftOutTicketThatCarriesAnIdentityCanRunOutOfMemory`);
- a client's Certificate and CertificateVerify that do not parse, and a
  message out of its place (a CertificateVerify with no Certificate before
  it; a second ClientKeyExchange where the CertificateVerify is due), under
  both versions (`ClientAuthFlight`, `ClientAuth12Flight`), each with its
  result and alert;
  and a leaf that does not parse under the test seam's chain verdict, which
  is still refused;
- malformed keyUsage and extendedKeyUsage values in a CertificateRequest's
  `oid_filters` (short, overlong, a bad unused-bit count, an unused bit set,
  each long-form length, and non-minimal and three-byte lengths), and a
  certificate of the chain that does not parse, passed over when matching
  `certificate_authorities` (`ClientAnswer`);
- a post-handshake Finished of the wrong length, a request whose extensions
  do not parse, and a selection callback that names an identity that is not
  there (`Pha`);
- a certificate-authorities hint list with a null name or an empty one;
- a serialized session's client-identity flag, digest and name length,
  checked under a valid integrity digest (`SessionBlob`).

No defect was found. One check that no state reaches was kept rather than
removed: the `S_WAIT_CV` disjunct of the flush that installs a server's
application key, so that the list names every state after the server's
flight.

The known-answer self-test fails only if `security` computes a wrong answer,
so its failure arms are defensive here; four plants
(`selftest-early-kat`, `selftest-derived-kat`, `selftest-master12-kat`,
`selftest-keyblock12-kat`) perturb each computation and require the
self-test to fail. Line numbers are those of the commit measured.

| File | Function | Lines | Kind | Why not executed |
| --- | --- | --- | --- | --- |
| `src/client/client.c` | `hello_view` | 348 | defensive, unreachable | the stored ClientHello is at least a header long: gtls_conn_start and gtls_conn_start_raw both refuse a shorter one |
| `src/client/client.c` | `offered_suite` | 359 | defensive, unreachable | hello_view fails only on a stored hello that does not parse, and gtls_conn_start and gtls_conn_start_raw both parse the hello before they store it |
| `src/client/client.c` | `offered_u16` | 377 | defensive, unreachable | hello_view fails only on a stored hello that does not parse, and gtls_conn_start and gtls_conn_start_raw both parse the hello before they store it |
| `src/client/client.c` | `offered_ext` | 402 | defensive, unreachable | hello_view fails only on a stored hello that does not parse, and gtls_conn_start and gtls_conn_start_raw both parse the hello before they store it |
| `src/client/client.c` | `offered_alpn` | 462 | defensive, unreachable | hello_view fails only on a stored hello that does not parse, and gtls_conn_start and gtls_conn_start_raw both parse the hello before they store it |
| `src/client/client.c` | `offered_alpn` | 466 | defensive, unreachable | both callers check offered_ext for ALPN first (the 1.2 ServerHello's flag check, and EncryptedExtensions' loop, which refuses any type not offered) over the same stored hello, and refuse an answer to an extension not offered before asking which protocol |
| `src/client/client.c` | `gtls_conn_gen_share` | 566 | defensive, unreachable | a scalar the generator drew always gives a public key on P-256 and P-384 (security rejects only zero and the order, which it never returns from its own scalar reduction) |
| `src/client/client.c` | `patch_binder` | 665 | defensive, unreachable | the hello was built with room for the binders it patches; the length check guards the arithmetic |
| `src/client/client.c` | `begin_early` | 700 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `on_hrr` | 944 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `accept_resumption12` | 1076 | defensive, unreachable | key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/client/client.c` | `on_server_hello12` | 1222 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `on_server_hello_inner` | 1373 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range); the shared secret was checked before |
| `src/client/client.c` | `on_encrypted_extensions` | 1465 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `on_certificate` | 1507 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `on_certificate_verify` | 1541, 1551 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `client13_after_check` | 1606 | defensive, unreachable | gtls_stream_pin_early installs the early write key from schedule.c_e, which begin_early derived when early data was offered and which is wiped only after this call (has_e = 0 below); install_keys fails otherwise only as KEYS says: key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/client/client.c` | `on_server_key_exchange` | 1829 | defensive, unreachable | the ServerKeyExchange parser bounds the parameters to an uncompressed point of at most 97 bytes |
| `src/client/client.c` | `session_identity` | 2057 | defensive, unreachable | SHA-256 over the chain of an identity the context holds fails only on a NULL argument, and the context refuses an identity without a chain |
| `src/client/client.c` | `gtls_client_resumed_revocation` | 2107 | defensive, unreachable | both callers run it only on a resumption of the session on offer: accept_resumption12 is called with c->offer after offer12(c) was checked non-NULL, and the 1.3 PSK arm is reached only when the suite's hash equals offered_hash(c), which is GTLS_HASH_NONE (equal to no suite's) when no 1.3 session is on offer |
| `src/client/client.c` | `session12` | 2150, 2151 | defensive, unreachable | session_identity fails only as above: SHA-256 over the chain of an identity the context holds fails only on a NULL argument, and the context refuses an identity without a chain |
| `src/client/client.c` | `on_new_session_ticket12` | 2177 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `queue_finished12` | 2213 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `on_finished12_inner` | 2243 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `keep_ticket` | 2402, 2403 | defensive, unreachable | the resumption PSK is HKDF-Expand-Label over the schedule's resumption secret: security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/client.c` | `keep_ticket` | 2416, 2417 | defensive, unreachable | session_identity fails only as above: SHA-256 over the chain of an identity the context holds fails only on a NULL argument, and the context refuses an identity without a chain |
| `src/client/client.c` | `on_message` | 2515, 2529, 2531 | defensive, unreachable | the 1.2 states are dispatched by version before this switch, NEW and FAILED connections are refused by every caller, and COUNT is not a state |
| `src/client/clientauth.c` | `path_not_after` | 108, 115, 123 | defensive, unreachable | the path was validated a moment before from the same kept chain, pool and trust store, so every certificate on it parses and its anchor is in the store |
| `src/client/clientauth.c` | `gtls_conn_check_peer_chain` | 142 | defensive, unreachable | callers handle an empty Certificate before asking, the parser caps the count at GTLS_CERT_MAX, and an end checks one peer chain: a handshake's, or a post-handshake one, which is refused once the client is authenticated |
| `src/client/clientauth.c` | `gtls_server_resume_identity` | 355 | defensive, unreachable | ticket decoding sets the identity flag together with the identity block and the leaf in it, and nothing is held from a peer at the ClientHello that resumes |
| `src/client/clientauth.c` | `on_client_certificate` | 458, 474 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/clientauth.c` | `on_client_cv_inner` | 529, 538 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/clientauth.c` | `gtls_server_accept_client` | 590 | defensive, unreachable | called from gtls_server_finish_client_auth after its own cert_requested check, and from gtls_server13/12_after_revocation, which rev_continue runs only for a check gtls_server_finish_client_auth suspended, which it does only with cert_requested set; nothing clears cert_requested |
| `src/client/clientauth.c` | `send_answer_inner` | 1067 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/clientauth.c` | `send_answer_inner` | 1074, 1075, 1076, 1077 | defensive, unreachable | certificate's signer fails with GCERT_ERR_IO only when the kernel generator fails (RSA's salt and blinding), which no test can cause, and otherwise only on a scheme that does not fit the key or too little room, which the choice of scheme and GCERT_SIG_MAX rule out |
| `src/client/clientauth.c` | `gtls_client_send_answer` | 1105 | defensive, unreachable | the only caller sends the answer when the server asked for it; the check keeps the function a documented no-op otherwise |
| `src/client/clientauth.c` | `gtls_server_on_client_certificate_verify12` | 1183 | defensive, unreachable | a 1.2 end that signs or checks a CertificateVerify has held the raw transcript since the ClientHello, and gtls_conn_absorb fails the connection on any error, so the held bytes are present and clean |
| `src/client/clientauth.c` | `gtls_server_on_client_certificate_verify12` | 1196 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/client/clientauth.c` | `send_certificate_verify12_inner` | 1259 | defensive, unreachable | a 1.2 end that signs or checks a CertificateVerify has held the raw transcript since the ClientHello, and gtls_conn_absorb fails the connection on any error, so the held bytes are present and clean |
| `src/client/clientauth.c` | `send_certificate_verify12_inner` | 1270, 1271, 1272, 1273 | defensive, unreachable | certificate's signer fails with GCERT_ERR_IO only when the kernel generator fails (RSA's salt and blinding), which no test can cause, and otherwise only on a scheme that does not fit the key or too little room, which the choice of scheme and GCERT_SIG_MAX rule out |
| `src/client/clientauth.c` | `gtls_conn_request_client_auth` | 1368 | defensive, unreachable | the context builds the request whenever a TLS 1.3 context checks clients (which needs post_handshake_auth), with an empty context byte and the signature_algorithms extension, so it is present and at least 7 bytes |
| `src/client/clientauth.c` | `on_pha_finished_inner` | 1435 | defensive, unreachable | a post-handshake answer is read only once the connection is connected, under the application read epoch |
| `src/client/clientauth.c` | `gtls_server_on_pha_message` | 1498, 1524, 1526 | defensive, unreachable | the only caller (on_post_handshake) enters only with an answer open (WAIT_CV or WAIT_FIN) or in WAIT_CERT with a Certificate, so WAIT_CERT with another type, WAIT_REVOCATION and NONE never reach the switch |
| `src/client/context.c` | `rsa_em_len` | 201, 202, 205 | defensive, unreachable | certificate stores an RSA modulus as its minimal magnitude and refuses a zero one, so there is no leading zero byte and no empty modulus |
| `src/client/context.c` | `build_identity` | 346, 347 | defensive, unreachable | the leaf was parsed just before, and certificate's parser checks the TLS feature extension whole (gcert_ext_parse_tls_feature refuses a malformed one), so the walk ends only in FORMAT |
| `src/client/context.c` | `build_one_request` | 524 | defensive, unreachable | the request builders return finish_message's b->err themselves, so the buffer cannot hold an error the result does not |
| `src/client/context.c` | `gtls_context_new` | 1217, 1218 | defensive, unreachable | revocation_fingerprint fails only if SHA-256 init, update or final fails, which happens only on a NULL argument: every buffer it feeds is a local array, the label, or a parsed responder's TBSCertificate (fp_cert takes a NULL certificate as length 0) |
| `src/client/revocation.c` | `gtls_conn_keep_staples` | 60 | defensive, unreachable | every caller keeps staples right after gtls_conn_check_peer_chain accepted the same chain, and that refuses a second chain (c->peer set) and a count over GTLS_CERT_MAX; staples are allocated only beside c->peer, and the 1.2 CertificateStatus is taken once (status_seen) with a count of 1 after a 1.2 Certificate, which keeps none |
| `src/client/revocation.c` | `rev_path` | 162, 179, 183 | defensive, unreachable | the path is the one gcert's chain builder validated a moment before (or before the suspension) from the same kept chain: at most GCERT_X509_CHAIN_MAX intermediates, each an index into the received certificates, each of which parsed when the path was built |
| `src/client/revocation.c` | `rev_path` | 188 | defensive, unreachable | the anchor index came from the context's trust store when the path was validated, a store only takes anchors it parsed, and certificate has no call that removes one, so the index still names an anchor that parses |
| `src/client/revocation.c` | `rev_run` | 264, 265, 266 | defensive, unreachable | gcert_revocation_check_path sets outcome_count to the check's path_len (revocation.h: GCERT_RevocationResult::outcome_count), which is p->n |
| `src/client/revocation.c` | `rev_judge` | 297, 298 | defensive, unreachable | the leaf was parsed by rev_path, and certificate's parser checks the TLS feature extension whole (gcert_ext_parse_tls_feature), so gtls_cert_must_staple never sees CORRUPT |
| `src/client/revocation.c` | `rev_judge` | 391 | defensive, unreachable | GCERT_PathVerdict has six values: REVOKED, BAD_STAPLE, UNREAD_REVOCATION and UNCHECKED_HARD are handled above, and CHECKED and UNCHECKED_SOFT are the two this test excludes |
| `src/client/revocation.c` | `rev_seal` | 460, 461 | defensive, unreachable | a validated path is the leaf, at most GCERT_X509_CHAIN_MAX intermediates and an anchor, so rev_path makes it mid_count + 2 long, at least 2 and at most GTLS_REV_IDS_MAX + 1 (the comment above says so; the _Static_assert ties the two maxima) |
| `src/client/revocation.c` | `rev_seal` | 465 | defensive, unreachable | gcert_revocation_id fails only on a NULL argument or a certificate without issuer, serial or key (every parsed certificate has them), a serial over 20 octets (the X.509 parser refuses one), or an issuer name that is not a well-formed Name (the path builder compared it with its issuer's subject by gcert_dn_equal, which refuses one); SHA-256 and SHA-1 over the key fail only on NULL |
| `src/client/revocation.c` | `http_url` | 665, 674 | defensive, unreachable | called only for a URL certificate marked fetchable (the && short-circuits), and certificate sets fetchable by the same case-insensitive comparison with 'http:' (path.c http_scheme), so the URL is at least five bytes and its scheme matches |
| `src/client/revocation.c` | `rev_wait_new` | 723, 759, 760 | defensive, unreachable | certificate names at most three targets for each certificate but the anchor (targets_for; add_target refuses past target_cap), each at depth 0 or 1 and at a position below the anchor's |
| `src/client/revocation.c` | `budget_cut` | 843 | defensive, unreachable | certificate reports GCERT_REVOCATION_LIMIT only after its spend() refused a verification, which is when it has spent the whole budget, and a first run's budget is all of max_revocation_checks; so the r->checks < max_revocation_checks test the && puts first is false whenever an outcome carries LIMIT, and the loop runs only over results without one (staple_reason is a single-evidence reason, which is never LIMIT) |
| `src/client/revocation.c` | `rev_continue` | 1014, 1015 | defensive, unreachable | cont is stored by rev_suspend from gtls_conn_check_revocation's argument, and every caller passes one of the five constants this switch names (client.c 1965 and 2184, clientauth.c 576 with SERVER13 or SERVER12, and 1457) |
| `src/client/revocation.c` | `replay_held_msg` | 1029 | defensive, unreachable | gtls_conn_hold writes each entry as its five-byte header and then all of its bytes, and fails the connection if either append fails (which frees what was held), so a held buffer that is replayed holds whole entries |
| `src/client/stream.c` | `traffic_secret` | 93 | defensive, unreachable | every epoch a connection installs keys for has its secret derived first; the stream layer installs only those |
| `src/client/stream.c` | `derive_keys` | 111 | defensive, unreachable | every epoch a connection derives keys for has its secret derived first (traffic_secret answers for it), and the schedule's hlen is set with the first secret |
| `src/client/stream.c` | `rotate` | 150 | defensive, unreachable | the next secret is HKDF-Expand-Label over the current one: key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/client/stream.c` | `gtls_stream_client_next_write_secret` | 162 | defensive, unreachable | called only by a connected client answering a post-handshake request, whose schedule is at stage 3 |
| `src/client/stream.c` | `gtls_stream_flush` | 377 | defensive, unreachable | a server's first record (at most 198 bytes: a ServerHello with a 32-byte session id and a P-384 share, or a HelloRetryRequest, which carries no cookie from this server) and its 6-byte dummy record fit in the output's first growth, to 256 bytes, so the dummy record never grows it; after a HelloRetryRequest ccs_once writes nothing |
| `src/client/stream.c` | `gtls_stream_flush` | 429, 453, 500 | defensive, unreachable | install_keys and rotate fail only on a secret not derived (the handshake secret exists before anything is queued at the handshake epoch, and 453 is guarded by stage >= 3) or a bad suite or key length, which the schedule and the negotiated suite never give |
| `src/client/stream.c` | `gtls_stream_flush` | 450 | defensive, unreachable | the flush that sends a server's flight installs its application key while the server waits for the client's Certificate, Finished or EndOfEarlyData; the server is in WAIT_CV only later, so the disjunct names a state no flush reaches with the handshake key, and is kept so the list names every state after the flight |
| `src/client/stream.c` | `gtls_stream_flush` | 465, 466, 467 | defensive, unreachable | every path that queues at the application epoch (KeyUpdate, NewSessionTicket, a post-handshake request or answer) does so on a connected end, whose flush has installed the application write key (the block above) in the same or an earlier flush; the branch keeps a later change from sealing one under the handshake key |
| `src/client/stream.c` | `gtls_stream_flush` | 477 | defensive, unreachable | the queue holds whole handshake messages: gtls_conn_queue is its only writer, every caller hands it one built message whose header gives its length, an append that fails adds nothing, and this loop consumes exactly one message each turn |
| `src/client/stream.c` | `open_failed` | 643, 644 | defensive, unreachable | gtls_record_open and gtls_record12_open return only MISMATCH, LIMIT, PROTOCOL or OK to this caller (the arguments are the connection's own) |
| `src/client/stream.c` | `opens_under_handshake` | 691 | defensive, unreachable | called only by a server that holds early data it cannot open, which needs a ClientHello processed and so a handshake secret |
| `src/client/stream.c` | `on_early_data` | 723 | defensive, unreachable | the early-data buffer is reserved to the allowance when early data is accepted, and the line before checks the allowance |
| `src/client/stream.c` | `process_record12` | 819, 820 | defensive, unreachable | check_header refuses every record type other than the four this switch names before a record is processed |
| `src/client/stream.c` | `process_record_inner` | 868 | defensive, unreachable | install_keys fails only as above |
| `src/client/stream.c` | `gtls_stream_replay_held` | 1077 | defensive, unreachable | with app_in's bound lifted to SIZE_MAX, stream_take stops before the end only on an error or a suspension, and nothing replayed can suspend again: the check that suspended has run (c->revocation is set, so gtls_conn_check_revocation returns at once) and a connection checks one peer chain |
| `src/client/stream.c` | `gtls_conn_on_key_update` | 1178 | defensive, unreachable | rotate fails only as above |
| `src/client/stream.c` | `gtls_conn_write` | 1271, 1272, 1273 | defensive, unreachable | a connected end's flush has installed its application write key; install_keys fails only as above |
| `src/client/stream.c` | `gtls_conn_write` | 1308 | defensive, unreachable | the loop stops at max_output_bytes and the output holds twice that and more, and a key at its limit is replaced (1.3) or closed (1.2) before this seal, so the seal never runs out of room or record numbers |
| `src/client/stream.c` | `gtls_conn_write_early` | 1378 | defensive, unreachable | the early write key is derived when early data is offered; install_keys fails only as above |
| `src/client/stream.c` | `gtls_conn_write_early` | 1386 | defensive, unreachable | as gtls_conn_write: the loop stops at max_output_bytes, under the output's size |
| `src/client/stream.c` | `gtls_conn_write_early` | 1394 | defensive, unreachable | the copy kept for a resend is reserved to the whole allowance when early data is offered (begin_early's gtls_buf_reserve), early_sent.max is the allowance, and len was checked against what is left of it, so the append never allocates or passes the bound |
| `src/client/verify.c` | `build_path` | 131, 133, 134, 135 | defensive, unreachable | the leaf was parsed before the path is built and pool entries that do not parse are skipped, so certificate's chain builder answers only OK, MISMATCH, LIMIT or OOM here |
| `src/client/verify.c` | `gtls_verify_chain_schemes` | 250, 269 | defensive, unreachable | called only after gtls_verify_chain_path accepted the same message and built the path from it, so it has a leaf and every certificate on the path parses |
| `src/core/core_internal.h` | `gtls_from_gsec` | 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 74 | reachable, tested elsewhere | testCore checks every mapping; the test's own object files are not instrumented, so this inline function is not measured there |
| `src/core/selftest.c` | `selftest_tls12` | 53, 63 | defensive, unreachable | a known-answer self-test fails only if security computes a wrong answer; the self-test's failure arm is exercised by the controls that plant a wrong answer |
| `src/core/selftest.c` | `gtls_selftest` | 81, 85, 86, 97 | defensive, unreachable | a known-answer self-test fails only if security computes a wrong answer; the self-test's failure arm is exercised by the controls that plant a wrong answer |
| `src/msg/msg.c` | `finish_message` | 2002 | defensive, unreachable | no message this library builds has a body of 2^24 bytes: every buffer they are built in is capped far below it |
| `src/record/record.c` | `prepare` | 79, 80 | defensive, unreachable | key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/record/record.c` | `gtls_record12_seal` | 476, 477 | defensive, unreachable | the AEAD seal fails only on a bad key or length, which the installed keys and the checked lengths never give |
| `src/schedule/schedule.c` | `gtls_traffic_keys` | 162, 163 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_transcript_init` | 185 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_transcript_update` | 204 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_transcript_restart` | 263, 264, 279 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_schedule_early` | 313, 314 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_schedule_early_psk` | 335, 336 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_schedule_early_traffic` | 352, 353 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_schedule_handshake` | 387, 388 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule.c` | `gtls_schedule_master` | 423, 424 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/schedule/schedule12.c` | `gtls_tls12_prf_in` | 133 | defensive, unreachable | the TLS 1.2 PRF is HMAC over a hash gtls_hash_len knows (others are refused above), so its MAC id is valid, and every NULL input has length 0: security's HMAC init, update and final fail only on a bad id or a NULL pointer with a length |
| `src/schedule/schedule12.c` | `gtls_tls12_traffic_keys_in` | 282 | defensive, unreachable | the TLS 1.2 PRF is HMAC over a hash this library chose: security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `check_retry` | 559 | defensive, unreachable | the first ClientHello was parsed under the same limits before it was stored |
| `src/server/server.c` | `emit` | 1210 | defensive, unreachable | every caller checks the builder's result before it emits, and security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `sign_cv` | 1237, 1238, 1239, 1240, 1241, 1242 | defensive, unreachable | certificate's signer fails with GCERT_ERR_IO only when the kernel generator fails (RSA's salt and blinding), which no test can cause, and otherwise only on a scheme that does not fit the key or too little room, which the choice of scheme and GCERT_SIG_MAX rule out |
| `src/server/server.c` | `send_authentication` | 1316 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `send_flight_inner` | 1359, 1406, 1436, 1460, 1479 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range); key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/server/server.c` | `queue_finished12` | 1595 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `send_flight12_inner` | 1728 | defensive, unreachable | an uncompressed point is at most 97 bytes, so the signed parameters always fit |
| `src/server/server.c` | `send_abbreviated12` | 1850 | defensive, unreachable | key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/server/server.c` | `accept_early` | 2053 | defensive, unreachable | SHA-256 over a PSK identity the parser bounded fails only on a NULL argument |
| `src/server/server.c` | `on_client_hello_inner` | 2119, 2135 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `on_end_of_early_data` | 2390 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `on_client_finished_inner` | 2431 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `on_client_key_exchange_inner` | 2519 | defensive, unreachable | key derivation and AEAD key setup from a secret the schedule holds fail only on a bad suite or key length, which the negotiated suite never gives |
| `src/server/server.c` | `on_client_finished12_inner` | 2636 | defensive, unreachable | security's SHA-256/384 update, snapshot and HKDF fail only on arguments these callers never pass (hash contexts that are live, lengths in range) |
| `src/server/server.c` | `gtls_server_on_message` | 2797, 2798, 2800 | defensive, unreachable | on_message sends a server here in one of two ways: once it has chosen TLS 1.2 (version 0x0303), whose states from then on are the 1.2 server states this switch names, and before that only in the four 1.3 server states its own switch names; NEW and FAILED connections are refused by every caller before on_message |
| `src/session/session.c` | `gtls_session_serialize` | 276, 277 | defensive, unreachable | SHA-256 over a buffer this function sized fails only on a NULL argument |
| `src/session/session.c` | `gtls_session_parse` | 443 | defensive, unreachable | SHA-256 over a buffer this function sized fails only on a NULL argument |
| `src/session/session.c` | `gtls_conn_set_session` | 618 | defensive, unreachable | SHA-256 over the chain of an identity the context holds fails only on a NULL argument, and the context refuses an identity without a chain |
| `src/session/ticket.c` | `gtls_ticket_seal` | 305 | defensive, unreachable | the AES-GCM seal fails only on a bad key or length, which the fixed key length and the lengths checked before it rule out |
| `src/status/status.c` | `gtls_status_store_new` | 108, 109 | defensive, unreachable | GCU_MUTEX_CREATE is pthread_mutex_init with default attributes, which glibc never fails, or InitializeSRWLock, which cannot fail; no test can make it fail |
| `src/status/status.c` | `from_gcert` | 200, 201, 204, 205, 206, 207 | defensive, unreachable | the two callers pass only: gcert_ocsp_parse's LIMIT (it never returns OOM, and its other errors are judged as MALFORMED, not passed here), and gcert_ocsp_check's LIMIT, OOM (only when responder CRLs are offered, and this store offers none), INVALID (only for NULL arguments, parsed certificates without serial, key or names, or an inconsistent option set, which the store checked first) or INTERNAL (only when a hash fails, on a NULL argument) |
| `src/status/status.c` | `gtls_status_store_set` | 265 | defensive, unreachable | the parser checks the extension whole: the leaf was parsed just before, and certificate's parser checks the TLS feature extension whole (gcert_ext_parse_tls_feature refuses a malformed one), so the walk ends only in FORMAT |
| `src/status/status.c` | `gtls_status_store_set` | 346, 347 | defensive, unreachable | SHA-256 over a certificate the caller passed, already checked non-NULL and non-empty, fails only on a NULL argument |
| `src/status/status.c` | `gtls_status_store_set` | 373 | defensive, unreachable | cap doubles from 8 and GTLS_STATUS_STORE_ENTRIES_MAX is 4096, 8 times 2^9, so the growth that reaches the maximum lands on it exactly, and a store at the maximum is refused before it grows; the clamp guards a maximum that is not 8 times a power of two |
| `src/status/status.c` | `gtls_status_store_remove` | 421 | defensive, unreachable | SHA-256 over a certificate the caller passed, already checked non-NULL and non-empty, fails only on a NULL argument |
| `src/status/status.c` | `gtls_status_store_get_report` | 446 | defensive, unreachable | SHA-256 over a certificate the caller passed, already checked non-NULL and non-empty, fails only on a NULL argument |
| `src/status/status.c` | `gtls_status_acquire` | 475 | defensive, unreachable | the only caller (gtls_staples_choose) passes the context's store after checking it is set, and a certificate of an identity's chain, which is non-empty; SHA-256 over it fails only on a NULL argument |

## Not here

What TLS 1.2 leaves out, each by decision, with the reason:

- **CBC suites.** MAC-then-encrypt with CBC padding is the root of the
  padding-oracle and timing attacks (BEAST, Lucky Thirteen, POODLE's TLS
  variants), and RFC 9325 section 4.2 recommends the AEAD suites. The six
  suites here are AES-GCM and ChaCha20-Poly1305 with ECDHE.
- **RSA key transport** (`TLS_RSA_*`). It has no forward secrecy, and its
  PKCS#1 v1.5 decryption is the Bleichenbacher oracle that ROBOT found again
  in 2017. RFC 9325 section 4.1 says not to negotiate it.
- **DHE, and the FFDHE groups.** TLS 1.2 cannot negotiate a finite-field group
  without RFC 7919, which few servers implement, and a server-chosen group is
  what Logjam exploited and Raccoon timed. RFC 9325 section 4.1 says not to
  negotiate DHE under 1.2. ECDHE over X25519, P-256 and P-384 covers every
  peer this library is for, so the FFDHE groups are not built for TLS 1.3
  either.
- **Renegotiation**, in both roles (RFC 9325 section 3.5). It is where the
  renegotiation injection and the triple handshake attacks live. What it was
  used for is done another way: a client certificate asked for
  mid-connection is TLS 1.3's post-handshake authentication
  ([Post-handshake authentication](#post-handshake-authentication)), and at
  the key-usage limit the connection closes and the caller reconnects. `renegotiation_info` is still sent and required, empty,
  so a peer knows this end is not vulnerable (RFC 5746).
- **The RFC 5246 master secret.** Only the extended master secret of RFC 7627
  is derived, and a handshake without it is refused, because the plain master
  secret is what makes the triple handshake possible.
- **Compression.** Its output length leaks secrets compressed beside
  attacker-chosen text (CRIME), RFC 9325 section 3.3 says not to use it, and
  TLS 1.3 removed it. Only the null method is offered or accepted.
- **Heartbeat** (RFC 6520). It does nothing a TCP stream needs, and its one
  well-known implementation was Heartbleed. The extension is never sent, and
  a record of its type is `unexpected_message`.
- **TLS 1.1, TLS 1.0 and SSL.** RFC 8996 deprecates TLS 1.0 and 1.1, and
  RFC 7568 deprecates SSL 3.0. A server refuses a hello that offers nothing
  newer than 1.1, and a client a ServerHello that chooses one, with
  `protocol_version`.
- **`TLS_FALLBACK_SCSV`** (RFC 7507). It guards a fallback to a version below
  the best both ends share, and this library has nothing below 1.2 to fall
  back to. RFC 8996 section 1.1 obsoletes it, and the RFC 8446 sentinel does
  that work between 1.3 and 1.2. A client never sends it, and a server ignores
  it as an unknown suite.
- **A server-side session-id cache.** It would be state shared across
  connections, with its own lifetime, eviction and locking, which a library
  that is given bytes and returns bytes has no place to keep. Tickets resume
  without it. A 1.2 server sends an empty session id in a full handshake, as
  RFC 5246 section 7.4.1.3 allows, and a client still resumes by id against a
  server that keeps a cache.
- **TLS 1.2 on the message interface.** It exists for QUIC, which requires
  TLS 1.3 (RFC 9001 section 4.2).

And beyond TLS 1.2: client authentication by renegotiation (TLS 1.3's
post-handshake authentication is built, over the record stream; QUIC forbids
it, RFC 9001 section 4.4); `psk_ke` without
ECDHE; external PSKs; a server-side ticket cache and revocation of tickets
(the way to refuse one is to retire its key); a replay store for early data
(the callback is the seam; the store is the caller's, and a ticket not used
for early data may be presented again until it expires, as RFC 8446 section 8
says of a server with no cache); early data under QUIC beyond exposing the
secret; a pure ML-KEM group, which keeps no ECDH part to fall back on should
ML-KEM fall; DTLS; I/O of any kind (revocation evidence is fetched by the
caller while the handshake waits, under Revocation), so a socket and HTTP over
this library are other libraries' work.
`GTLS_ContextConfig` has fields for an external PSK (`psk`, `psk_identity` and
their lengths); `gtls_context_new` refuses any value in them.
