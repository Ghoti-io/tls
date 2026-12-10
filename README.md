# Ghoti.io TLS

TLS 1.3 as a state machine over buffers, for both roles. **It does no I/O and
never touches a clock**: the caller owns the socket, the timers and the
fibers, hands in the bytes that arrived, takes the bytes to send, and passes
in a Unix second when a certificate has to be checked. It has two interfaces
over one connection type: **the record layer over a byte stream** (what TLS
over TCP needs: HTTP/2, `wss`), and **handshake messages by epoch with the
traffic secrets** (what QUIC needs). It is built on `certificate` (chains,
names, signatures) and `security` (the primitives). **Either role may also
speak TLS 1.2** (ECDHE with an AEAD, extended master secret required, under RFC
9325's profile), over the byte-stream interface, beside TLS 1.3 or alone.
**Client authentication is built for both versions, in both roles**: a
server asks for a client certificate, optionally or as a requirement, and
checks it against its own trust store; a client answers with the first of its
identities that fits the request, or with none. Under TLS 1.3 a server may
also ask after the handshake, once it knows what the client wants (RFC 8446
post-handshake authentication, off unless both ends turn it on). **Session
tickets and resumption are built, in both roles and both versions, and
stateless**: a server seals
the state of a session into the ticket under a key the caller supplies and
keeps nothing, a client keeps each ticket as a `GTLS_Session` the caller can
serialise and hand to a later connection, and a ticket that does not qualify is
a full handshake, not an error ([`session.h`](include/ghoti.io/tls/session.h),
[design](documentation/design.md#tickets-and-resumption)). **Early data
(0-RTT) is built in both roles and is off until a caller turns it on**: a server
accepts it only when the context also supplies the replay decision (a callback
given a stable name for the ticket; the library keeps no state, so the store is
the caller's), delivers it through a read of its own so that replayable bytes are
told from the rest, and a client sends it before the server's answer and gets it
back to send again if the server refuses
([design](documentation/design.md#early-data)). A server that does not accept an
offer skips the early records.

## Example

[`examples/echo.c`](examples/echo.c) is an echo server and its client over TCP
on the loopback, the whole shape of a caller that owns a socket (it is also the
peer the interop gates talk to). Its options cover client authentication as
well: `--chain`, `--key` and `--next-identity` give either end its
identities, `--client-auth request|require` has the server ask in the
handshake, `--post-handshake-auth` and `--pha request|require` (with
`--pha-path` under `--http`) ask after it, `--refuse-peer` installs a policy
callback that refuses, and `--feed-records` hands the library one record at a
time. For revocation, `--staple` gives a certificate an OCSP response to
staple from a status store (`--staple-time` sets when it was stored), `--crl`
and `--ocsp` load evidence into a revocation store, and `--revocation
soft|hard` and `--revocation-scope path|leaf` set the policy; each end prints
what the check decided and what it stapled. The file comment lists them all.
The core of the client:

```c
#include <ghoti.io/tls/tls.h>

GCERT_TrustStore * trust;
gcert_trust_new(NULL, NULL, &trust);
gcert_trust_add_system(trust, NULL, NULL);        /* the operating system's roots */

GTLS_ContextConfig config;
gtls_context_config_default(&config);
config.trust = trust;
config.alpn = (const char * const[]){"h2", "http/1.1"};
config.alpn_count = 2;
GTLS_Context * context;
gtls_context_new(NULL, &config, &context);

GTLS_Conn * conn;
gtls_conn_new(context, "example.com", 11, &conn); /* SNI, and the name the certificate must carry */
gtls_conn_start(conn);                            /* queues the ClientHello */

for (;;) {
  const unsigned char * out; size_t n;
  gtls_conn_stream_output(conn, &out, &n);        /* records to send: handshake, replies, data, alerts */
  size_t sent = send(fd, out, n, 0);              /* any amount is fine */
  gtls_conn_stream_consume(conn, sent);
  if (gtls_conn_is_failed(conn)) break;           /* gtls_conn_failure, gtls_conn_alert, gtls_conn_peer_alert */

  n = recv(fd, buf, sizeof buf, 0);
  if (n == 0) { gtls_conn_stream_eof(conn); break; }   /* GTLS_ERR_TRUNCATED unless close_notify came first */
  size_t used;
  gtls_conn_stream_feed(conn, buf, n, unix_time, &used);   /* may take less: read, then offer the rest */
  size_t got;
  while (gtls_conn_read(conn, plain, sizeof plain, &got) == GTLS_OK && got) { /* decrypted data */ }

  if (gtls_conn_is_connected(conn)) gtls_conn_write(conn, "hello", 5, &got);
}
```

A server is the same loop with a context made from identities and
`gtls_conn_new_server`:

```c
GTLS_Identity identity = {chain, chain_lens, chain_count, key, names, name_count};
config.role = GTLS_ROLE_SERVER;
config.identities = &identity;       /* more than one: chosen by the client's server_name,
                                        preferring a chain whose signatures it listed */
config.identity_count = 1;
config.strict_server_name = 1;       /* refuse a name no identity answers to (RFC 9325 3.7) */
config.alpn = ..., config.alpn_count = ...;   /* the first the client offered is selected */
gtls_context_new(NULL, &config, &context);
gtls_conn_new_server(context, &conn);
gtls_conn_start(conn);
```

[`examples/handshake.c`](examples/handshake.c) shows the message interface
without a network.

## Building

```bash
export PKG_CONFIG_PATH="$PWD/../../.local/share/pkgconfig"   # cutil, security and certificate installed
make test PREFIX="$PWD/../../.local"
```

`pkg-config` is the only way this library finds `cutil`, `security` and
`certificate`; there is no sibling-checkout fallback. `make help` lists the
targets. `tools/fetch.sh` re-downloads RFC 8448 and checks it against its pin;
`make test` does not need the network, because the text is committed.

`make check-interop PREFIX=...` runs OpenSSL's `s_server` and `s_client` in a
container (podman, or `$GHOTI_CONTAINER_ENGINE`) against `examples/echo.c` in
both roles; it needs the image `libs/certificate` builds with `make
oracle-build`, and fails rather than skipping when it cannot reach it.
`make interop-plants` plants a defect at a time and requires the same cases to
fail. `make test` runs no container. `make fuzz` runs the nine fuzzers
(`clang` with libFuzzer).

## The API in prose

- **`GTLS_Context`**, from a **`GTLS_ContextConfig`** (`gtls_context_config_default`,
  `gtls_context_new`): the role, the trust store (a client's), identities (a
  server's: a chain, the key that signs, and the names it answers to, with
  `strict_server_name` to refuse a name none answers to and
  `require_server_name` to refuse a hello naming nothing), ALPN
  names, suites, groups (by default X25519MLKEM768, SecP256r1MLKEM768,
  X25519, P-256, P-384; the two ML-KEM hybrids under TLS 1.3 alone, and a
  default client sends shares for the first and for X25519), signature
  schemes and `GTLS_Limits`. Immutable once
  made, shared by any number of connections, and **it outlives them**, as do
  the trust store, the allocator and the private keys it was given. The chains
  are copied. The library starts no thread and keeps no global state:
  connections from one context may run on any number of threads at once, each
  connection on one thread at a time, and a session may be offered by several
  at once; a callback runs on the thread of the connection it is about
  (`documentation/design.md`, "Threads"). A context of either role may enable TLS 1.2 (`versions`,
  `tls12_suites`; and `sig_algs_cert`). An external pre-shared key is refused
  with `GTLS_ERR_UNSUPPORTED` rather than ignored, and a setting that only
  client authentication reads (a server's `trust`, `sig_algs_cert`, required
  policies or peer policy without a `client_auth` mode) with
  `GTLS_ERR_INVALID`, since it would look like protection it is not giving.
- **Client authentication**, in both versions and both roles: a server's
  `client_auth` (`GTLS_CLIENT_AUTH_REQUEST` or `_REQUIRE`) asks for a client
  certificate and checks it against its `trust` for the purpose clientAuth,
  with `required_policies` and a `peer_policy` callback after the library's
  own checks; a client answers from its `identities`, choosing by the
  request's schemes, hints and filters or through `select_identity`, and
  sends an empty Certificate when nothing fits. `gtls_conn_client_auth` says
  what happened (not requested, declined, authenticated, refused) and which
  identity; `gtls_conn_peer_certificate` and `gtls_conn_peer_chain` give the
  chain. TLS 1.3 post-handshake authentication (`post_handshake_auth`,
  `gtls_conn_request_client_auth`) asks again after the handshake; a ticket
  issued to an authenticated client carries its identity into the resumption,
  checked again there.
- **Revocation of the peer's certificates** (both roles, both versions and
  both interfaces): every ClientHello offers `status_request`, and once the
  server has proven possession of its key the client checks every
  certificate of the validated path but the anchor (or the leaf alone, under
  `revocation_scope`) against the OCSP responses the server stapled and the
  CRLs and responses in the caller's `revocation_store`, through
  `certificate`'s `gcert_revocation_check_path`. With `revocation_fetch`
  the handshake suspends when that evidence leaves a certificate
  undecided: `gtls_conn_revocation_wanted` names each certificate's OCSP
  request and its `http:` URLs, the caller fetches (the library does no
  I/O) and hands the answers to `gtls_conn_revocation_answer`, or says
  `gtls_conn_revocation_unavailable`, and `gtls_conn_revocation_resume`
  judges them, stores the usable ones and goes on; nothing is sent or read
  in between, and a server issues no ticket before the verdict. A revoked
  certificate (`GTLS_ERR_CERT_REVOKED`, `certificate_revoked`), an
  unsatisfactory staple, and a must-staple leaf (RFC 7633) without a
  satisfactory staple (`GTLS_ERR_CERT_STATUS`,
  `bad_certificate_status_response`) refuse the handshake in every mode. A
  certificate with no usable evidence is what `revocation_mode` decides: its
  zero value is **soft** (go on, reported unchecked), so a context that sets
  nothing still connects; `GTLS_REVOCATION_HARD` refuses it
  (`GTLS_ERR_CERT_UNCHECKED`, `certificate_unknown`). That default is the
  opposite of `certificate`'s, where a zeroed `GCERT_RevocationPolicy` is
  hard. `gtls_conn_revocation` reports each certificate's outcome, and the
  `peer_policy` callback is shown it, so it can refuse an unchecked leaf for
  one peer. A server that asks for client certificates checks the client's
  path the same way, with the same settings, once the client's
  CertificateVerify and Finished have verified: revoked is
  `certificate_revoked`, an unsatisfactory client staple `bad_certificate`,
  and no usable evidence under hard mode `certificate_unknown`, under
  request mode as under require. Its TLS 1.3 CertificateRequest asks for
  staples. A client leaf's must-staple is reported, not enforced. A chain
  sent after the handshake (post-handshake authentication) is checked the
  same way before it is reported: its request asks for staples and a client
  of this library staples, and with `revocation_fetch` the check waits for
  the caller's fetch while the connection carries on, application data
  flowing both ways.
- **Revocation across resumption** (both roles, both versions): a client's
  session and a server's identity ticket seal the check's bound (the
  earliest expiry of the evidence that found the path good, and no later
  than the check's time plus `revocation_recheck` when a certificate was
  left unchecked) and the `GCERT_RevocationId` of each certificate of the
  path but the anchor, under a fingerprint of the revocation settings; a
  context with no revocation setting seals them only when a staple decided
  something. Past the
  bound, with an identifier the `revocation_store` now shows revoked, or
  under other revocation settings, the session is passed over and a full
  handshake checks the path again; a client also offers no session past the
  earliest notAfter of the server's path. A ticket the identifiers do not
  fit is withheld whole.
- **OCSP stapling from this end** (`status.h`): a thread-safe
  `GTLS_StatusStore` holds an OCSP response for each certificate of this
  end's identities. `gtls_status_store_set` checks a response against the
  certificate and its issuer and keeps it only when it is usable, good or
  revoked, and says when it stops being sent and when the next one is due;
  the caller fetches (this library never does). A server with
  `status_store` staples while a response is fresh: under TLS 1.2 the
  leaf's, in a CertificateStatus, echoing `status_request` only when it
  does; under TLS 1.3 each certificate's on its own CertificateEntry; never
  on a resumption. A revoked response is sent, a stale one never.
  A client staples its own identity under TLS 1.3 when the request asks.
  `gtls_conn_staple_report` says what was sent or withheld and why; a
  must-staple identity without a fresh response still handshakes, and is
  reported and counted by the store.
- **`GTLS_Conn`** (`gtls_conn_new`, `gtls_conn_new_server`, `_start`, `_free`):
  one connection, driven through one interface.
- **The stream interface** (`record.h`): `gtls_conn_stream_feed`,
  `gtls_conn_stream_output` and `_consume`, `gtls_conn_write` and
  `gtls_conn_read`, `gtls_conn_close`, `gtls_conn_key_update`,
  `gtls_conn_stream_eof`. Records of any size arrive in any number of pieces,
  down to one byte; output is drained in any amount, so a short socket write is
  never a protocol event. The nonce is built inside, from a sequence number
  that is never reused; a key that has protected `max_records_per_key` records
  is replaced before the counter runs out. `GTLS_ERR_CLOSED` ends a clean
  stream; `GTLS_ERR_TRUNCATED` is one that ended without `close_notify`.
- **The message interface** (`conn.h`): `gtls_conn_feed`,
  `gtls_conn_pending_output`, `gtls_conn_consume_output`. Handshake bytes in
  and out, tagged with the epoch (`GTLS_EPOCH_INITIAL`, `_HANDSHAKE`,
  `_APPLICATION`), and **`gtls_conn_secret(epoch, direction)`**: the handshake
  secrets once ServerHello is settled and the application secrets once the
  server's Finished has gone out or verified, the direction being the local one.
  `gtls_traffic_keys`, `gtls_hkdf_expand_label` and `gtls_derive_secret` are
  exported for QUIC's own labels (RFC 9001 section 5).
- **Tickets and resumption** (`session.h`): a server's context takes a keyring
  of `GTLS_TicketKey` (`ticket_keys`) and sends `ticket_count` tickets after
  each TLS 1.3 handshake, and one in each full TLS 1.2 handshake whose client
  asks (none in an abbreviated one);
  a client's connection holds a `GTLS_Session` for each
  (`gtls_conn_session_count`, `gtls_conn_session`), which `gtls_session_serialize`
  writes and `gtls_session_parse` reads, and offers one with
  `gtls_conn_set_session` before start; `gtls_conn_resumed` says what happened.
- **What was negotiated**: `gtls_conn_suite`, `_group`, `_alpn`,
  `_server_name_acknowledged`, `_retried`, `_renegotiation_attempts` (the
  TLS 1.2 requests to renegotiate refused after the handshake so far, for a
  protocol that must end the connection at the first); a server's `gtls_conn_server_name`
  (what the client sent) and `gtls_conn_identity` (which was chosen); a
  client's `gtls_conn_peer_certificate`.
- **Results** are `GTLS_Result`: the suite's nine, and one per reason a
  handshake or a stream is refused (`GTLS_ERR_FINISHED`, `_SIGNATURE`,
  `_DOWNGRADE`, `_CERT_HOST`, `_CERT_EXPIRED`, `_CERT_NOT_YET_VALID`,
  `_CERT_ISSUER`, `_CERT_PURPOSE`, `_CERT_INVALID`, `_CERT_REVOKED`,
  `_CERT_STATUS`, `_CERT_UNCHECKED`, `_SERVER_NAME`, `_PROTOCOL`, `_NO_COMMON`,
  `_ALPN`, `_ALERT`, `_TRUNCATED`, `_CLOSED`, ...). `gtls_conn_alert` is the
  alert this end sent (in stream mode it is already in the output) or would
  send, `gtls_conn_failure` the reason, and `gtls_conn_peer_alert` the peer's.
  A failed connection has wiped every secret.
- **Limits**: every quantity a peer controls is capped by `GTLS_Limits`
  (message size, whole-handshake size, ClientHello size, certificates,
  stapled OCSP responses, extensions, signature, ticket and cookie sizes,
  tickets, padding in a record, unread data, key updates, empty records in a
  row, ignored warning alerts, queued output). A cap reached is
  `GTLS_ERR_LIMIT`, never a truncation. 0 in a field is the default, so a cap
  of zero where it means something (padding, key updates, empty records,
  warnings, ticket size, cookie size, early data) is written
  `GTLS_LIMIT_ZERO`. One default is not a number: `max_status_responses` at 0
  is `max_certificates` as set, so a longer chain may staple every entry.

What it checks is in [`documentation/design.md`](documentation/design.md), with
the version and deviations it implements: RFC 8446 (TLS 1.3), RFC 6066 (SNI
and `status_request`), RFC 7633 (must-staple),
RFC 7301 (ALPN), RFC 7685 (padding), draft-ietf-tls-ecdhe-mlkem-05 and
draft-ietf-tls-hybrid-design-16 (the ML-KEM-768 hybrids), RFC 8448 for the known answers, and for
TLS 1.2 in both roles RFC 5246, RFC 7627 (extended master secret), RFC 5746
(`renegotiation_info`), RFC 8422 (ECDHE and ECDSA), RFC 9325 and RFC 9155.

## Status

**Built (2026-10-06):** the TLS 1.3 handshake in both roles: key schedule and
transcript (including HelloRetryRequest), the ClientHello and every message a
client receives, the server's ClientHello reading, choices (identity by SNI,
suite, group, scheme, ALPN) and flight, the state tables, chain and name
verification through `certificate`, secrets by epoch, and the record layer
over a stream with `KeyUpdate`, `close_notify` and a truncation check. Checked
against RFC 8448 byte for byte in both roles and as records (the simple 1-RTT
and HelloRetryRequest traces), against OpenSSL in both roles (`make
check-interop`), against real chains in negative handshakes, with an
allocation-failure sweep over both roles and the stream, a wipe check, a
constant-time gate for `Finished`, six fuzzers (messages, client, server,
records, record streams, and two endpoints with mutated bytes), and the
sanitizer matrix.

**Built (2026-10-08):** session tickets and PSK resumption in both roles
(`psk_dhe_ke`, binders, the age window, rotating ticket keys, a client session
that serialises), checked against RFC 8448's resumed trace, against OpenSSL in
both roles for every suite and group, a HelloRetryRequest and ALPN, with the
cases that must fall back to a full handshake, and with two more fuzzers (a
resuming pair with mutated bytes, and the session blob and ticket).

**Built (2026-10-08, later):** early data in both roles, checked against RFC 8448's
0-RTT trace byte for byte (the early secret, key, IV and the sealed records) and
against OpenSSL in both roles, accepted and refused (a callback that says no, a
replay, another ALPN protocol, a retry, a ticket that did not resume), with the
pump fuzzer sending early data in both directions.

**Built (2026-10-09):** a connection that is told it is QUIC
(`GTLS_ContextConfig::omit_end_of_early_data`) leaves out `EndOfEarlyData` in both roles at
the message interface (RFC 9001 section 8.3); a limit can be written as zero
(`GTLS_LIMIT_ZERO`); and the temporaries that hold a secret are kept where a test can see
them, with a plant for each wipe. `make check-controls` runs every planted defect
(`tools/controls.sh`) incrementally.

**Built (2026-12-04):** the TLS 1.2 key schedule (the PRF, the extended
master secret, the key block and `Finished`) and TLS 1.2 record protection
(RFC 5246 AEAD records, AES-GCM with the sequence number as its explicit nonce,
and ChaCha20-Poly1305), checked against NIST's vectors and three recorded
OpenSSL handshakes; and two caps for both versions, on empty application
records in a row and on ignored `user_canceled` warnings.

**Built (2026-12-04, later):** the TLS 1.2 client, beside TLS 1.3 or alone,
over the stream interface: the six ECDHE AEAD suites, X25519, P-256 and P-384,
RSA (PKCS#1 and PSS), ECDSA and Ed25519 server keys, the extended master
secret required, `renegotiation_info` and no renegotiation (a HelloRequest is
answered with `no_renegotiation`), the downgrade sentinels, and
`signature_algorithms_cert` for both versions. Checked against a scripted TLS
1.2 server built from this library's own pinned pieces, with a test for every
refusal and its alert, and against OpenSSL's `s_server -tls1_2` for every
suite, group and scheme, ALPN, the name, and the refusals.

**Built (2026-12-04, later still):** the TLS 1.2 server, beside TLS 1.3 or
alone: the version settled from `supported_versions` or the legacy version,
with the downgrade sentinel from a server that could have done 1.3; the
identity, suite and signature scheme chosen together (by name, then by what
the key can serve, preferring a chain the client listed the signatures of);
the extended master secret and the renegotiation signal (extension or SCSV)
required; and a ClientHello after the handshake answered with
`no_renegotiation`. Checked in loopback against this library's client, against
a scripted TLS 1.2 client with a test for every refusal and its alert, and
against OpenSSL's `s_client -tls1_2` for every suite, group and scheme, ALPN,
the name, and the refusals.

**Built (2026-12-04, last):** TLS 1.2 resumption in both roles (RFC 5077 tickets,
and a client resuming by the session id of a server that sends no ticket), the
abbreviated handshake of RFC 5246 section 7.3 under extended master secret, a
version-bound ticket state and session blob, checked against scripted 1.2 peers
for every condition that resumes or falls back and every refusal, and against
OpenSSL in both roles for every suite, ALPN, a client or server with both
versions, and the cases that must fall back to a full handshake.

**Built (2026-12-05):** TLS 1.2 under the fuzzers and the controls. The seeds
of the fuzzers that drive a handshake are real 1.2 conversations in both
roles, full and abbreviated, and the seed corpus must reach every 1.2 state;
a ninth fuzzer, `fuzz_record12`, checks 1.2 record protection against a
reference that builds each record's nonce and additional data on its own
(the AEAD and the key block it shares with the library), and ChangeCipherSpec
handling inside a connection.
Every TLS 1.2 check the design names has a planted defect that a named test
is seen to catch, and `documentation/design.md` tables them, with the known
TLS 1.2 attacks and how each is refused.

**Built (2026-12-05, later):** TLS 1.2 under the heavy gates, once, over the
final code: ASan and UBSan, Valgrind, an allocation-failure sweep over every
allocation of a 1.2 conversation in both roles (and of each random draw), a
check that each 1.2 secret is wiped where it goes out of use and that no
handshake or application plaintext reaches a freed block, the
constant-time gate, every fuzzer, the 32-bit and big-endian targets (which
reproduce the recorded 1.2 handshakes byte for byte and run a 1.2 loopback),
and Windows under wine. Every line of `src/` that the tests never execute is
classified in `documentation/design.md`, under Coverage.

**Built (2026-12-07):** client authentication in the handshake, in both
versions and both roles: a server asks optionally or as a requirement, names
the CAs it trusts (or a list, or none), checks the client's chain for
clientAuth, its CertificateVerify and Finished, and lets a policy callback
refuse; a client picks the first identity that fits the request (or lets a
callback pick) and otherwise answers with an empty Certificate. Under TLS 1.2
both ends keep the handshake bytes the CertificateVerify signs only while it
can be needed, and wipe them. Both ends report the outcome and the peer's
chain, which can still be read after a failure, to log why. A ticket issued
to an authenticated client carries its certificate, the earliest notAfter of
its path, its policies and a digest of the server's client-authentication
configuration, so it resumes as that client, early data included, until the
path expires or the configuration changes; the policy callback sees the
resumed identity again, and a ticket too long for the connection's limit is
withheld rather than issued without the identity.

**Built (2026-12-07):** post-handshake client authentication under TLS 1.3,
both roles, off unless both contexts turn it on: a server asks on a
connected connection, with a fresh random context and the handshake's lists,
and checks the answer as it checks a handshake's, its Finished keyed from the
client's application traffic secret of the generation that protects it (any
number of KeyUpdates before the answer); application data and KeyUpdates may
come before the answer, and nothing may come between its messages. A
connection has one client identity, tickets issued after the answer carry
it, and each ticket's nonce is unique to its connection. Never under TLS 1.2,
over the message interface (QUIC), or under HTTP/2. Checked by both ends
against a Finished and transcript the tests compute on their own.

**Built (2026-12-07, later):** client authentication under the heavy gates,
once, over the final code: ASan and UBSan, ThreadSanitizer over connections
from shared contexts on several threads (a new test, `testThreads`, and a
`make test-tsan` that refuses dependencies not built for it), Valgrind, an
allocation-failure sweep over TLS 1.3 client authentication and a
post-handshake answer, a scan of freed blocks for what client authentication
holds (the TLS 1.2 handshake bytes, the client's leaf, a post-handshake
exchange, an identity ticket issued or withheld), the constant-time gate,
every fuzzer (the TLS 1.2 server fuzzer now asks for a client certificate,
seeded with a scripted client flight for each check it makes), the 32-bit and
big-endian targets, and Windows under wine. A KeyUpdate request that arrives
while this end's own request waits to go out is answered (it was taken for
the answer). Every line of `src/` the tests never execute is classified in
`documentation/design.md`, under Coverage.

**Built (2026-12-08):** a client's revocation check of the server's path in
both versions and both interfaces, from staples and a caller's evidence store,
with must-staple.

**Built (2026-12-09):** OCSP stapling from a status store (a server's, both
versions; a client's own identity, TLS 1.3), and a server's revocation check
of its client's path.

**Built (2026-12-09):** fetching revocation evidence by suspending the
handshake, in both roles, both versions and both interfaces.

**Built (2026-12-09):** revocation across resumption in both roles and both
versions (the bound and the identifiers sealed in sessions and identity
tickets, the session blob at version 4), and the revocation check of a chain
sent after the handshake, with staples and fetching.

**Built (2026-12-09, later):** revocation under the heavy gates, once, over
the final code (GCC 16.2.0; clang 19.1.7 for the fuzzers): `make test` is
1,667 tests in 45 binaries, fourteen of them skipping themselves where a
role does not apply; ASan and UBSan, and Valgrind over all 45 binaries, are
clean; ThreadSanitizer is clean with the evidence store and the status store
shared under contention, and its two plants are caught, and the
constant-time gate and its three plants hold, both measured before the last
three fixes, none of which touches shared state or branches on a secret;
every fuzzer replayed its seeds and then ran 300 seconds (61 million inputs,
a new status-store harness and a revocation mode of the pump among them)
without a trap, before the last fix, whose code `make test` runs every seed
through; `controls.sh` catches every
one of its 1,212 plants; coverage is 97.7% of 9,758 lines, every line never
executed classified in `documentation/design.md`; the 32-bit and big-endian
targets give the host's answers; and under wine 1,667 tests ran, all
passing but the same fourteen. OpenSSL, GnuTLS, tlsfuzzer and BoGo give
their pinned results (OpenSSL 361 cases, GnuTLS 235, tlsfuzzer 174 scripts,
BoGo 938 passing). The pass found two defects, each fixed with a test: a
post-handshake message longer than a record (a CertificateRequest with a
long list of authorities, or a Certificate with a long chain) went out as
one oversized record, and the issuer named for an indirect CRL's signer that
is elsewhere on the path than the next certificate was none, or could be
the wrong one.

**Built (2026-12-10):** a server's two settings for the client's
`server_name`, both off by default and both under either version:
`strict_server_name` refuses a name no identity answers to with a fatal
`unrecognized_name` (RFC 9325 section 3.7) and never serves a name it
recognizes with the default identity's certificate, and
`require_server_name` refuses a hello that names nothing, as a client that
reached the server by its address does. The name is taken without one
trailing dot, and an IP literal sent as a name counts as none; a refused
name stays readable to log. And `gtls_conn_renegotiation_attempts`, the
count of TLS 1.2 renegotiation attempts refused after the handshake, so
that HTTP/2 can end the connection at the first (RFC 9113 section 9.2.1).

**Built (2026-12-10, later):** the hybrid key exchange of
draft-ietf-tls-ecdhe-mlkem-05 under TLS 1.3, in both roles: X25519MLKEM768
and SecP256r1MLKEM768, first in the default group list, with every length and
validity check and its alert, a HelloRetryRequest into either, and
resumption and early data in either; never negotiated under TLS 1.2. Checked
against peers written from the draft, with a plant for each check and for
each wipe ([design](documentation/design.md#hybrid-key-exchange)), and
against OpenSSL 3.5.7 in both roles: each hybrid alone, by a
HelloRetryRequest, resumed and with early data, and the default policy
against OpenSSL's; and BoringSSL's runner passes sixteen of its
X25519MLKEM768 tests.
SecP384r1MLKEM1024 is not built: it needs ML-KEM-1024.

**Not built, in the order they are planned:** the `http`
adapter; QUIC
hardening and DTLS. Left out of TLS 1.2 by decision, with the reasons in
`documentation/design.md`: CBC and RSA key transport suites, DHE and the
FFDHE groups, renegotiation, the RFC 5246 master secret (only the extended
master secret is derived), compression, heartbeat, versions below 1.2,
`TLS_FALLBACK_SCSV`, a server-side session-id cache, TLS 1.2 on the
message interface, and `status_request_v2` (RFC 6961), which RFC 8446
deprecates (a TLS 1.2 server staples its leaf; intermediates' status comes
from the evidence store or a fetch).
Nothing here has run on macOS, and Windows only under wine
(`suite/tools/xwin/tls.sh`; `TODO(windows)` in the Makefile).

Patches are not being accepted at this time; see CONTRIBUTING.md.
