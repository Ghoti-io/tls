/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io TLS.
 *
 * Ghoti.io TLS is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io TLS is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file echo.c
 *
 * An echo server and its client over TCP on the loopback, built on the
 * record layer (record.h): the whole shape of a caller that owns a socket.
 * The library does no I/O; this program does it all, with poll(), and the
 * library is handed bytes and gives bytes back.
 *
 * It is also the peer the interop gate runs OpenSSL against (tools/oracle):
 * the same program is the server that `openssl s_client` talks to and the
 * client that talks to `openssl s_server`, so every handshake is checked by a
 * second implementation in both roles.
 *
 *   echo server [options] PORT           accept a connection, echo it, close
 *   echo client [options] HOST PORT      connect, send a line, print the echo
 *
 * Options (repeat --chain, --ca and --alpn for more than one):
 *   --chain FILE     a DER certificate to present, leaf first: a server's
 *                    identity, or a client's for a server that asks for one
 *   --key FILE       the leaf's private key, PKCS#8 DER
 *   --name NAME      a server name the identity answers to      (server)
 *   --next-identity  start another identity: the --chain, --key and --name
 *                    that follow are its; a server's first is its default, a
 *                    client answers with the first that fits the request
 *   --ca FILE        a DER trust anchor: the server's chain is checked
 *                    against it (client), or a client's (server, with
 *                    --client-auth or --post-handshake-auth, and only then)
 *   --client-auth MODE  ask for a client certificate in the handshake:
 *                    request (an empty answer goes on unauthenticated) or
 *                    require (server)
 *   --post-handshake-auth  offer post-handshake authentication (client), or
 *                    allow asking for it (server; TLS 1.3)
 *   --pha MODE       ask for a client certificate once the handshake is done,
 *                    request or require, if the client offered post-handshake
 *                    authentication (server, with --post-handshake-auth)
 *   --feed-records   hand the library one record at a time, and send what it
 *                    queued after each, rather than all one read returned:
 *                    what the peer gets back then depends on its records
 *                    alone, not on how they were batched into reads (a run
 *                    of KeyUpdate requests read together is answered once,
 *                    as RFC 8446 section 4.6.3 allows; fed apart, each is)
 *   --pha-path TEXT  with --pha and --http: ask when a request containing TEXT
 *                    arrives, rather than at once, and answer it once the
 *                    client's answer is in (server)
 *   --refuse-peer    a policy callback that refuses the peer's chain after
 *                    the library's checks pass (access_denied)
 *   --server-name N  the name to send and verify, default HOST  (client)
 *   --alpn NAME      a protocol to offer (client) or accept (server)
 *   --suites LIST    the TLS 1.3 suites, comma-separated: aes128, aes256,
 *                    chacha (refused with TLS 1.2 alone)
 *   --groups LIST    comma-separated: x25519mlkem768, p256mlkem768,
 *                    p384mlkem1024, x25519, p256, p384
 *   --sigalgs LIST   comma-separated: pss256, pss384, pss512, p256, p384, ed25519,
 *                    mldsa44, mldsa65, mldsa87 and slhdsa-sha2-128s to
 *                    slhdsa-shake-256f (both TLS 1.3 alone),
 *                    pkcs256, pkcs384, pkcs512 (handshake signatures with
 *                    TLS 1.2 enabled; certificate signatures under either
 *                    version), and with TLS 1.2 alone ecdsa512
 *   --sigalgs-cert LIST  signature_algorithms_cert, the same names: the
 *                    schemes the server's certificate path must be signed
 *                    with (client)
 *   --suites12 LIST  the TLS 1.2 suites a client offers, or a server accepts
 *                    in its order of preference, comma-separated:
 *                    ecdsa-aes128, ecdsa-aes256, ecdsa-chacha, rsa-aes128,
 *                    rsa-aes256, rsa-chacha
 *   --versions LIST  the protocol versions a client offers or a server
 *                    accepts: 13, 12, or 13,12 (default 13); the line the
 *                    program prints ends with the version that was used
 *   --message TEXT   the line the client sends, default "hello"
 *   --expect TEXT    what the client expects back, default the message
 *   --key-update     the client updates its key and asks the server to
 *   --compat         ask for middlebox compatibility mode (client)
 *   --large-certificates  raise the limits to take and send chains signed
 *                    with SLH-DSA, whose certificates are up to 50 KB, and
 *                    signatures under its schemes
 *   --time SECONDS   the time to check certificates at, default now
 *   --tickets N      send N session tickets after each handshake, under a key
 *                    this program draws at random (a caller's job); under
 *                    TLS 1.2, one ticket in each full handshake whatever N
 *                    is above 0, to a client that asks for one   (server)
 *   --ticket-lifetime S  how long a ticket is good for, in seconds   (server)
 *   --connections N  serve N connections one after another, from one context,
 *                    so that a ticket from the first can be used by the next
 *                    (server)
 *   --rekey          before each connection after the first, draw a new key
 *                    in a new context: the tickets of the ones before no
 *                    longer open (server)
 *   --rename         the same, but the key keeps its bytes and takes a new
 *                    name (server)
 *   --advance S      the server's clock runs S seconds ahead from the second
 *                    connection on (server)
 *   --resume         connect twice: the second time offering the session the
 *                    first was sent: a ticket, or under TLS 1.2 the session
 *                    id of a server that sends none (client)
 *   --gate FILE      with --resume, wait for FILE to exist before the second
 *                    connection (client)
 *   --resumes K      with --resume, connect K more times (default 1), each
 *                    offering the first session again (client)
 *   --early N        early data (0-RTT): a server allows N bytes in its tickets
 *                    and takes the replay decision from --replay; a client
 *                    offers early data when the session permits it
 *   --replay MODE    a server's decision about early data: accept, reject, or
 *                    once (accept a ticket the first time it is seen and never
 *                    again: a store in memory, a caller's job)   (server)
 *   --no-echo        do not wait for the echo: send the line and close, for a
 *                    peer that does not send one back (client)
 *   --keep-serving   serve connections one after another until killed, from
 *                    one context, and carry on after one that fails: the
 *                    peer for a test suite that opens a connection for each
 *                    test and expects many to be refused (server). Each
 *                    connection is closed by shutting down its sending side
 *                    and reading what the peer still sends, for at most two
 *                    seconds, so that bytes left unread do not reset the
 *                    connection and take the alert with them. A failed
 *                    accept that may pass (a signal, a connection the peer
 *                    gave up on, a lack of descriptors or memory) is tried
 *                    again. Refused with --connections
 *   --http           answer each request that ends with an empty line with
 *                    one record holding a short HTTP response, instead of
 *                    echoing: what a test suite written against web servers
 *                    expects, and one answer however the request was cut
 *                    into records (server; refused on a client)
 *   --early-text T   the bytes a client sends as early data on a resumed
 *                    connection; if the server refuses them it sends them
 *                    again as ordinary data (client)
 *
 * Revocation and OCSP stapling (status.h, and the revocation settings of
 * context.h):
 *   --staple FILE    a DER OCSP response for the certificate of the --chain
 *                    just given, kept in a status store the context staples
 *                    from: a server's to its chain, a client's to the chain
 *                    it answers a TLS 1.3 CertificateRequest with. The
 *                    certificate's issuer is the --chain that follows it,
 *                    which must be given. A response the store refuses
 *                    (unusable, about another certificate, unknown, or
 *                    stale at --staple-time) ends the program
 *   --staple-time S  the time the staples are set into the store at,
 *                    default --time: a response set while it was fresh is
 *                    still held, and withheld once it is stale (given
 *                    only with a --staple)
 *   --crl FILE       a DER CRL for the evidence store the peer's chain is
 *                    checked with (a server's only with --client-auth or
 *                    --post-handshake-auth; each file once)
 *   --ocsp FILE      a DER OCSP response for the same store (each file once)
 *   --revocation MODE  soft (the default) or hard: what a certificate with
 *                    no usable evidence does to the handshake
 *   --revocation-scope S  path (the default) or leaf: which certificates of
 *                    the peer's path are checked
 *
 * On success it prints one line, `ok`, then what was negotiated: the suite,
 * group and ALPN protocol, the resumption and early-data counts, `sni=1` when
 * the server acknowledged the name (a client) or `sni=0`, the version as its
 * code point (0304 or 0303), and then client authentication: `auth=` the
 * ::GTLS_ClientAuthStatus number, `id=` the index of the identity a client
 * sent (or `-`), `peer=` the first 16 hex digits of the SHA-256 of the peer's
 * certificate (or `-`), and `pha=1` when a server's client authenticated
 * after the handshake; and exits 0
 * (one line for each connection, when there are several). On failure it
 * prints `failed`, the reason, the alerts and `auth=`, and exits 1.
 *
 * After each connection's line (on standard output after `ok`, on standard
 * error after `failed`), it prints what revocation found and what was
 * stapled, as one line:
 *
 *   rev summary=S result=N must_staple=M path=P staple_asked=A
 *       staple_must=B staple_missed=C sent=E
 *
 * (one line, wrapped here). From ::gtls_conn_revocation, the check of the
 * peer's path: S the summary (not-run, checked, partly, resumed,
 * bad-staple), N the ::GTLS_Result it decided as a number, M 1 for a
 * must-staple leaf, and P the path, leaf first and the anchor last, each
 * certificate as status:source:stapled:bad, where status is unchecked,
 * good, revoked, bad-staple or not-checked, source none, staple, store,
 * fetched or local, and stapled and bad are 1 when the peer stapled a
 * response for it and when that staple was unsatisfactory. From
 * ::gtls_conn_staple_report, what this end stapled: A 1 when the peer asked
 * for a staple, B 1 when this end's leaf is must-staple, C 1 when that
 * must-staple leaf went without a fresh staple the peer asked for (never for
 * a leaf that is not must-staple), and E the chain this end sent,
 * leaf first, each certificate as outcome:status, where outcome is
 * none-held, sent, stale, not-yet-valid, not-asked, no-store, version or
 * limit, and status what the response held says (good, revoked, or - for
 * none). An empty list is `-`.
 */

#define _POSIX_C_SOURCE 200809L

#include <ghoti.io/tls/tls.h>

#include <ghoti.io/security/random.h>
#include <ghoti.io/security/sha256.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
int main(void) {
  /* check-secret: allow printf -- a fixed message, no value in it */
  fprintf(stderr, "echo: this example uses POSIX sockets\n");
  return 2;
}
#else

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_FILES 16
#define MAX_IDS 4
#define IO_TIMEOUT_MS 15000

/* The only places this file compares text, or prints, outside the library's
 * calls. Each is waived here, once, with its reason; every other site goes
 * through one of these, so a compare of a secret added elsewhere in this file
 * is a new hit rather than one more use of a file-wide waiver. */

static int word_is(const char * a, const char * b) {
  /* check-secret: allow strcmp -- command-line words and option names, never a secret */
  return strcmp(a, b) == 0;
}

static int word_starts(const char * a, const char * prefix) {
  /* check-secret: allow strcmp -- command-line words, never a secret */
  return strncmp(a, prefix, strlen(prefix)) == 0;
}

static void say_err(const char * fmt, ...) {
  va_list ap;

  va_start(ap, fmt);
  /* check-secret: allow printf -- the example's report of what happened, a fixed text or a library result string, never a key */
  (void)vfprintf(stderr, fmt, ap);
  va_end(ap);
}

static void say_out(const char * fmt, ...) {
  va_list ap;

  va_start(ap, fmt);
  /* check-secret: allow printf -- the example's report of what was negotiated, never a key */
  (void)vprintf(fmt, ap);
  va_end(ap);
}

/** The names --sigalgs and --sigalgs-cert take. */
#define SIG_NAMES 25

typedef struct Options {
  int server;
  const char * host;
  int port;
  struct {
    const char * chain[MAX_FILES];
    const char * staple[MAX_FILES];   /* the OCSP response for chain[i], or NULL */
    size_t chain_count;
    const char * key;
    const char * name;
  } id[MAX_IDS];
  size_t id_count;
  const char * ca[MAX_FILES];
  size_t ca_count;
  const char * server_name;
  const char * alpn[MAX_FILES];
  size_t alpn_count;
  GTLS_Suite suites[3];
  size_t suite_count;
  GTLS_Tls12Suite suites12[6];
  size_t suite12_count;
  GTLS_Group groups[6];
  size_t group_count;
  GCERT_SigScheme sigs[SIG_NAMES];
  size_t sig_count;
  GCERT_SigScheme cert_sigs[SIG_NAMES];
  size_t cert_sig_count;
  unsigned versions;   /* a GTLS_VERSION_* mask; 0 for the library's default */
  const char * message;
  const char * expect;
  int key_update;
  int compat;
  int large_certificates;
  int64_t now;
  unsigned tickets;
  unsigned ticket_lifetime;
  unsigned connections;
  int connections_given;
  int rekey;
  int rename_key;
  int64_t advance;
  int resume;
  const char * gate;
  unsigned resumes;
  uint32_t early;
  const char * early_text;
  int replay;   /* 0 accept, 1 reject, 2 once */
  int no_echo;
  int keep_serving;
  int http;
  int feed_records;
  GTLS_ClientAuthMode client_auth;
  int post_handshake_auth;
  GTLS_ClientAuthMode pha;
  const char * pha_path;
  int refuse_peer;
  int name_given;
  int64_t staple_time;
  int staple_time_given;
  const char * crl[MAX_FILES];
  size_t crl_count;
  const char * ocsp[MAX_FILES];
  size_t ocsp_count;
  GTLS_RevocationMode revocation_mode;
  GTLS_RevocationScope revocation_scope;
  int revocation_given;   /* --revocation or --revocation-scope */
} Options;

/* A server's replay store, for --replay once. The library keeps none: this is
 * what a caller supplies. */
static struct {
  unsigned char ids[64][32];
  size_t count;
  int mode;
  unsigned calls;
} g_replay;

static int replay_decision(void * user, const GTLS_EarlyOffer * offer) {
  const unsigned char * id = offer->ticket_id;
  size_t i;

  (void)user;
  g_replay.calls++;
  if (g_replay.mode == 0) {
    return 1;
  }
  if (g_replay.mode == 1) {
    return 0;
  }
  for (i = 0; i < g_replay.count; i++) {
    /* check-secret: allow memcmp -- a replay-table key (a hash of a ticket identity), public */
    if (memcmp(g_replay.ids[i], id, 32) == 0) {
      return 0;
    }
  }
  if (g_replay.count < 64) {
    memcpy(g_replay.ids[g_replay.count++], id, 32);
  }
  return 1;
}

static int fail(const char * what) {
  say_err("failed\n%s\n", what);
  return 1;
}

static int read_file(const char * path, unsigned char ** data, size_t * len) {
  FILE * f = fopen(path, "rb");
  unsigned char * buf;
  size_t cap = 4096;
  size_t n = 0;
  size_t got;

  if (f == NULL) {
    return -1;
  }
  buf = malloc(cap);
  while (buf != NULL && (got = fread(buf + n, 1, cap - n, f)) > 0) {
    n += got;
    if (n == cap) {
      unsigned char * bigger = realloc(buf, cap * 2);

      if (bigger == NULL) {
        free(buf);
        buf = NULL;
        break;
      }
      buf = bigger;
      cap *= 2;
    }
  }
  fclose(f);
  if (buf == NULL) {
    return -1;
  }
  *data = buf;
  *len = n;
  return 0;
}

/** Split @p list at commas and map each word through @p names. */
static int parse_list(const char * list, const char * const * names, const int * values,
    size_t count, int * out, size_t * out_count, size_t max) {
  char * copy = strdup(list);
  char * save = NULL;
  char * word;

  *out_count = 0;
  for (word = strtok_r(copy, ",", &save); word != NULL; word = strtok_r(NULL, ",", &save)) {
    size_t i;

    for (i = 0; i < count && !word_is(names[i], word); i++) {
    }
    if (i == count || *out_count >= max) {
      free(copy);
      return -1;
    }
    out[(*out_count)++] = values[i];
  }
  free(copy);
  return *out_count == 0 ? -1 : 0;
}

static int parse_options(int argc, char ** argv, Options * o) {
  static const char * const suite_names[] = {"aes128", "aes256", "chacha"};
  static const int suite_values[] = {GTLS_SUITE_AES_128_GCM_SHA256, GTLS_SUITE_AES_256_GCM_SHA384,
      GTLS_SUITE_CHACHA20_POLY1305_SHA256};
  static const char * const group_names[] = {"x25519mlkem768", "p256mlkem768", "p384mlkem1024",
      "x25519", "p256", "p384"};
  static const int group_values[] = {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
      GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  static const char * const sig_names[] = {"pss256", "pss384", "pss512", "p256", "p384", "ed25519",
      "pkcs256", "pkcs384", "pkcs512", "ecdsa512", "mldsa44", "mldsa65", "mldsa87",
      "slhdsa-sha2-128s", "slhdsa-sha2-128f", "slhdsa-sha2-192s", "slhdsa-sha2-192f",
      "slhdsa-sha2-256s", "slhdsa-sha2-256f", "slhdsa-shake-128s", "slhdsa-shake-128f",
      "slhdsa-shake-192s", "slhdsa-shake-192f", "slhdsa-shake-256s", "slhdsa-shake-256f"};
  static const int sig_values[] = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_RSA_PSS_SHA384,
      GCERT_SIG_RSA_PSS_SHA512, GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_ECDSA_P384_SHA384,
      GCERT_SIG_ED25519, GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384,
      GCERT_SIG_RSA_PKCS1_SHA512, GCERT_SIG_ECDSA_SHA512,
      GCERT_SIG_MLDSA44, GCERT_SIG_MLDSA65, GCERT_SIG_MLDSA87,
      GCERT_SIG_SLHDSA_SHA2_128S, GCERT_SIG_SLHDSA_SHA2_128F, GCERT_SIG_SLHDSA_SHA2_192S,
      GCERT_SIG_SLHDSA_SHA2_192F, GCERT_SIG_SLHDSA_SHA2_256S, GCERT_SIG_SLHDSA_SHA2_256F,
      GCERT_SIG_SLHDSA_SHAKE_128S, GCERT_SIG_SLHDSA_SHAKE_128F, GCERT_SIG_SLHDSA_SHAKE_192S,
      GCERT_SIG_SLHDSA_SHAKE_192F, GCERT_SIG_SLHDSA_SHAKE_256S, GCERT_SIG_SLHDSA_SHAKE_256F};
  static const char * const suite12_names[] = {"ecdsa-aes128", "ecdsa-aes256", "ecdsa-chacha",
      "rsa-aes128", "rsa-aes256", "rsa-chacha"};
  static const int suite12_values[] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
      GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256};
  int i;
  int positional = 0;

  memset(o, 0, sizeof *o);
  o->id_count = 1;
  o->message = "hello";
  o->now = (int64_t)time(NULL);
  o->connections = 1;
  o->resumes = 1;
  o->replay = 2;
  if (argc < 2) {
    return -1;
  }
  if (word_is(argv[1], "server")) {
    o->server = 1;
  } else if (!word_is(argv[1], "client")) {
    return -1;
  }
  for (i = 2; i < argc; i++) {
    const char * a = argv[i];
    const char * v = i + 1 < argc ? argv[i + 1] : NULL;

    if (!word_starts(a, "--")) {
      if (o->server && positional == 0) {
        o->port = atoi(a);
      } else if (!o->server && positional == 0) {
        o->host = a;
      } else if (!o->server && positional == 1) {
        o->port = atoi(a);
      } else {
        return -1;
      }
      positional++;
      continue;
    }
    if (word_is(a, "--key-update")) {
      o->key_update = 1;
      continue;
    }
    if (word_is(a, "--large-certificates")) {
      o->large_certificates = 1;
      continue;
    }
    if (word_is(a, "--compat")) {
      o->compat = 1;
      continue;
    }
    if (word_is(a, "--no-echo")) {
      o->no_echo = 1;
      continue;
    }
    if (word_is(a, "--keep-serving")) {
      o->keep_serving = 1;
      continue;
    }
    if (word_is(a, "--http")) {
      o->http = 1;
      continue;
    }
    if (word_is(a, "--feed-records")) {
      o->feed_records = 1;
      continue;
    }
    if (word_is(a, "--rekey")) {
      o->rekey = 1;
      continue;
    }
    if (word_is(a, "--rename")) {
      o->rename_key = 1;
      continue;
    }
    if (word_is(a, "--resume")) {
      o->resume = 1;
      continue;
    }
    if (word_is(a, "--post-handshake-auth")) {
      o->post_handshake_auth = 1;
      continue;
    }
    if (word_is(a, "--refuse-peer")) {
      o->refuse_peer = 1;
      continue;
    }
    if (word_is(a, "--next-identity")) {
      if (o->id_count >= MAX_IDS) {
        return -1;
      }
      o->id_count++;
      continue;
    }
    if (v == NULL) {
      return -1;
    }
    i++;
    if (word_is(a, "--chain") && o->id[o->id_count - 1].chain_count < MAX_FILES) {
      o->id[o->id_count - 1].chain[o->id[o->id_count - 1].chain_count++] = v;
    } else if (word_is(a, "--key")) {
      o->id[o->id_count - 1].key = v;
    } else if (word_is(a, "--name")) {
      o->id[o->id_count - 1].name = v;
      o->name_given = 1;
    } else if (word_is(a, "--client-auth") || word_is(a, "--pha")) {
      GTLS_ClientAuthMode mode;

      if (word_is(v, "request")) {
        mode = GTLS_CLIENT_AUTH_REQUEST;
      } else if (word_is(v, "require")) {
        mode = GTLS_CLIENT_AUTH_REQUIRE;
      } else {
        return -1;
      }
      if (word_is(a, "--pha")) {
        o->pha = mode;
      } else {
        o->client_auth = mode;
      }
    } else if (word_is(a, "--staple")) {
      size_t k = o->id_count - 1;

      if (o->id[k].chain_count == 0 || o->id[k].staple[o->id[k].chain_count - 1] != NULL) {
        return -1;
      }
      o->id[k].staple[o->id[k].chain_count - 1] = v;
    } else if (word_is(a, "--staple-time")) {
      o->staple_time = (int64_t)atoll(v);
      o->staple_time_given = 1;
    } else if (word_is(a, "--crl") && o->crl_count < MAX_FILES) {
      o->crl[o->crl_count++] = v;
    } else if (word_is(a, "--ocsp") && o->ocsp_count < MAX_FILES) {
      o->ocsp[o->ocsp_count++] = v;
    } else if (word_is(a, "--revocation")) {
      if (word_is(v, "soft")) {
        o->revocation_mode = GTLS_REVOCATION_SOFT;
      } else if (word_is(v, "hard")) {
        o->revocation_mode = GTLS_REVOCATION_HARD;
      } else {
        return -1;
      }
      o->revocation_given = 1;
    } else if (word_is(a, "--revocation-scope")) {
      if (word_is(v, "path")) {
        o->revocation_scope = GTLS_REVOCATION_SCOPE_PATH;
      } else if (word_is(v, "leaf")) {
        o->revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
      } else {
        return -1;
      }
      o->revocation_given = 1;
    } else if (word_is(a, "--pha-path")) {
      o->pha_path = v;
    } else if (word_is(a, "--ca") && o->ca_count < MAX_FILES) {
      o->ca[o->ca_count++] = v;
    } else if (word_is(a, "--server-name")) {
      o->server_name = v;
    } else if (word_is(a, "--alpn") && o->alpn_count < MAX_FILES) {
      o->alpn[o->alpn_count++] = v;
    } else if (word_is(a, "--message")) {
      o->message = v;
    } else if (word_is(a, "--expect")) {
      o->expect = v;
    } else if (word_is(a, "--time")) {
      o->now = (int64_t)atoll(v);
    } else if (word_is(a, "--tickets")) {
      o->tickets = (unsigned)atoi(v);
    } else if (word_is(a, "--ticket-lifetime")) {
      o->ticket_lifetime = (unsigned)atoi(v);
    } else if (word_is(a, "--connections")) {
      o->connections = (unsigned)atoi(v);
      o->connections_given = 1;
    } else if (word_is(a, "--gate")) {
      o->gate = v;
    } else if (word_is(a, "--resumes")) {
      o->resumes = (unsigned)atoi(v);
    } else if (word_is(a, "--early")) {
      o->early = (uint32_t)atoi(v);
    } else if (word_is(a, "--early-text")) {
      o->early_text = v;
    } else if (word_is(a, "--replay")) {
      o->replay = word_is(v, "accept") ? 0 : (word_is(v, "reject") ? 1 : 2);
    } else if (word_is(a, "--advance")) {
      o->advance = (int64_t)atoll(v);
    } else if (word_is(a, "--suites")) {
      int tmp[3];

      if (parse_list(v, suite_names, suite_values, 3, tmp, &o->suite_count, 3) != 0) {
        return -1;
      }
      for (size_t k = 0; k < o->suite_count; k++) {
        o->suites[k] = (GTLS_Suite)tmp[k];
      }
    } else if (word_is(a, "--groups")) {
      int tmp[6];

      if (parse_list(v, group_names, group_values, 6, tmp, &o->group_count, 6) != 0) {
        return -1;
      }
      for (size_t k = 0; k < o->group_count; k++) {
        o->groups[k] = (GTLS_Group)tmp[k];
      }
    } else if (word_is(a, "--suites12")) {
      int tmp[6];

      if (parse_list(v, suite12_names, suite12_values, 6, tmp, &o->suite12_count, 6) != 0) {
        return -1;
      }
      for (size_t k = 0; k < o->suite12_count; k++) {
        o->suites12[k] = (GTLS_Tls12Suite)tmp[k];
      }
    } else if (word_is(a, "--versions")) {
      static const char * const version_names[] = {"13", "12"};
      static const int version_values[] = {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12};
      int tmp[2];
      size_t count = 0;

      if (parse_list(v, version_names, version_values, 2, tmp, &count, 2) != 0) {
        return -1;
      }
      for (size_t k = 0; k < count; k++) {
        o->versions |= (unsigned)tmp[k];
      }
    } else if (word_is(a, "--sigalgs")) {
      int tmp[SIG_NAMES];

      if (parse_list(v, sig_names, sig_values, SIG_NAMES, tmp, &o->sig_count, SIG_NAMES) != 0) {
        return -1;
      }
      for (size_t k = 0; k < o->sig_count; k++) {
        o->sigs[k] = (GCERT_SigScheme)tmp[k];
      }
    } else if (word_is(a, "--sigalgs-cert")) {
      int tmp[SIG_NAMES];

      if (parse_list(v, sig_names, sig_values, SIG_NAMES, tmp, &o->cert_sig_count, SIG_NAMES) != 0) {
        return -1;
      }
      for (size_t k = 0; k < o->cert_sig_count; k++) {
        o->cert_sigs[k] = (GCERT_SigScheme)tmp[k];
      }
    } else {
      return -1;
    }
  }
  if (o->port <= 0 || o->port > 65535 || (!o->server && (o->host == NULL || o->keep_serving))) {
    return -1;
  }
  /* Options that mean nothing for the role, or say two things about how
   * many connections to serve, are refused rather than ignored. */
  if ((!o->server && o->http) || (o->keep_serving && o->connections_given)) {
    return -1;
  }
  /* Client authentication: a client names no server name and asks for nothing; a server's trust
   * store is for client certificates and is given exactly when it will check one; a request after
   * the handshake needs the setting that allows it, and a path needs a request to make and the
   * HTTP framing to find it in. */
  if (!o->server && (o->name_given || o->client_auth != GTLS_CLIENT_AUTH_NONE ||
                        o->pha != GTLS_CLIENT_AUTH_NONE || o->pha_path != NULL)) {
    return -1;
  }
  if (o->server && ((o->ca_count != 0) != (o->client_auth != GTLS_CLIENT_AUTH_NONE || o->post_handshake_auth))) {
    return -1;
  }
  if ((o->pha != GTLS_CLIENT_AUTH_NONE && !o->post_handshake_auth) ||
      (o->pha_path != NULL && (o->pha == GTLS_CLIENT_AUTH_NONE || !o->http))) {
    return -1;
  }
  /* A staple needs its certificate's issuer, the --chain after it. A server checks a chain only
   * from a client it asks for one, so its evidence and its revocation settings come with that. */
  for (size_t k = 0; k < o->id_count; k++) {
    for (size_t c = 0; c < o->id[k].chain_count; c++) {
      if (o->id[k].staple[c] != NULL && c + 1 >= o->id[k].chain_count) {
        return -1;
      }
    }
  }
  if (o->server && (o->crl_count != 0 || o->ocsp_count != 0 || o->revocation_given) &&
      o->client_auth == GTLS_CLIENT_AUTH_NONE && !o->post_handshake_auth) {
    return -1;
  }
  /* The same file twice is one piece of evidence, which the store already holds the second time;
   * a time to set staples at needs a staple. */
  for (size_t i = 0; i < o->crl_count + o->ocsp_count; i++) {
    for (size_t j = 0; j < i; j++) {
      const char * a = i < o->crl_count ? o->crl[i] : o->ocsp[i - o->crl_count];
      const char * b = j < o->crl_count ? o->crl[j] : o->ocsp[j - o->crl_count];

      if (word_is(a, b)) {
        return -1;
      }
    }
  }
  if (o->staple_time_given) {
    int any = 0;

    for (size_t k = 0; k < o->id_count; k++) {
      for (size_t c = 0; c < o->id[k].chain_count; c++) {
        any |= o->id[k].staple[c] != NULL;
      }
    }
    if (!any) {
      return -1;
    }
  }
  if (!o->staple_time_given) {
    o->staple_time = o->now;
  }
  if (o->expect == NULL) {
    o->expect = o->message;
  }
  if (o->server_name == NULL) {
    o->server_name = o->host;
  }
  return 0;
}

/* ------------------------------------------------------------------ the socket */

static int fill_addr(const Options * o, struct sockaddr_in * addr) {
  memset(addr, 0, sizeof *addr);
  addr->sin_family = AF_INET;
  addr->sin_port = htons((unsigned short)o->port);
  addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return 0;
}

/** A server's listening socket, made once for all its connections. */
static int listen_on(const Options * o) {
  struct sockaddr_in addr;
  int one = 1;
  int fd = socket(AF_INET, SOCK_STREAM, 0);

  if (fd < 0) {
    return -1;
  }
  fill_addr(o, &addr);
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 16) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

/**
 * The next connection. A server that keeps serving waits as long as it
 * takes, and goes on past an error that is about one connection or a
 * passing shortage rather than the listening socket: a signal (EINTR), a
 * connection the peer gave up before it was taken (ECONNABORTED), and too
 * many files or too little memory for the moment (EMFILE, ENFILE, ENOBUFS,
 * ENOMEM), after a pause, so that a shortage is not a busy loop. Any other
 * error, and any error at all for a server that does not keep serving, ends
 * it.
 */
static int accept_on(int listener, int forever) {
  for (;;) {
    struct pollfd p = {listener, POLLIN, 0};
    int ready = poll(&p, 1, 30000);
    int fd;

    if (ready == 0 && forever) {
      continue;
    }
    if (ready < 0 && forever && errno == EINTR) {
      continue;
    }
    if (ready <= 0) {
      return -1;
    }
    fd = accept(listener, NULL, NULL);
    if (fd >= 0 || !forever) {
      return fd;
    }
    if (errno == EINTR || errno == ECONNABORTED) {
      continue;
    }
    if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
      struct timespec ts = {0, 100 * 1000 * 1000};

      nanosleep(&ts, NULL);
      continue;
    }
    return -1;
  }
}

static int connect_to(const Options * o) {
  struct sockaddr_in addr;
  int fd = socket(AF_INET, SOCK_STREAM, 0);

  if (fd < 0) {
    return -1;
  }
  fill_addr(o, &addr);
  for (int attempt = 0; attempt < 100; attempt++) {
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
      return fd;
    }
    close(fd);
    {
      struct timespec ts = {0, 100 * 1000 * 1000};

      nanosleep(&ts, NULL);
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      return -1;
    }
  }
  close(fd);
  return -1;
}

/**
 * Close the sending side and read until the peer closes, or for two seconds.
 * A refused peer is often still sending (the rest of an oversized hello) when
 * the alert goes out; closing a socket with bytes unread resets the
 * connection, and a reset can reach the peer before it has read the alert.
 */
static void linger_close(int fd) {
  unsigned char sink[16384];
  struct timespec start;
  struct timespec now;

  (void)shutdown(fd, SHUT_WR);
  if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
    return;
  }
  for (;;) {
    struct pollfd p = {fd, POLLIN, 0};
    long waited_ms;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
      return;
    }
    waited_ms = (long)(now.tv_sec - start.tv_sec) * 1000L + (now.tv_nsec - start.tv_nsec) / 1000000L;
    if (waited_ms >= 2000L) {
      return;
    }
    if (poll(&p, 1, (int)(2000L - waited_ms)) <= 0) {
      return;
    }
    if (recv(fd, sink, sizeof sink, 0) <= 0) {
      return;
    }
  }
}

/** Where the bytes handed to the library stand against the peer's records (--feed-records). */
typedef struct {
  unsigned char head[5];
  size_t have; /* header bytes of the record in progress handed over so far */
  size_t left; /* its body bytes still to come, once the header is whole */
} RecordCut;

/** How many of the @p len bytes at @p p belong to the record in progress, its header included. */
static size_t record_span(const RecordCut * rc, const unsigned char * p, size_t len) {
  unsigned char head[5];
  size_t have = rc->have;
  size_t i = 0;
  size_t body;

  if (have == sizeof head) {
    return len < rc->left ? len : rc->left;
  }
  memcpy(head, rc->head, have);
  while (have < sizeof head && i < len) {
    head[have++] = p[i++];
  }
  if (have < sizeof head) {
    return len;
  }
  body = ((size_t)head[3] << 8) | head[4];
  return len - i < body ? len : i + body;
}

/** Count the @p n bytes at @p p as handed to the library. */
static void record_advance(RecordCut * rc, const unsigned char * p, size_t n) {
  size_t i = 0;

  while (i < n) {
    if (rc->have < sizeof rc->head) {
      rc->head[rc->have++] = p[i++];
      if (rc->have == sizeof rc->head) {
        rc->left = ((size_t)rc->head[3] << 8) | rc->head[4];
      }
    } else {
      size_t k = n - i < rc->left ? n - i : rc->left;

      rc->left -= k;
      i += k;
    }
    if (rc->have == sizeof rc->head && rc->left == 0) {
      rc->have = 0;
    }
  }
}

/** Send everything the connection has queued. A short write is only a short write. */
static int flush_out(GTLS_Conn * conn, int fd) {
  for (;;) {
    const unsigned char * p = NULL;
    size_t n = 0;
    ssize_t sent;

    if (gtls_conn_stream_output(conn, &p, &n) != GTLS_OK) {
      return -1;
    }
    if (n == 0) {
      return 0;
    }
    sent = send(fd, p, n, MSG_NOSIGNAL);
    if (sent < 0) {
      return -1;
    }
    if (gtls_conn_stream_consume(conn, (size_t)sent) != GTLS_OK) {
      return -1;
    }
  }
}

/**
 * The revocation and stapling line (see the file comment), through @p say:
 * standard output after a connection's `ok`, standard error after `failed`.
 */
static void say_revocation(const GTLS_Conn * conn, void (*say)(const char *, ...)) {
  static const char * const summaries[] = {"not-run", "checked", "partly", "resumed", "bad-staple"};
  static const char * const statuses[] = {"unchecked", "good", "revoked", "bad-staple", "not-checked"};
  static const char * const sources[] = {"none", "staple", "store", "fetched", "local"};
  static const char * const outcomes[] = {"none-held", "sent", "stale", "not-yet-valid", "not-asked",
      "no-store", "version", "limit"};
  static const char * const held[] = {"-", "good", "revoked"};
  /* Each table names every value of its enum, the last one last. */
  _Static_assert(sizeof summaries / sizeof summaries[0] == (size_t)GTLS_REVOCATION_BAD_STAPLE + 1u, "summaries");
  _Static_assert(sizeof statuses / sizeof statuses[0] == (size_t)GCERT_OUTCOME_NOT_CHECKED + 1u, "statuses");
  _Static_assert(sizeof sources / sizeof sources[0] == (size_t)GCERT_SOURCE_LOCAL_RESPONDER + 1u, "sources");
  _Static_assert(sizeof outcomes / sizeof outcomes[0] == (size_t)GTLS_STAPLE_WITHHELD_LIMIT + 1u, "outcomes");
  _Static_assert(sizeof held / sizeof held[0] == (size_t)GCERT_REVOCATION_REVOKED + 1u, "held");
  GTLS_RevocationReport rev;
  GTLS_StapleReport staple;
  size_t i;

  memset(&rev, 0, sizeof rev);
  memset(&staple, 0, sizeof staple);
  (void)gtls_conn_revocation(conn, &rev);
  (void)gtls_conn_staple_report(conn, &staple);
  say("rev summary=%s result=%d must_staple=%d path=",
      (size_t)rev.summary < sizeof summaries / sizeof summaries[0] ? summaries[rev.summary] : "?", (int)rev.result, rev.must_staple);
  for (i = 0; i < rev.count; i++) {
    const GTLS_RevocationOutcome * e = &rev.outcome[i];

    say("%s%s:%s:%d:%d", i != 0 ? "," : "", (size_t)e->status < sizeof statuses / sizeof statuses[0] ? statuses[e->status] : "?",
        (size_t)e->source < sizeof sources / sizeof sources[0] ? sources[e->source] : "?", e->stapled, e->bad_staple);
  }
  say("%s staple_asked=%d staple_must=%d staple_missed=%d sent=", rev.count == 0 ? "-" : "", staple.asked,
      staple.must_staple, staple.must_staple_missed);
  for (i = 0; i < staple.count; i++) {
    const GTLS_StapleEntry * e = &staple.entry[i];

    say("%s%s:%s", i != 0 ? "," : "", (size_t)e->outcome < sizeof outcomes / sizeof outcomes[0] ? outcomes[e->outcome] : "?",
        (size_t)e->status < sizeof held / sizeof held[0] ? held[e->status] : "?");
  }
  say("%s\n", staple.count == 0 ? "-" : "");
}

static void report_failure(const GTLS_Conn * conn) {
  GTLS_ClientAuthStatus auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;

  (void)gtls_conn_client_auth(conn, &auth, NULL);
  say_err("failed\n%s\nalert=%u peer_alert=%u auth=%d\n",
      gtls_result_string(gtls_conn_failure(conn)), gtls_conn_alert(conn),
      gtls_conn_peer_alert(conn), (int)auth);
  say_revocation(conn, say_err);
}

/** The client-authentication part of the result line (see the file comment). */
static void say_client_auth(const GTLS_Conn * conn) {
  GTLS_ClientAuthStatus auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  size_t identity = GTLS_NO_IDENTITY;
  const unsigned char * der = NULL;
  size_t len = 0;
  GTLS_PeerChain peer;
  int pha = 0;

  (void)gtls_conn_client_auth(conn, &auth, &identity);
  say_out(" auth=%d id=", (int)auth);
  if (identity == GTLS_NO_IDENTITY) {
    say_out("-");
  } else {
    say_out("%zu", identity);
  }
  say_out(" peer=");
  if (gtls_conn_peer_certificate(conn, &der, &len) == GTLS_OK && len != 0) {
    unsigned char digest[GSEC_SHA256_DIGEST_LEN];

    if (gsec_sha256(der, len, digest) == GSEC_OK) {
      for (size_t i = 0; i < 8; i++) {
        say_out("%02x", digest[i]);
      }
    } else {
      say_out("?");
    }
  } else {
    say_out("-");
  }
  if (gtls_conn_peer_chain(conn, &peer) == GTLS_OK) {
    pha = peer.post_handshake;
  }
  say_out(" pha=%d", pha);
}

/* ----------------------------------------------------------------- the contexts */

typedef struct IdMaterial {
  GCERT_Key * key;
  unsigned char * files[MAX_FILES];
  size_t lens[MAX_FILES];
  size_t file_count;
  const void * chain[MAX_FILES];
  const char * names[1];
  unsigned char * key_der;
  size_t key_len;
} IdMaterial;

typedef struct Material {
  GCERT_TrustStore * trust;
  IdMaterial id[MAX_IDS];
  size_t id_count;   /* identities loaded: a server's, or a client's (0 when it has none) */
  GTLS_StatusStore * status;          /* the staples (--staple), or NULL */
  GCERT_RevocationStore * evidence;   /* the CRLs and OCSP responses (--crl, --ocsp), or NULL */
  const char * why;                   /* why loading failed, when it was not the files */
} Material;

/** Set every --staple into a status store, at --staple-time. Returns 0, or -1 with m->why set. */
static int load_staples(const Options * o, Material * m) {
  for (size_t k = 0; k < m->id_count; k++) {
    for (size_t c = 0; c < o->id[k].chain_count; c++) {
      unsigned char * der = NULL;
      size_t len = 0;
      GTLS_StatusSetReport report;
      GTLS_Result r;

      if (o->id[k].staple[c] == NULL) {
        continue;
      }
      if (m->status == NULL && gtls_status_store_new(NULL, &m->status) != GTLS_OK) {
        m->why = "could not make the status store";
        return -1;
      }
      if (read_file(o->id[k].staple[c], &der, &len) != 0) {
        m->why = "could not read a staple (--staple)";
        return -1;
      }
      r = gtls_status_store_set(m->status, m->id[k].files[c], m->id[k].lens[c], m->id[k].files[c + 1],
          m->id[k].lens[c + 1], der, len, NULL, o->staple_time, &report);
      free(der);
      if (r != GTLS_OK) {
        m->why = "the status store refused a staple (--staple)";
        return -1;
      }
    }
  }
  return 0;
}

/** Load every --crl and --ocsp into an evidence store, at --time. Returns 0, or -1. */
static int load_evidence(const Options * o, Material * m) {
  if (o->crl_count == 0 && o->ocsp_count == 0) {
    return 0;
  }
  if (gcert_revstore_new(NULL, NULL, &m->evidence) != GCERT_OK) {
    m->why = "could not make the evidence store";
    return -1;
  }
  for (size_t i = 0; i < o->crl_count + o->ocsp_count; i++) {
    int crl = i < o->crl_count;
    unsigned char * der = NULL;
    size_t len = 0;
    int stored = 0;
    GCERT_Result r;

    if (read_file(crl ? o->crl[i] : o->ocsp[i - o->crl_count], &der, &len) != 0) {
      m->why = crl ? "could not read a CRL (--crl)" : "could not read an OCSP response (--ocsp)";
      return -1;
    }
    r = crl ? gcert_revstore_add_crl(m->evidence, der, len, GCERT_STORE_LOADED, o->now, &stored)
            : gcert_revstore_add_ocsp(m->evidence, der, len, GCERT_STORE_LOADED, o->now, &stored);
    free(der);
    if (r != GCERT_OK || !stored) {
      m->why = crl ? "the evidence store did not take a CRL (--crl)"
                   : "the evidence store did not take an OCSP response (--ocsp)";
      return -1;
    }
  }
  return 0;
}

static int load_material(const Options * o, Material * m) {
  size_t i;
  size_t k;

  memset(m, 0, sizeof *m);
  /* A server has at least one identity; a client has none unless it is given some, and then each
   * has its chain and its key. */
  if (o->server || o->id[0].chain_count != 0 || o->id[0].key != NULL || o->id_count > 1) {
    for (k = 0; k < o->id_count; k++) {
      if (o->id[k].chain_count == 0 || o->id[k].key == NULL) {
        return -1;
      }
      for (i = 0; i < o->id[k].chain_count; i++) {
        if (read_file(o->id[k].chain[i], &m->id[k].files[i], &m->id[k].lens[i]) != 0) {
          return -1;
        }
        m->id[k].file_count++;
        m->id[k].chain[i] = m->id[k].files[i];
      }
      if (read_file(o->id[k].key, &m->id[k].key_der, &m->id[k].key_len) != 0 ||
          gcert_key_from_pkcs8(NULL, m->id[k].key_der, m->id[k].key_len, &m->id[k].key) != GCERT_OK) {
        return -1;
      }
      m->id[k].names[0] = o->id[k].name;
      m->id_count = k + 1;
    }
  }
  if (!o->server || o->ca_count != 0) {
    if (gcert_trust_new(NULL, NULL, &m->trust) != GCERT_OK) {
      return -1;
    }
    for (i = 0; i < o->ca_count; i++) {
      unsigned char * der = NULL;
      size_t len = 0;

      if (read_file(o->ca[i], &der, &len) != 0 ||
          gcert_trust_add_der(m->trust, der, len) != GCERT_OK) {
        free(der);
        return -1;
      }
      free(der);
    }
  }
  return load_staples(o, m) != 0 || load_evidence(o, m) != 0 ? -1 : 0;
}

static void free_material(Material * m) {
  size_t i;
  size_t k;

  for (k = 0; k < MAX_IDS; k++) {
    for (i = 0; i < m->id[k].file_count; i++) {
      free(m->id[k].files[i]);
    }
    if (m->id[k].key_der != NULL) {
      memset(m->id[k].key_der, 0, m->id[k].key_len);
      free(m->id[k].key_der);
    }
    gcert_key_free(m->id[k].key);
  }
  gcert_trust_free(m->trust);
  gtls_status_store_free(m->status);
  gcert_revstore_free(m->evidence);
}

/**
 * A server's ticket key: drawn here, because the library draws none (session.h).
 * @p key holds the last one; @p fresh asks for new bytes, and without it the
 * bytes stay and only the name is new.
 */
static int draw_ticket_key(const Options * o, GTLS_TicketKey * key, int fresh) {
  if (gsec_random_bytes(key->name, sizeof key->name, NULL) != GSEC_OK ||
      (fresh && gsec_random_bytes(key->key, sizeof key->key, NULL) != GSEC_OK)) {
    return -1;
  }
  key->not_before = o->now - 60;
  key->not_after = o->now + 86400;
  return 0;
}

/** --refuse-peer: a policy that refuses every chain the library accepted. */
static int refuse_peer(void * user, const GTLS_Conn * conn, const GTLS_PeerChain * peer) {
  (void)user;
  (void)conn;
  (void)peer;
  return 0;
}

static int build_context(const Options * o, const Material * m, GTLS_TicketKey * ticket_key,
    int fresh_key, GTLS_Context ** context) {
  GTLS_ContextConfig config;
  GTLS_Identity identity[MAX_IDS];
  size_t chain_lens[MAX_IDS][MAX_FILES];
  GTLS_Limits limits;
  size_t i;

  gtls_context_config_default(&config);
  if (o->large_certificates) {
    gtls_limits_default(&limits);
    limits.max_certificate_bytes = 65536u;
    limits.max_output_bytes = 262144u;
    limits.max_signature_bytes = 65536u;
    config.limits = &limits;
  }
  config.role = o->server ? GTLS_ROLE_SERVER : GTLS_ROLE_CLIENT;
  config.trust = m->trust;
  config.alpn = o->alpn_count != 0 ? o->alpn : NULL;
  config.alpn_count = o->alpn_count;
  config.suites = o->suite_count != 0 ? o->suites : NULL;
  config.suite_count = o->suite_count;
  config.groups = o->group_count != 0 ? o->groups : NULL;
  config.group_count = o->group_count;
  config.sig_algs = o->sig_count != 0 ? o->sigs : NULL;
  config.sig_alg_count = o->sig_count;
  config.sig_algs_cert = o->cert_sig_count != 0 ? o->cert_sigs : NULL;
  config.sig_alg_cert_count = o->cert_sig_count;
  config.middlebox_compat = o->compat;
  if (o->versions != 0) {
    config.versions = o->versions;
  }
  config.tls12_suites = o->suite12_count != 0 ? o->suites12 : NULL;
  config.tls12_suite_count = o->suite12_count;
  config.max_early_data = o->early;
  if (o->server && o->early != 0) {
    g_replay.mode = o->replay;
    config.anti_replay = replay_decision;
  }
  config.post_handshake_auth = o->post_handshake_auth;
  config.peer_policy = o->refuse_peer ? refuse_peer : NULL;
  config.status_store = m->status;
  config.revocation_store = m->evidence;
  config.revocation_mode = o->revocation_mode;
  config.revocation_scope = o->revocation_scope;
  if (m->id_count != 0) {
    size_t k;

    for (k = 0; k < m->id_count; k++) {
      for (i = 0; i < o->id[k].chain_count; i++) {
        chain_lens[k][i] = m->id[k].lens[i];
      }
      memset(&identity[k], 0, sizeof identity[k]);
      identity[k].chain = m->id[k].chain;
      identity[k].chain_lens = chain_lens[k];
      identity[k].chain_count = o->id[k].chain_count;
      identity[k].key = m->id[k].key;
      identity[k].names = o->id[k].name != NULL ? m->id[k].names : NULL;
      identity[k].name_count = o->id[k].name != NULL ? 1u : 0u;
    }
    config.identities = identity;
    config.identity_count = m->id_count;
  }
  if (o->server) {
    config.client_auth = o->client_auth;
    if (o->tickets != 0) {
      if (draw_ticket_key(o, ticket_key, fresh_key) != 0) {
        return -1;
      }
      config.ticket_keys = ticket_key;
      config.ticket_key_count = 1;
      config.ticket_count = o->tickets;
      config.ticket_lifetime = o->ticket_lifetime;
    } else {
      config.ticket_count = 0;
    }
  }
  return gtls_context_new(NULL, &config, context) == GTLS_OK ? 0 : -1;
}

/** Where @p text occurs in @p data, or NULL. */
static const char * find_text(const char * data, size_t len, const char * text) {
  size_t n = strlen(text);
  size_t i;

  for (i = 0; i + n <= len; i++) {
    /* check-secret: allow memcmp -- the echoed test text against the text that was sent, public */
    if (memcmp(data + i, text, n) == 0) {
      return data + i;
    }
  }
  return NULL;
}

/** The expected echo has come, and the newline after it (data the client sent again may precede it). */
static int echo_arrived(const char * data, size_t len, const char * expect) {
  const char * at = find_text(data, len, expect);

  return at != NULL && (size_t)(at - data) + strlen(expect) < len;
}

/**
 * --pha: ask a connected client for a certificate. A client that did not offer post-handshake
 * authentication (UNSUPPORTED) is not asked, and that is not a failure: the result line says it
 * was not requested. Nor is one the handshake already authenticated (with --client-auth, or by a
 * resumed ticket), which has the one identity a connection can have. A request with no room in
 * the output (LIMIT) is made again once what is waiting has been sent; LIMIT a second time is the
 * cap on requests. Returns 0, or -1 having said why.
 */
static int ask_for_certificate(const Options * o, GTLS_Conn * conn, int fd) {
  GTLS_ClientAuthStatus auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  GTLS_Result r;

  if (gtls_conn_client_auth(conn, &auth, NULL) == GTLS_OK && auth == GTLS_CLIENT_AUTH_AUTHENTICATED) {
    return 0;
  }
  r = gtls_conn_request_client_auth(conn, o->pha);
  if (r == GTLS_ERR_LIMIT && flush_out(conn, fd) == 0) {
    r = gtls_conn_request_client_auth(conn, o->pha);
  }
  if (r == GTLS_OK || r == GTLS_ERR_UNSUPPORTED) {
    return 0;
  }
  say_err("failed\nthe request for a client certificate was refused: %s\n", gtls_result_string(r));
  return -1;
}

/** With --pha-path: a request that asked for a certificate waits for the client's answer. */
static int pha_holding(const Options * o, const GTLS_Conn * conn, int asked) {
  GTLS_ClientAuthStatus auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;

  if (o->pha_path == NULL || !asked) {
    return 0;
  }
  (void)gtls_conn_client_auth(conn, &auth, NULL);
  return auth == GTLS_CLIENT_AUTH_PENDING;
}

/**
 * One connection, from the handshake to the close. A client sends its line and
 * waits for the echo; a server echoes until the peer closes. A client that is
 * asked to keep a session waits for the server's tickets too, and hands the
 * first back in @p keep. Prints the `ok` line. Returns 0 on success.
 */
static int run_connection(const Options * o, GTLS_Context * context, int fd, int64_t now,
    const GTLS_Session * offer, GTLS_Session ** keep) {
  GTLS_Conn * conn = NULL;
  unsigned char buf[16384];
  unsigned char echo[65536];
  size_t echo_len = 0;
  size_t sent_message = 0;
  char received[4096];
  size_t received_len = 0;
  unsigned char early_got[4096];
  size_t early_len = 0;
  size_t resent = 0;
  int status = 1;
  int closed = 0;
  int pha_asked = 0;
  RecordCut cut = {{0}, 0, 0};

  if (o->server ? gtls_conn_new_server(context, &conn) != GTLS_OK
                : gtls_conn_new(context, o->server_name, strlen(o->server_name), &conn) != GTLS_OK) {
    say_err("failed\ncould not make the connection\n");
    return 1;
  }
  if (offer != NULL && gtls_conn_set_session(conn, offer, now) != GTLS_OK) {
    say_err("failed\nthe session was refused\n");
    goto done;
  }
  if (gtls_conn_start(conn) != GTLS_OK) {
    goto done;
  }
  if (!o->server && offer != NULL && o->early_text != NULL) {
    size_t w = 0;

    if (gtls_conn_write_early(conn, o->early_text, strlen(o->early_text), &w) != GTLS_OK ||
        w != strlen(o->early_text)) {
      say_err("failed\nthe early data was refused locally\n");
      goto done;
    }
  }

  for (;;) {
    struct pollfd p;
    ssize_t n;
    size_t off;

    if (flush_out(conn, fd) != 0 && !gtls_conn_is_failed(conn)) {
      say_err("failed\nwrite error\n");
      goto done;
    }
    if (gtls_conn_is_failed(conn)) {
      report_failure(conn);
      goto done;
    }
    if (!o->server && gtls_conn_is_connected(conn) && sent_message == 0) {
      size_t w = 0;
      size_t len = strlen(o->message);

      /* Early data the server refused is sent again, as ordinary data, ahead of the line. */
      if (offer != NULL && o->early_text != NULL) {
        GTLS_EarlyStatus st = GTLS_EARLY_NONE;
        unsigned char back[4096];
        size_t k = 0;

        (void)gtls_conn_early_status(conn, &st);
        if (st == GTLS_EARLY_REJECTED && gtls_conn_early_resend(conn, back, sizeof back, &k) == GTLS_OK &&
            k != 0) {
          if (gtls_conn_write(conn, back, k, &w) != GTLS_OK || w != k) {
            say_err("failed\nwrite refused\n");
            goto done;
          }
          resent = k;
        }
      }

      if (gtls_conn_write(conn, o->message, len, &w) != GTLS_OK || w != len ||
          gtls_conn_write(conn, "\n", 1, &w) != GTLS_OK) {
        say_err("failed\nwrite refused\n");
        goto done;
      }
      sent_message = 1;
      if (o->key_update && gtls_conn_key_update(conn, 1) != GTLS_OK) {
        say_err("failed\nkey update refused\n");
        goto done;
      }
      if (o->key_update) {
        /* data under the new key, to see the peer took it */
        if (gtls_conn_write(conn, o->message, len, &w) != GTLS_OK ||
            gtls_conn_write(conn, "\n", 1, &w) != GTLS_OK) {
          say_err("failed\nwrite refused\n");
          goto done;
        }
      }
      continue;
    }
    if (o->server && o->pha != GTLS_CLIENT_AUTH_NONE && !pha_asked && o->pha_path == NULL &&
        gtls_conn_is_connected(conn)) {
      /* Asked for once, as soon as the handshake is done; a client that did not offer
       * post-handshake authentication is not asked. */
      if (ask_for_certificate(o, conn, fd) != 0) {
        goto done;
      }
      pha_asked = 1;
      continue;
    }
    if (o->server && o->http && echo_len > 0 && pha_holding(o, conn, pha_asked)) {
      /* A request that asked for a certificate is answered once the client's answer is in. */
    } else if (o->server && o->http && echo_len > 0) {
      /* A request is answered once it is whole, at whichever end comes first, an empty line
       * ended by CRLF or by a bare LF; what follows it waits for its own end. A buffer filled
       * with no end in it is dropped but for its last three bytes, which may be the start of
       * an end the next read completes, so that reading goes on. */
      static const char reply[] = "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
      const char * crlf = find_text((const char *)echo, echo_len, "\r\n\r\n");
      const char * lf = find_text((const char *)echo, echo_len, "\n\n");
      size_t cut = 0;

      if (crlf != NULL && (lf == NULL || crlf < lf)) {
        cut = (size_t)(crlf - (const char *)echo) + 4u;
      } else if (lf != NULL) {
        cut = (size_t)(lf - (const char *)echo) + 2u;
      }
      if (cut != 0 && o->pha_path != NULL && !pha_asked &&
          find_text((const char *)echo, cut, o->pha_path) != NULL) {
        if (ask_for_certificate(o, conn, fd) != 0) {
          goto done;
        }
        pha_asked = 1;
        continue;
      }
      if (cut != 0) {
        size_t w = 0;

        if (gtls_conn_write(conn, reply, sizeof reply - 1u, &w) != GTLS_OK || w != sizeof reply - 1u) {
          say_err("failed\nwrite refused\n");
          goto done;
        }
        memmove(echo, echo + cut, echo_len - cut);
        echo_len -= cut;
        continue;
      }
      if (echo_len == sizeof echo) {
        memmove(echo, echo + echo_len - 3u, 3u);
        echo_len = 3u;
      }
    } else if (o->server && echo_len > 0) {
      size_t w = 0;

      if (gtls_conn_write(conn, echo, echo_len, &w) != GTLS_OK) {
        say_err("failed\nwrite refused\n");
        goto done;
      }
      memmove(echo, echo + w, echo_len - w);
      echo_len -= w;
      continue;
    }
    if (o->server && gtls_conn_peer_closed(conn) && !closed && (echo_len == 0 || o->http)) {
      (void)gtls_conn_close(conn);
      closed = 1;
      (void)flush_out(conn, fd);
      break;
    }
    if (!o->server && sent_message && !closed &&
        (o->no_echo || echo_arrived(received, received_len, o->expect)) &&
        (keep == NULL || gtls_conn_session_count(conn) > 0)) {
      (void)gtls_conn_close(conn);
      closed = 1;
      (void)flush_out(conn, fd);
      break;
    }
    /* Data the connection already holds is taken before waiting on the socket, which may never
     * be woken for it: a server whose buffer filled left the rest of a record unread. */
    if (o->server && echo_len < sizeof echo) {
      size_t k = 0;

      if (gtls_conn_read(conn, echo + echo_len, sizeof echo - echo_len, &k) == GTLS_OK && k != 0) {
        echo_len += k;
        continue;
      }
    }
    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    if (poll(&p, 1, IO_TIMEOUT_MS) <= 0) {
      say_err("failed\ntimed out\n");
      goto done;
    }
    n = recv(fd, buf, sizeof buf, 0);
    if (n <= 0) {
      GTLS_Result r = gtls_conn_stream_eof(conn);

      if (r == GTLS_OK) {
        break;
      }
      say_err("failed\n%s\n", gtls_result_string(r));
      goto done;
    }
    off = 0;
    while (off < (size_t)n) {
      size_t used = 0;
      size_t take = o->feed_records ? record_span(&cut, buf + off, (size_t)n - off) : (size_t)n - off;
      GTLS_Result r = gtls_conn_stream_feed(conn, buf + off, take, now, &used);

      if (o->feed_records) {
        record_advance(&cut, buf + off, used);
      }
      off += used;
      if (o->server) {
        for (;;) {
          size_t k = 0;

          if (gtls_conn_read_early(conn, early_got + early_len, sizeof early_got - early_len, &k) != GTLS_OK ||
              k == 0) {
            break;
          }
          early_len += k;
        }
      }
      for (;;) {
        size_t k = 0;

        if (gtls_conn_read(conn, o->server ? echo + echo_len : (unsigned char *)received + received_len,
                o->server ? sizeof echo - echo_len : sizeof received - received_len - 1u, &k) != GTLS_OK ||
            k == 0) {
          break;
        }
        if (o->server) {
          echo_len += k;
        } else {
          received_len += k;
        }
      }
      if (r != GTLS_OK) {
        break;
      }
      if (used == 0) {
        break;
      }
      /* A whole record is in: what it made the library queue goes before the next is fed. */
      if (o->feed_records && cut.have == 0 && flush_out(conn, fd) != 0 && !gtls_conn_is_failed(conn)) {
        say_err("failed\nwrite error\n");
        goto done;
      }
    }
    if (gtls_conn_is_failed(conn)) {
      (void)flush_out(conn, fd);
      report_failure(conn);
      goto done;
    }
  }
  /* The client has what it asked for: check it and say what was negotiated. */
  if (!o->server) {
    size_t want = strlen(o->expect);

    received[received_len] = 0;
    if (!o->no_echo && (received_len < want || find_text(received, received_len, o->expect) == NULL)) {
      say_err("failed\nthe echo was not what was sent: got %zu bytes\n", received_len);
      goto done;
    }
  }
  if (keep != NULL && gtls_conn_session_count(conn) > 0 &&
      gtls_conn_session(conn, 0, keep) != GTLS_OK) {
    say_err("failed\nthe session could not be kept\n");
    goto done;
  }
  {
    const unsigned char * alpn = NULL;
    size_t alpn_len = 0;

    GTLS_EarlyStatus early_status = GTLS_EARLY_NONE;
    size_t at;

    (void)gtls_conn_alpn(conn, &alpn, &alpn_len);
    (void)gtls_conn_early_status(conn, &early_status);
    say_out("ok suite=%04x group=%04x alpn=%.*s retried=%d resumed=%d sessions=%zu offered=%d"
           " early=%d early_len=%zu replay=%u resent=%zu early_hex=",
        (unsigned)gtls_conn_suite(conn), (unsigned)gtls_conn_group(conn), (int)alpn_len,
        alpn != NULL ? (const char *)alpn : "", gtls_conn_retried(conn), gtls_conn_resumed(conn),
        gtls_conn_session_count(conn), offer != NULL, (int)early_status, early_len, g_replay.calls, resent);
    for (at = 0; at < early_len; at++) {
      say_out("%02x", early_got[at]);
    }
    {
      int sni = 0;

      (void)gtls_conn_server_name_acknowledged(conn, &sni);
      say_out(" sni=%d version=%04x", sni, (unsigned)gtls_conn_version(conn));
      say_client_auth(conn);
      say_out("\n");
      say_revocation(conn, say_out);
    }
    fflush(stdout);
  }
  status = 0;
done:
  gtls_conn_free(conn);
  return status;
}

int main(int argc, char ** argv) {
  Options o;
  Material m;
  GTLS_Context * context = NULL;
  GTLS_Session * session = NULL;
  GTLS_TicketKey ticket_key;
  int listener = -1;
  int status = 1;
  unsigned n;

  if (parse_options(argc, argv, &o) != 0) {
    say_err("usage: echo server [options] PORT | echo client [options] HOST PORT (see the file comment)\n");
    return 2;
  }
  if (load_material(&o, &m) != 0) {
    status = fail(m.why != NULL ? m.why : "could not load the certificates or the key");
    free_material(&m);
    return status;
  }
  memset(&ticket_key, 0, sizeof ticket_key);
  if (build_context(&o, &m, &ticket_key, 1, &context) != 0) {
    free_material(&m);
    return fail("could not make the context");
  }
  if (o.server) {
    listener = listen_on(&o);
    if (listener < 0) {
      say_err("failed\ncould not open the socket\n");
      goto out;
    }
  }
  for (n = 0; o.keep_serving || n < (o.server ? o.connections : (o.resume ? 1u + o.resumes : 1u)); n++) {
    int64_t now = o.now + (n > 0 ? o.advance : 0);
    int fd;
    int result;

    if (o.server && n > 0 && (o.rekey || o.rename_key)) {
      /* The next context has a key of its own, or the same bytes under a new name:
       * what the last one sealed no longer opens. */
      gtls_context_free(context);
      context = NULL;
      if (build_context(&o, &m, &ticket_key, o.rekey, &context) != 0) {
        say_err("failed\ncould not make the context\n");
        goto out;
      }
    }
    if (!o.server && n > 0 && o.gate != NULL) {
      /* Whoever started the next server says when it is listening. */
      int waited;

      for (waited = 0; waited < 400 && access(o.gate, F_OK) != 0; waited++) {
        struct timespec ts = {0, 50 * 1000 * 1000};

        nanosleep(&ts, NULL);
      }
    }
    fd = o.server ? accept_on(listener, o.keep_serving) : connect_to(&o);
    if (fd < 0) {
      say_err("failed\ncould not open the socket\n");
      goto out;
    }
    result = run_connection(&o, context, fd, now, n > 0 ? session : NULL,
        (!o.server && o.resume && n == 0) ? &session : NULL);
    if (o.keep_serving) {
      linger_close(fd);
    }
    close(fd);
    if (result != 0 && !o.keep_serving) {
      goto out;
    }
    if (!o.server && o.resume && n == 0 && session == NULL) {
      say_err("failed\nthe server sent no ticket\n");
      goto out;
    }
  }
  status = 0;
out:
  if (listener >= 0) {
    close(listener);
  }
  memset(&ticket_key, 0, sizeof ticket_key);
  gtls_session_free(session);
  gtls_context_free(context);
  free_material(&m);
  return status;
}

#endif
