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
 * @file shim.c
 *
 * The shim BoringSSL's test runner (ssl/test/runner) drives: one process per
 * test, configured by command-line flags, driving this library through its
 * public API over a TCP connection to the runner, as any caller would. It is
 * test code. It is built only by `make check-bogo`, never by `all`, `install`
 * or `test`, and nothing of the runner is linked into it.
 *
 * It is written from the runner's published description of a shim
 * (ssl/test/PORTING.md) and from what the runner's Go test definitions send
 * and expect:
 *
 *   - The runner passes `-port`, `-shim-id` and `-ipv6`. For each connection
 *     the shim dials the loopback (IPv6 with -ipv6), sends the shim id as a
 *     64-bit little-endian integer, and runs the test over that connection.
 *   - Run with `-transcript-dir`, the runner also passes `-write-settings
 *     DIR/PROTOCOL/SIDE/TEST-`, a prefix for files of its own. The shim
 *     writes nothing there; it takes the test's name from it, so that the
 *     reason it gives for a test it cannot run names the test.
 *   - Success is exit status 0 with nothing on stderr. Failure is another
 *     status with the reason on stderr, where the runner looks for the error
 *     a test expects through the ErrorMap of tests/bogo/config.json. A
 *     failure is one line,
 *       `gtls: <what> result=<GTLS result> sent=<alert> received=<alert>`
 *     so that the map can name the alert a refusal sent (`sent=decode_error`),
 *     the one it received, or the result.
 *   - A flag for a feature this library does not have, or a value it cannot
 *     express, ends the shim with status 89 before any connection is made, so
 *     the runner records the test as unimplemented. The shim says which flag,
 *     and why. A flag it does not know is treated the same way, as PORTING.md
 *     recommends.
 *   - After the handshake the shim checks what the flags ask it to (the
 *     version, suite, group, ALPN protocol, server name, resumption, early
 *     data), and then echoes: every byte the runner sends comes back with
 *     each bit flipped, until the runner closes.
 *   - Early data the server refused is taken back (gtls_conn_early_resend)
 *     and checked to be exactly what was written, and is not sent again: in
 *     the runner's model a refused early write is abandoned, and the runner
 *     writes first. `-expect-early-data-reason` is checked exactly for the
 *     reasons the API establishes (early_reason); a test that expects one it
 *     cannot establish is unimplemented.
 *   - Client authentication: a client presents the `-cert-file` credential
 *     and each `-new-x509-credential` as its identities, and the library
 *     chooses among them as it would for any caller. A server with
 *     `-verify-peer` requests a certificate and one with
 *     `-require-any-client-certificate` requires one; either checks the
 *     chain against `-trust-cert`, names the CAs `-use-client-ca-list` gives
 *     (none otherwise, as BoringSSL does), and `-expect-peer-cert-file` is
 *     checked against the certificate it took. A client is shown the
 *     request through its identity-selection callback, which checks
 *     `-expect-client-ca-list` and `-expect-certificate-types` and sends the
 *     identity the library would.
 *   - `-resume-count N` asks for N more connections, each offering the
 *     session the one before it was sent (a client) or resuming under the
 *     ticket key the first used (a server). A flag written `-on-initial-X`,
 *     `-on-resume-X` or `-on-retry-X` applies X to the first connection, to
 *     the later ones, or to a later one whose early data was refused.
 *
 * Two things the library does not have are stood in for, and the config says
 * so. It has no asynchronous mode, because it does no I/O: `-async` hands it
 * its input a byte at a time and takes its output a byte at a time, which is
 * the fragmentation an asynchronous transport causes. And a client always
 * checks the server's chain and name, against `-trust-cert` (there is no mode
 * that skips either), so with no `-host-name` it dials the name `test`, which
 * the runner's certificates carry.
 */

#define _POSIX_C_SOURCE 200809L

#include <ghoti.io/tls/tls.h>

#include <ghoti.io/security/random.h>

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

/** The runner's status for "this shim cannot do what the test asks" (PORTING.md). */
#define EXIT_UNIMPLEMENTED 89

#define MAX_CREDS 8
#define MAX_LIST 32
#define MAX_ITEMS 256
#define MAX_CONNS 8
#define IO_TIMEOUT_MS 30000
/* After a failure, how long the peer may stay quiet before the shim closes. */
#define LINGER_QUIET_MS 1000
#define SHIM_INITIAL_WRITE "hello"
#define EARLY_DATA_MAX 16384u

/* ------------------------------------------------------------------ reporting */

static void say(const char * fmt, ...) {
  va_list ap;

  va_start(ap, fmt);
  (void)vfprintf(stderr, fmt, ap);
  va_end(ap);
}

/** The runner's name for this test, from `-write-settings`; "" without it. */
static char g_test_name[256];

/**
 * Say why the test cannot run, and append the same to the file
 * $GTLS_BOGO_LOG names when it is set, as `test<TAB>flag<TAB>why`: the runner
 * keeps no shim output for an unimplemented test, so that file is how the
 * gate learns which reason each test met, and that every one of them is in
 * tests/bogo/reasons.txt. Every exit with EXIT_UNIMPLEMENTED comes through
 * here, once.
 */
static int unimplemented(const char * flag, const char * why) {
  const char * log = getenv("GTLS_BOGO_LOG");

  say("unimplemented: %s: %s\n", flag, why);
  if (log != NULL && log[0] != '\0') {
    char line[1024];
    int n = snprintf(line, sizeof line, "%s\t%s\t%s\n", g_test_name, flag, why);
    int fd = open(log, O_WRONLY | O_APPEND | O_CREAT, 0644);

    /* One write of one short line to an O_APPEND file: the runner's workers
     * run shims at once, and their lines must not interleave. */
    if (fd >= 0 && n > 0 && (size_t)n < sizeof line && write(fd, line, (size_t)n) != (ssize_t)n) {
      say("unimplemented: could not append to %s\n", log);
    }
    if (fd >= 0) {
      (void)close(fd);
    }
  }
  return EXIT_UNIMPLEMENTED;
}

static const char * alert_name(unsigned a) {
  switch (a) {
  case 0: return "close_notify";
  case 10: return "unexpected_message";
  case 20: return "bad_record_mac";
  case 21: return "decryption_failed";
  case 22: return "record_overflow";
  case 30: return "decompression_failure";
  case 40: return "handshake_failure";
  case 41: return "no_certificate";
  case 42: return "bad_certificate";
  case 43: return "unsupported_certificate";
  case 44: return "certificate_revoked";
  case 45: return "certificate_expired";
  case 46: return "certificate_unknown";
  case 47: return "illegal_parameter";
  case 48: return "unknown_ca";
  case 49: return "access_denied";
  case 50: return "decode_error";
  case 51: return "decrypt_error";
  case 60: return "export_restriction";
  case 70: return "protocol_version";
  case 71: return "insufficient_security";
  case 80: return "internal_error";
  case 86: return "inappropriate_fallback";
  case 90: return "user_canceled";
  case 100: return "no_renegotiation";
  case 109: return "missing_extension";
  case 110: return "unsupported_extension";
  case 111: return "certificate_unobtainable";
  case 112: return "unrecognized_name";
  case 113: return "bad_certificate_status_response";
  case 114: return "bad_certificate_hash_value";
  case 115: return "unknown_psk_identity";
  case 116: return "certificate_required";
  case 120: return "no_application_protocol";
  case 121: return "ech_required";
  default: return "unknown_alert";
  }
}

/** A result by its name in core.h, which is what the ErrorMap matches. */
static const char * result_name(GTLS_Result r) {
  static const char * const names[] = {
      "GTLS_OK", "GTLS_ERR_IO", "GTLS_ERR_FORMAT", "GTLS_ERR_UNSUPPORTED", "GTLS_ERR_LIMIT",
      "GTLS_ERR_CORRUPT", "GTLS_ERR_OOM", "GTLS_ERR_INVALID", "GTLS_ERR_INTERNAL", "GTLS_ERR_MISMATCH",
      "GTLS_ERR_PROTOCOL", "GTLS_ERR_DOWNGRADE", "GTLS_ERR_FINISHED", "GTLS_ERR_SIGNATURE",
      "GTLS_ERR_CERT_HOST", "GTLS_ERR_CERT_EXPIRED", "GTLS_ERR_CERT_NOT_YET_VALID", "GTLS_ERR_CERT_ISSUER",
      "GTLS_ERR_CERT_PURPOSE", "GTLS_ERR_CERT_INVALID", "GTLS_ERR_FAILED", "GTLS_ERR_TRUNCATED",
      "GTLS_ERR_CLOSED", "GTLS_ERR_ALERT", "GTLS_ERR_NO_COMMON", "GTLS_ERR_ALPN", "GTLS_ERR_EARLY_REJECTED",
      "GTLS_ERR_CERT_REQUIRED", "GTLS_ERR_POLICY", "GTLS_ERR_CERT_REVOKED", "GTLS_ERR_CERT_STATUS",
      "GTLS_ERR_CERT_UNCHECKED", "GTLS_ERR_SERVER_NAME",
  };
  _Static_assert(sizeof names / sizeof names[0] == GTLS_RESULT_COUNT, "a result without a name");

  return (unsigned)r < GTLS_RESULT_COUNT ? names[r] : "GTLS_ERR_?";
}

/** The failure line the ErrorMap reads. */
static void report(const char * what, const GTLS_Conn * c, GTLS_Result r) {
  unsigned sent = c != NULL ? gtls_conn_alert(c) : 0u;
  unsigned got = c != NULL ? gtls_conn_peer_alert(c) : 0u;

  if (c != NULL && gtls_conn_is_failed(c)) {
    r = gtls_conn_failure(c);
  }
  say("gtls: %s result=%s sent=%s received=%s\n", what, result_name(r),
      sent != 0u ? alert_name(sent) : "none", got != 0u ? alert_name(got) : "none");
}

/* --------------------------------------------------------------------- flags */

typedef enum Scope { SCOPE_ALL, SCOPE_INITIAL, SCOPE_RESUME, SCOPE_RETRY } Scope;

/** One credential the server may present: a chain file and a key file, PEM. */
typedef struct Cred {
  const char * cert;
  const char * key;
  const char * ocsp;          /* -ocsp-response: its leaf's OCSP response, base64; NULL for none */
} Cred;

/** Everything one connection is configured with. */
typedef struct Conf {
  int server;
  int async;
  int min_version;            /* wire code; 0 when not given */
  int max_version;
  int no13;
  int no12;
  GTLS_Group groups[MAX_LIST];
  size_t group_count;
  GTLS_Tls12Suite suites12[MAX_LIST];
  size_t suite12_count;
  GCERT_SigScheme signing[MAX_LIST];  /* a server's -signing-prefs */
  size_t signing_count;
  GCERT_SigScheme verify[MAX_LIST];   /* a client's -verify-prefs */
  size_t verify_count;
  Cred legacy;                /* -cert-file and -key-file before any -new-x509-credential */
  Cred creds[MAX_CREDS];
  size_t cred_count;
  const char * trust;
  const char * host;
  char alpn_names[MAX_LIST][256];
  size_t alpn_count;          /* a client's -advertise-alpn */
  const char * select_alpn;   /* a server's */
  int decline_alpn;
  const char * expect_alpn;
  int expect_no_alpn;
  const char * expect_server_name;
  int expect_no_server_name;
  int shim_writes_first;
  int shim_shuts_down;
  int check_close_notify;
  int enable_early;
  int expect_accept_early;
  int expect_reject_early;
  int expect_ticket_supports_early;
  int expect_no_offer_early;
  const char * expect_early_reason;
  int expect_session_miss;
  int expect_hrr;
  int expect_no_hrr;
  int expect_ems;
  int no_ticket;
  int expect_curve;
  int expect_version;
  int expect_cipher;
  int read_size;
  int resumption_delay;
  int expect_cred;
  int expect_cred_set;
  int key_update;
  int key_update_before_read;
  const char * expect_peer_cert_file;
  int expect_no_peer_cert;
  int implicit_handshake;
  int verify_peer;            /* a server's -verify-peer: it requests a certificate */
  int require_any;            /* a server's -require-any-client-certificate: it requires one */
  const char * use_ca_list;   /* a server's -use-client-ca-list */
  const char * expect_ca_list; /* a client's -expect-client-ca-list */
  const char * expect_cert_types; /* a client's -expect-certificate-types, base64 */
  int old_cert_cb;            /* a client's -use-old-client-cert-callback */
  const char * expect_ocsp;   /* a client's -expect-ocsp-response, base64 */
  int ocsp_cb;                /* -use-ocsp-callback */
  int ocsp_cb_fail;           /* -fail-ocsp-callback */
  int ocsp_cb_decline;        /* -decline-ocsp-callback */
  int ocsp_cb_set;            /* -set-ocsp-in-callback */
} Conf;

typedef struct Item {
  Scope scope;
  const struct FlagDef * def;
  const char * name;          /* as given, for messages */
  const char * value;
} Item;

typedef int (*ApplyFn)(Conf * c, const char * name, const char * value);

/**
 * A flag: whether it takes a value, and either what it does or why it is not
 * done. A NULL @p apply with a reason is a feature this library does not
 * have; the shim exits 89 with the reason.
 */
typedef struct FlagDef {
  const char * name;
  int takes_value;
  ApplyFn apply;
  const char * why;
} FlagDef;

static int word_is(const char * a, const char * b) {
  return strcmp(a, b) == 0;
}

static int parse_int(const char * v, long lo, long hi, long * out) {
  char * end = NULL;
  long n;

  if (v == NULL || *v == 0) {
    return -1;
  }
  errno = 0;
  n = strtol(v, &end, 10);
  if (errno != 0 || *end != 0 || n < lo || n > hi) {
    return -1;
  }
  *out = n;
  return 0;
}

/* A value a flag carries that the API cannot express makes the test
 * unimplemented, as an unknown flag does: the shim cannot configure it. */
#define BAD_VALUE (-2)
/* Why the last BAD_VALUE was returned: the reason the shim gives as it exits 89. */
static const char * g_bad_why;
#define BAD(why) (g_bad_why = (why), BAD_VALUE)

static Cred * current_cred(Conf * c) {
  return c->cred_count != 0 ? &c->creds[c->cred_count - 1] : &c->legacy;
}

#define SET_BOOL(fn, field) \
  static int fn(Conf * c, const char * name, const char * value) { \
    (void)name; (void)value; c->field = 1; return 0; \
  }

SET_BOOL(f_server, server)
SET_BOOL(f_async, async)
SET_BOOL(f_no13, no13)
SET_BOOL(f_no12, no12)
SET_BOOL(f_decline_alpn, decline_alpn)
SET_BOOL(f_expect_no_alpn, expect_no_alpn)
SET_BOOL(f_expect_no_server_name, expect_no_server_name)
SET_BOOL(f_shim_writes_first, shim_writes_first)
SET_BOOL(f_shim_shuts_down, shim_shuts_down)
SET_BOOL(f_check_close_notify, check_close_notify)
SET_BOOL(f_enable_early, enable_early)
SET_BOOL(f_expect_accept_early, expect_accept_early)
SET_BOOL(f_expect_reject_early, expect_reject_early)
SET_BOOL(f_expect_ticket_supports_early, expect_ticket_supports_early)
SET_BOOL(f_expect_no_offer_early, expect_no_offer_early)
SET_BOOL(f_expect_session_miss, expect_session_miss)
SET_BOOL(f_expect_hrr, expect_hrr)
SET_BOOL(f_expect_no_hrr, expect_no_hrr)
SET_BOOL(f_expect_ems, expect_ems)
SET_BOOL(f_no_ticket, no_ticket)
SET_BOOL(f_key_update, key_update)
SET_BOOL(f_key_update_before_read, key_update_before_read)
SET_BOOL(f_expect_no_peer_cert, expect_no_peer_cert)
SET_BOOL(f_implicit_handshake, implicit_handshake)
SET_BOOL(f_verify_peer, verify_peer)
SET_BOOL(f_require_any, require_any)
SET_BOOL(f_old_cert_cb, old_cert_cb)
SET_BOOL(f_ocsp_cb, ocsp_cb)
SET_BOOL(f_ocsp_cb_fail, ocsp_cb_fail)
SET_BOOL(f_ocsp_cb_decline, ocsp_cb_decline)
SET_BOOL(f_ocsp_cb_set, ocsp_cb_set)

static int f_nothing(Conf * c, const char * name, const char * value) {
  (void)c;
  (void)name;
  (void)value;
  return 0;
}

static int f_version(Conf * c, const char * name, const char * value) {
  long v;

  if (parse_int(value, 0, 0xffff, &v) != 0) {
    return -1;
  }
  if (v < 0x0301 || v > 0x0304) {
    return BAD("a version this library does not have (DTLS, or one it does not know)");
  }
  if (word_is(name, "-min-version")) {
    c->min_version = (int)v;
  } else {
    c->max_version = (int)v;
  }
  return 0;
}

static int known_group(long v) {
  return v == GTLS_GROUP_X25519 || v == GTLS_GROUP_SECP256R1 || v == GTLS_GROUP_SECP384R1 ||
      v == GTLS_GROUP_X25519MLKEM768 || v == GTLS_GROUP_SECP256R1MLKEM768;
}

static int f_curves(Conf * c, const char * name, const char * value) {
  long v;

  (void)name;
  if (parse_int(value, 0, 0xffff, &v) != 0) {
    return -1;
  }
  if (!known_group(v) || c->group_count >= MAX_LIST) {
    return BAD("a group this library does not have");
  }
  for (size_t i = 0; i < c->group_count; i++) {
    if (c->groups[i] == (GTLS_Group)v) {
      return BAD("a repeated group, which the context refuses");
    }
  }
  c->groups[c->group_count++] = (GTLS_Group)v;
  return 0;
}

static int known_scheme(long v) {
  switch (v) {
  case GCERT_SIG_RSA_PKCS1_SHA256:
  case GCERT_SIG_RSA_PKCS1_SHA384:
  case GCERT_SIG_RSA_PKCS1_SHA512:
  case GCERT_SIG_ECDSA_P256_SHA256:
  case GCERT_SIG_ECDSA_P384_SHA384:
  case GCERT_SIG_RSA_PSS_SHA256:
  case GCERT_SIG_RSA_PSS_SHA384:
  case GCERT_SIG_RSA_PSS_SHA512:
  case GCERT_SIG_ED25519:
    return 1;
  default:
    return 0;
  }
}

static int add_scheme(GCERT_SigScheme * list, size_t * count, const char * value) {
  long v;

  if (parse_int(value, 0, 0xffff, &v) != 0) {
    return -1;
  }
  if (!known_scheme(v) || *count >= MAX_LIST) {
    return BAD("a signature scheme this library does not have");
  }
  for (size_t i = 0; i < *count; i++) {
    if (list[i] == (GCERT_SigScheme)v) {
      return BAD("a repeated signature scheme, which the context refuses");
    }
  }
  list[(*count)++] = (GCERT_SigScheme)v;
  return 0;
}

static int f_signing_prefs(Conf * c, const char * name, const char * value) {
  (void)name;
  if (c->cred_count != 0) {
    return BAD("signing preferences of one credential among several: the context has one list for all");
  }
  return add_scheme(c->signing, &c->signing_count, value);
}

static int f_verify_prefs(Conf * c, const char * name, const char * value) {
  (void)name;
  return add_scheme(c->verify, &c->verify_count, value);
}

/** One TLS 1.2 suite by its IANA name, as BoringSSL spells them. */
static int suite12_by_name(const char * s, size_t n, GTLS_Tls12Suite * out) {
  static const struct {
    const char * name;
    GTLS_Tls12Suite suite;
  } names[] = {
      {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
      {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
      {"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
      {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
      {"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
      {"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
  };

  for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
    if (strlen(names[i].name) == n && memcmp(names[i].name, s, n) == 0) {
      *out = names[i].suite;
      return 0;
    }
  }
  return -1;
}

/**
 * `-cipher`: a list of suite names separated by `:`, where a group in
 * brackets with `|` between its names is of equal preference. Only exact
 * names of the six suites this library has are read; a bracketed group of
 * one name is that name, a group of two or more has no equivalent (the
 * context's list is a strict order), and BoringSSL's rule language (`ALL`,
 * `!AES`, `AES128`, ...) and every other suite are not expressible.
 */
static int f_cipher(Conf * c, const char * name, const char * value) {
  const char * p = value;
  int in_group = 0;
  size_t group_names = 0;

  (void)name;
  c->suite12_count = 0;
  while (*p != 0) {
    size_t n = strcspn(p, ":[]|");

    if (n != 0) {
      GTLS_Tls12Suite s;

      if (suite12_by_name(p, n, &s) != 0 || c->suite12_count >= 6) {
        return BAD("a suite this library does not have, or BoringSSL's rule language");
      }
      for (size_t i = 0; i < c->suite12_count; i++) {
        if (c->suites12[i] == s) {
          return BAD("a repeated suite, which the context refuses");
        }
      }
      if (in_group && ++group_names > 1) {
        return BAD("suites of equal preference: the context's suite list is a strict order");
      }
      c->suites12[c->suite12_count++] = s;
    }
    p += n;
    if (*p == '[') {
      in_group = 1;
      group_names = 0;
    } else if (*p == ']') {
      in_group = 0;
    }
    if (*p != 0) {
      p++;
    }
  }
  return c->suite12_count == 0 ? BAD("no suite this library has") : 0;
}

static int f_cert_file(Conf * c, const char * name, const char * value) {
  (void)name;
  current_cred(c)->cert = value;
  return 0;
}

/** `-ocsp-response`: the OCSP response of the credential being described, for its leaf. */
static int f_ocsp_response(Conf * c, const char * name, const char * value) {
  (void)name;
  current_cred(c)->ocsp = value;
  return 0;
}

static int f_key_file(Conf * c, const char * name, const char * value) {
  (void)name;
  current_cred(c)->key = value;
  return 0;
}

static int f_new_x509(Conf * c, const char * name, const char * value) {
  (void)name;
  (void)value;
  if (c->cred_count >= MAX_CREDS) {
    return BAD("more credentials than the shim holds");
  }
  memset(&c->creds[c->cred_count], 0, sizeof c->creds[0]);
  c->cred_count++;
  return 0;
}

static int f_trust(Conf * c, const char * name, const char * value) {
  (void)name;
  c->trust = value;
  return 0;
}

static int f_host(Conf * c, const char * name, const char * value) {
  (void)name;
  c->host = value;
  return 0;
}

/** `-advertise-alpn`: the protocols in wire form, each preceded by its length. */
static int f_advertise_alpn(Conf * c, const char * name, const char * value) {
  size_t len = strlen(value);
  size_t at = 0;

  (void)name;
  c->alpn_count = 0;
  while (at < len) {
    size_t n = (unsigned char)value[at];

    if (n == 0 || at + 1 + n > len || c->alpn_count >= MAX_LIST) {
      return BAD("an empty ALPN protocol or a truncated list, which the context refuses");
    }
    memcpy(c->alpn_names[c->alpn_count], value + at + 1, n);
    c->alpn_names[c->alpn_count][n] = 0;
    if (strlen(c->alpn_names[c->alpn_count]) != n) {
      return BAD("a NUL inside an ALPN protocol name");
    }
    c->alpn_count++;
    at += 1 + n;
  }
  return 0;
}

#define SET_STR(fn, field) \
  static int fn(Conf * c, const char * name, const char * value) { \
    (void)name; c->field = value; return 0; \
  }

SET_STR(f_select_alpn, select_alpn)
SET_STR(f_expect_alpn, expect_alpn)
SET_STR(f_expect_server_name, expect_server_name)
SET_STR(f_expect_early_reason, expect_early_reason)
SET_STR(f_expect_peer_cert_file, expect_peer_cert_file)
SET_STR(f_use_ca_list, use_ca_list)
SET_STR(f_expect_ca_list, expect_ca_list)
SET_STR(f_expect_cert_types, expect_cert_types)
SET_STR(f_expect_ocsp, expect_ocsp)

#define SET_INT(fn, field, lo, hi) \
  static int fn(Conf * c, const char * name, const char * value) { \
    long v; (void)name; \
    if (parse_int(value, lo, hi, &v) != 0) { return -1; } \
    c->field = (int)v; return 0; \
  }

SET_INT(f_expect_curve, expect_curve, 1, 0xffff)
SET_INT(f_expect_version, expect_version, 1, 0xffff)
SET_INT(f_expect_cipher, expect_cipher, 1, 0xffff)
SET_INT(f_read_size, read_size, 1, 1 << 20)
SET_INT(f_resumption_delay, resumption_delay, 0, 1000000)

static int f_expect_cred(Conf * c, const char * name, const char * value) {
  long v;

  (void)name;
  if (parse_int(value, -1, MAX_CREDS - 1, &v) != 0) {
    return -1;
  }
  c->expect_cred = (int)v;
  c->expect_cred_set = 1;
  return 0;
}

/* Reasons, each said once. */
#define WHY_ONE_SIG_LIST "a context has one signature-scheme list (sig_algs), which it both offers and signs with: a client's signing list apart from the one it offers, or a server's CertificateRequest list apart from the one it signs with, cannot be set"
#define WHY_SHA256_CLIENT_CERT "keeping only the SHA-256 of a client's certificate is BoringSSL's own: the library keeps the chain"
#define WHY_OTHER_ROLE "a client-authentication flag of the other role"
#define WHY_NO_CALLBACK_WITHOUT_ID "the CertificateRequest is shown to a client only through its identity-selection callback, which a client with no identity cannot have"
#define WHY_DTLS "DTLS is not built"
#define WHY_QUIC "the runner's QUIC transport is not driven: the library's QUIC interface is its message interface, which the shim does not wire to the runner's mock transport"
#define WHY_RENEG "renegotiation is never done (RFC 5746 signalled, a HelloRequest answered with no_renegotiation)"
#define WHY_EXPORTER "keying material exporters (RFC 5705, RFC 8446 section 7.5) are not built"
/* OCSP stapling. A client always asks for a staple and checks one it is sent itself; a server
 * staples what its status store holds, and the store takes a response only once it has checked it
 * against the certificate's issuer. */
#define WHY_OCSP_RESPONSE "a status store takes only an OCSP response it has checked against the certificate's issuer, and this one is not such a response (the runner's are a few fixed bytes) or the credential's chain holds no issuer to check it against"
#define WHY_OCSP_CLIENT_CB "a client callback that judges the stapled response in place of the library: the client checks a staple itself, and its peer policy (GTLS_PeerPolicyFn) sees the chain only after that check has accepted it"
#define WHY_OCSP_CLIENT_FAIL "a client callback that fails the handshake over the stapled response: the client checks a staple itself, and has no callback for it"
#define WHY_OCSP_SERVER_CB_ON_CLIENT "an option of a server's OCSP callback, given to a client"
#define WHY_OCSP_SERVER_FAIL "a server callback that fails the handshake while choosing its staple: the status store is consulted with no callback"
#define WHY_OCSP_LEGACY "an -ocsp-response for the legacy credential, which has no -cert-file and -key-file to staple it to"
#define WHY_OCSP_TOO_LONG "an -ocsp-response longer than the status store takes under the default limits (GTLS_Limits::max_status_response_bytes), which is what the shim's buffer for it holds"
#define WHY_SCT "signed certificate timestamps are not built"
#define WHY_ALPS "ALPS (application_settings) is not built"
#define WHY_ECH "Encrypted ClientHello is not built"
#define WHY_NPN "NPN is not built (ALPN is)"
#define WHY_CHANNEL_ID "Channel ID is not built"
#define WHY_PSK "external PSKs are not built (the PSK fields are reserved)"
#define WHY_DC "delegated credentials are not built"
#define WHY_RPK "raw public keys (RFC 7250) are not built"
#define WHY_PAKE "PAKE credentials are not built"
#define WHY_COMPRESS "certificate compression (RFC 8879) is not built"
#define WHY_CALLBACK "the API has no such callback"
#define WHY_POLICY "BoringSSL's compliance policies are its own"
#define WHY_GREASE "GREASE is not sent"
#define WHY_NO_ACCESSOR "the API reports no such value"
#define WHY_HINTS "the split handshake and its hints are BoringSSL's own"
#define WHY_FRAGMENT "the API has no record size setting"
#define WHY_TICKET_CB "the API takes ticket keys, not ticket callbacks, and does not renew or skip tickets"
#define WHY_SRTP "DTLS-SRTP is not built"
#define WHY_TRUST_ANCHORS "trust anchor identifiers are not built"
#define WHY_PADDING "the server padding extension is not built"
#define WHY_PEEK "the API has no peek"
#define WHY_FALSE_START "False Start is not done"
#define WHY_SESSION_ID "a server resumes by ticket alone and issues no session ids"
#define WHY_SHIM_ONLY "an option of BoringSSL's own shim"

static const FlagDef FLAGS[] = {
    /* The runner's own. */
    {"-port", 1, f_nothing, NULL},
    {"-shim-id", 1, f_nothing, NULL},
    {"-ipv6", 0, f_nothing, NULL},
    {"-resume-count", 1, f_nothing, NULL},
    {"-server", 0, f_server, NULL},
    {"-client", 0, f_nothing, NULL},
    /* Supported. */
    {"-async", 0, f_async, NULL},
    {"-implicit-handshake", 0, f_implicit_handshake, NULL},
    {"-min-version", 1, f_version, NULL},
    {"-max-version", 1, f_version, NULL},
    {"-no-tls13", 0, f_no13, NULL},
    {"-no-tls12", 0, f_no12, NULL},
    {"-no-tls11", 0, f_nothing, NULL},
    {"-no-tls1", 0, f_nothing, NULL},
    {"-curves", 1, f_curves, NULL},
    {"-cipher", 1, f_cipher, NULL},
    {"-signing-prefs", 1, f_signing_prefs, NULL},
    {"-verify-prefs", 1, f_verify_prefs, NULL},
    {"-cert-file", 1, f_cert_file, NULL},
    {"-key-file", 1, f_key_file, NULL},
    {"-new-x509-credential", 0, f_new_x509, NULL},
    {"-trust-cert", 1, f_trust, NULL},
    {"-host-name", 1, f_host, NULL},
    {"-advertise-alpn", 1, f_advertise_alpn, NULL},
    {"-select-alpn", 1, f_select_alpn, NULL},
    {"-decline-alpn", 0, f_decline_alpn, NULL},
    {"-expect-alpn", 1, f_expect_alpn, NULL},
    {"-expect-no-alpn", 0, f_expect_no_alpn, NULL},
    {"-expect-server-name", 1, f_expect_server_name, NULL},
    {"-expect-no-server-name", 0, f_expect_no_server_name, NULL},
    {"-shim-writes-first", 0, f_shim_writes_first, NULL},
    {"-shim-shuts-down", 0, f_shim_shuts_down, NULL},
    {"-check-close-notify", 0, f_check_close_notify, NULL},
    {"-enable-early-data", 0, f_enable_early, NULL},
    {"-expect-accept-early-data", 0, f_expect_accept_early, NULL},
    {"-expect-reject-early-data", 0, f_expect_reject_early, NULL},
    {"-expect-ticket-supports-early-data", 0, f_expect_ticket_supports_early, NULL},
    {"-expect-no-offer-early-data", 0, f_expect_no_offer_early, NULL},
    {"-expect-early-data-reason", 1, f_expect_early_reason, NULL},
    {"-expect-session-miss", 0, f_expect_session_miss, NULL},
    {"-expect-hrr", 0, f_expect_hrr, NULL},
    {"-expect-no-hrr", 0, f_expect_no_hrr, NULL},
    {"-expect-extended-master-secret", 0, f_expect_ems, NULL},
    {"-no-ticket", 0, f_no_ticket, NULL},
    {"-expect-curve-id", 1, f_expect_curve, NULL},
    {"-expect-version", 1, f_expect_version, NULL},
    {"-expect-cipher", 1, f_expect_cipher, NULL},
    {"-read-size", 1, f_read_size, NULL},
    {"-resumption-delay", 1, f_resumption_delay, NULL},
    {"-expect-selected-credential", 1, f_expect_cred, NULL},
    {"-key-update", 0, f_key_update, NULL},
    {"-key-update-before-read", 0, f_key_update_before_read, NULL},
    {"-expect-peer-cert-file", 1, f_expect_peer_cert_file, NULL},
    {"-expect-no-peer-cert", 0, f_expect_no_peer_cert, NULL},
    /* Not built, or not expressible through the API. */
    {"-dtls", 0, NULL, WHY_DTLS},
    {"-mtu", 1, NULL, WHY_DTLS},
    {"-initial-timeout-duration-ms", 1, NULL, WHY_DTLS},
    {"-srtp-profiles", 1, NULL, WHY_SRTP},
    {"-quic", 0, NULL, WHY_QUIC},
    {"-require-any-client-certificate", 0, f_require_any, NULL},
    {"-use-client-ca-list", 1, f_use_ca_list, NULL},
    {"-expect-client-ca-list", 1, f_expect_ca_list, NULL},
    {"-expect-certificate-types", 1, f_expect_cert_types, NULL},
    {"-use-old-client-cert-callback", 0, f_old_cert_cb, NULL},
    {"-retain-only-sha256-client-cert", 0, NULL, WHY_SHA256_CLIENT_CERT},
    {"-expect-sha256-client-cert", 0, NULL, WHY_SHA256_CLIENT_CERT},
    {"-renegotiate-freely", 0, NULL, WHY_RENEG},
    {"-renegotiate-once", 0, NULL, WHY_RENEG},
    {"-renegotiate-ignore", 0, NULL, WHY_RENEG},
    {"-renegotiate-explicit", 0, NULL, WHY_RENEG},
    {"-expect-total-renegotiations", 1, NULL, WHY_RENEG},
    {"-forbid-renegotiation-after-handshake", 0, NULL, WHY_RENEG},
    {"-expect-secure-renegotiation", 0, NULL, WHY_NO_ACCESSOR},
    {"-expect-no-secure-renegotiation", 0, NULL, WHY_NO_ACCESSOR},
    {"-export-keying-material", 1, NULL, WHY_EXPORTER},
    {"-export-label", 1, NULL, WHY_EXPORTER},
    {"-export-context", 1, NULL, WHY_EXPORTER},
    {"-use-export-context", 0, NULL, WHY_EXPORTER},
    {"-use-exporter-between-reads", 0, NULL, WHY_EXPORTER},
    {"-export-traffic-secrets", 0, NULL, WHY_EXPORTER},
    {"-tls-unique", 0, NULL, WHY_EXPORTER},
    /* A client always offers status_request, so enabling it changes nothing. A credential's
     * response goes into a status store (make_ctx). A server's OCSP callback is the store: one
     * that sets the response in the callback is the store holding it, and one that declines is a
     * context without a store. */
    {"-enable-ocsp-stapling", 0, f_nothing, NULL},
    {"-ocsp-response", 1, f_ocsp_response, NULL},
    {"-expect-ocsp-response", 1, f_expect_ocsp, NULL},
    {"-use-ocsp-callback", 0, f_ocsp_cb, NULL},
    {"-fail-ocsp-callback", 0, f_ocsp_cb_fail, NULL},
    {"-decline-ocsp-callback", 0, f_ocsp_cb_decline, NULL},
    {"-set-ocsp-in-callback", 0, f_ocsp_cb_set, NULL},
    {"-enable-signed-cert-timestamps", 0, NULL, WHY_SCT},
    {"-signed-cert-timestamps", 1, NULL, WHY_SCT},
    {"-expect-signed-cert-timestamps", 1, NULL, WHY_SCT},
    {"-application-settings", 1, NULL, WHY_ALPS},
    {"-expect-peer-application-settings", 1, NULL, WHY_ALPS},
    {"-alps-use-new-codepoint", 0, NULL, WHY_ALPS},
    {"-defer-alps", 0, NULL, WHY_ALPS},
    {"-ech-config-list", 1, NULL, WHY_ECH},
    {"-ech-server-config", 1, NULL, WHY_ECH},
    {"-ech-server-key", 1, NULL, WHY_ECH},
    {"-ech-is-retry-config", 1, NULL, WHY_ECH},
    {"-expect-ech-accept", 0, NULL, WHY_ECH},
    {"-expect-ech-retry-configs", 1, NULL, WHY_ECH},
    {"-expect-no-ech-retry-configs", 0, NULL, WHY_ECH},
    {"-expect-ech-name-override", 1, NULL, WHY_ECH},
    {"-expect-no-ech-name-override", 0, NULL, WHY_ECH},
    {"-enable-ech-grease", 0, NULL, WHY_ECH},
    {"-reject-unusable-ech-config", 0, NULL, WHY_ECH},
    {"-fail-early-callback-ech-rewind", 0, NULL, WHY_ECH},
    {"-advertise-npn", 1, NULL, WHY_NPN},
    {"-advertise-empty-npn", 0, NULL, WHY_NPN},
    {"-select-next-proto", 1, NULL, WHY_NPN},
    {"-select-empty-next-proto", 0, NULL, WHY_NPN},
    {"-expect-next-proto", 1, NULL, WHY_NPN},
    {"-expect-no-next-proto", 0, NULL, WHY_NPN},
    {"-enable-channel-id", 0, NULL, WHY_CHANNEL_ID},
    {"-send-channel-id", 1, NULL, WHY_CHANNEL_ID},
    {"-expect-channel-id", 1, NULL, WHY_CHANNEL_ID},
    {"-psk", 1, NULL, WHY_PSK},
    {"-psk-identity", 1, NULL, WHY_PSK},
    {"-new-psk-credential", 0, NULL, WHY_PSK},
    {"-psk-importer-key", 1, NULL, WHY_PSK},
    {"-psk-importer-identity", 1, NULL, WHY_PSK},
    {"-psk-importer-context", 1, NULL, WHY_PSK},
    {"-psk-importer-sha256", 0, NULL, WHY_PSK},
    {"-psk-importer-sha384", 0, NULL, WHY_PSK},
    {"-new-delegated-credential", 0, NULL, WHY_DC},
    {"-delegated-credential", 1, NULL, WHY_DC},
    {"-new-rpk-credential", 0, NULL, WHY_RPK},
    {"-accepted-peer-cert-types", 1, NULL, WHY_RPK},
    {"-available-client-cert-types", 1, NULL, WHY_RPK},
    {"-expect-peer-certificate-type", 1, NULL, WHY_RPK},
    {"-expect-peer-rpk-sha256", 1, NULL, WHY_RPK},
    {"-new-spake2plusv1-credential", 0, NULL, WHY_PAKE},
    {"-pake-context", 1, NULL, WHY_PAKE},
    {"-pake-client-id", 1, NULL, WHY_PAKE},
    {"-pake-server-id", 1, NULL, WHY_PAKE},
    {"-pake-password", 1, NULL, WHY_PAKE},
    {"-wrong-pake-role", 0, NULL, WHY_PAKE},
    {"-install-cert-compression-algs", 0, NULL, WHY_COMPRESS},
    {"-install-one-cert-compression-alg", 1, NULL, WHY_COMPRESS},
    {"-requested-trust-anchors", 1, NULL, WHY_TRUST_ANCHORS},
    {"-available-trust-anchors", 1, NULL, WHY_TRUST_ANCHORS},
    {"-expect-peer-available-trust-anchors", 1, NULL, WHY_TRUST_ANCHORS},
    {"-expect-peer-match-trust-anchor", 0, NULL, WHY_TRUST_ANCHORS},
    {"-expect-no-peer-match-trust-anchor", 0, NULL, WHY_TRUST_ANCHORS},
    {"-request-server-padding", 0, NULL, WHY_PADDING},
    {"-server-supports-padding", 0, NULL, WHY_PADDING},
    {"-expect-server-sent-requested-padding", 0, NULL, WHY_PADDING},
    {"-fips-202205", 0, NULL, WHY_POLICY},
    {"-fips-202609", 0, NULL, WHY_POLICY},
    {"-wpa-202304", 0, NULL, WHY_POLICY},
    {"-cnsa-202407", 0, NULL, WHY_POLICY},
    {"-cnsa1-202603", 0, NULL, WHY_POLICY},
    {"-cnsa2-202603", 0, NULL, WHY_POLICY},
    {"-enable-grease", 0, NULL, WHY_GREASE},
    {"-permute-extensions", 0, NULL, "the ClientHello's extension order is fixed"},
    {"-use-custom-verify-callback", 0, NULL, WHY_CALLBACK},
    {"-verify-fail", 0, NULL, WHY_CALLBACK},
    {"-expect-verify-result", 0, NULL, WHY_CALLBACK},
    {"-reverify-on-resume", 0, NULL, WHY_CALLBACK},
    {"-use-early-callback", 0, NULL, WHY_CALLBACK},
    {"-fail-early-callback", 0, NULL, WHY_CALLBACK},
    {"-fail-cert-callback", 0, NULL, WHY_CALLBACK},
    {"-fail-cert-callback-alert", 1, NULL, WHY_CALLBACK},
    {"-install-ddos-callback", 0, NULL, WHY_CALLBACK},
    {"-fail-ddos-callback", 0, NULL, WHY_CALLBACK},
    {"-expect-msg-callback", 1, NULL, WHY_CALLBACK},
    {"-private-key-delay-ms", 1, NULL, WHY_CALLBACK},
    {"-use-ticket-callback", 0, NULL, WHY_TICKET_CB},
    {"-use-ticket-aead-callback", 0, NULL, WHY_TICKET_CB},
    {"-renew-ticket", 0, NULL, WHY_TICKET_CB},
    {"-skip-ticket", 0, NULL, WHY_TICKET_CB},
    {"-expect-ticket-renewal", 0, NULL, WHY_TICKET_CB},
    {"-ticket-key", 1, NULL, WHY_TICKET_CB},
    {"-expect-peer-signature-algorithm", 1, NULL, WHY_NO_ACCESSOR},
    {"-expect-peer-verify-pref", 1, NULL, WHY_NO_ACCESSOR},
    {"-expect-advertised-alpn", 1, NULL, WHY_NO_ACCESSOR},
    {"-expect-ticket-age-skew", 1, NULL, WHY_NO_ACCESSOR},
    {"-expect-session-id", 1, NULL, WHY_SESSION_ID},
    {"-expect-no-session-id", 0, NULL, WHY_SESSION_ID},
    {"-session-id-context", 1, NULL, WHY_SESSION_ID},
    {"-expect-no-session", 0, NULL, WHY_NO_ACCESSOR},
    {"-expect-resumable-across-names", 0, NULL, WHY_NO_ACCESSOR},
    {"-expect-not-resumable-across-names", 0, NULL, WHY_NO_ACCESSOR},
    {"-resumption-across-names-enabled", 0, NULL, WHY_NO_ACCESSOR},
    {"-expect-cipher-aes", 1, NULL, WHY_NO_ACCESSOR},
    {"-expect-cipher-no-aes", 1, NULL, WHY_NO_ACCESSOR},
    {"-max-send-fragment", 1, NULL, WHY_FRAGMENT},
    {"-max-cert-list", 1, NULL, "the certificate size cap is a GTLS_Limits field, not a per-test value"},
    {"-peek-then-read", 0, NULL, WHY_PEEK},
    {"-false-start", 0, NULL, WHY_FALSE_START},
    {"-allow-false-start-without-alpn", 0, NULL, WHY_FALSE_START},
    {"-tls13-ciphers", 1, NULL, "the TLS 1.3 suite list is not set from BoringSSL's flag"},
    {"-tls13-ciphers-flags", 1, NULL, WHY_SHIM_ONLY},
    {"-curves-flags", 1, NULL, WHY_SHIM_ONLY},
    {"-key-shares", 1, NULL, "the client shares its first group, and the first ECDH group after it when the first is a hybrid; which ones is not set by the caller"},
    {"-no-key-shares", 0, NULL, "the client always sends a key share"},
    {"-server-supported-groups-hint", 1, NULL, "the client shares its first group, and the first ECDH group after it when the first is a hybrid; which ones is not set by the caller"},
    {"-fallback-scsv", 0, NULL, "TLS_FALLBACK_SCSV is not sent: a client never falls back"},
    {"-jdk11-workaround", 0, NULL, "BoringSSL's JDK 11 workaround is its own"},
    {"-no-legacy-server-connect", 0, NULL, WHY_RENEG},
    {"-reject-alpn", 0, NULL, WHY_CALLBACK},
    {"-select-empty-alpn", 0, NULL, WHY_CALLBACK},
    {"-allow-unknown-alpn-protos", 0, NULL, WHY_CALLBACK},
    {"-no-server-name-ack", 0, NULL, WHY_CALLBACK},
    {"-must-match-issuer", 0, NULL, WHY_TRUST_ANCHORS},
    {"-cert-properties", 1, NULL, WHY_TRUST_ANCHORS},
    {"-handshake-hints", 0, NULL, WHY_HINTS},
    {"-handshaker-path", 1, NULL, WHY_HINTS},
    {"-allow-hint-mismatch", 0, NULL, WHY_HINTS},
    {"-write-settings", 1, f_nothing, NULL}, /* the test's name: main reads it first */
    {"-write-hint-trace", 1, NULL, WHY_SHIM_ONLY},
    {"-wait-for-debugger", 0, NULL, WHY_SHIM_ONLY},
    {"-fuzzer-mode", 0, NULL, WHY_SHIM_ONLY},
    {"-verify-peer", 0, f_verify_peer, NULL},
    {"-send-alert", 0, NULL, "the API sends only the alerts the library decides on"},
    {"-handshake-never-done", 0, NULL, WHY_SHIM_ONLY},
    {"-handshake-twice", 0, NULL, WHY_SHIM_ONLY},
    {"-no-op-extra-handshake", 0, NULL, WHY_SHIM_ONLY},
    {"-partial-write", 0, NULL, WHY_SHIM_ONLY},
    {"-write-different-record-sizes", 0, NULL, WHY_FRAGMENT},
    {"-cbc-record-splitting", 0, NULL, "CBC suites are not built"},
    {"-read-with-unfinished-write", 0, NULL, WHY_SHIM_ONLY},
    {"-shim-initial-write", 1, NULL, WHY_SHIM_ONLY},
    {"-repeat-shim-initial-write", 0, NULL, WHY_SHIM_ONLY},
    {"-early-write-after-message", 1, NULL, WHY_SHIM_ONLY},
    {"-quic-transport-params", 1, NULL, WHY_QUIC},
    {"-expect-quic-transport-params", 1, NULL, WHY_QUIC},
    {"-quic-use-legacy-codepoint", 1, NULL, WHY_QUIC},
    {"-quic-early-data-context", 1, NULL, WHY_QUIC},
};

static const FlagDef * find_flag(const char * name) {
  for (size_t i = 0; i < sizeof FLAGS / sizeof FLAGS[0]; i++) {
    if (word_is(FLAGS[i].name, name)) {
      return &FLAGS[i];
    }
  }
  return NULL;
}

typedef struct Args {
  int port;
  uint64_t shim_id;
  int ipv6;
  int resume_count;
  int server;
  int verify_peer;
  int verify_peer_scoped;     /* given as -on-initial-, -on-resume- or -on-retry- */
  Item items[MAX_ITEMS];
  size_t item_count;
  char base[MAX_ITEMS][128];
} Args;

/** Read argv into @p a. Returns 0, or the status to exit with. */
static int parse_args(int argc, char ** argv, Args * a) {
  static const struct {
    const char * prefix;
    Scope scope;
  } scopes[] = {
      {"-on-initial-", SCOPE_INITIAL},
      {"-on-resume-", SCOPE_RESUME},
      {"-on-retry-", SCOPE_RETRY},
      {"-on-shim-", SCOPE_ALL},
  };

  memset(a, 0, sizeof *a);
  for (int i = 1; i < argc; i++) {
    const char * arg = argv[i];
    Scope scope = SCOPE_ALL;
    const FlagDef * def;
    const char * value = NULL;
    char * base;

    if (a->item_count >= MAX_ITEMS) {
      return unimplemented(arg, "too many flags");
    }
    base = a->base[a->item_count];
    if (strncmp(arg, "-on-handshaker-", 15) == 0) {
      return unimplemented(arg, WHY_HINTS);
    }
    snprintf(base, sizeof a->base[0], "%s", arg);
    for (size_t k = 0; k < sizeof scopes / sizeof scopes[0]; k++) {
      size_t n = strlen(scopes[k].prefix);

      if (strncmp(arg, scopes[k].prefix, n) == 0) {
        scope = scopes[k].scope;
        snprintf(base, sizeof a->base[0], "-%s", arg + n);
        break;
      }
    }
    def = find_flag(base);
    if (def == NULL) {
      return unimplemented(arg, "a flag this shim does not know");
    }
    if (def->takes_value) {
      if (i + 1 >= argc) {
        say("gtls: %s needs a value\n", arg);
        return 1;
      }
      value = argv[++i];
    }
    if (word_is(base, "-verify-peer")) {
      a->verify_peer = 1;
      a->verify_peer_scoped |= scope != SCOPE_ALL;
    }
    if (def->apply == NULL) {
      return unimplemented(arg, def->why);
    }
    if (scope == SCOPE_ALL && word_is(base, "-port")) {
      long v;

      if (parse_int(value, 1, 65535, &v) != 0) {
        say("gtls: bad -port\n");
        return 1;
      }
      a->port = (int)v;
    } else if (scope == SCOPE_ALL && word_is(base, "-shim-id")) {
      char * end = NULL;

      errno = 0;
      a->shim_id = strtoull(value, &end, 10);
      if (errno != 0 || *end != 0) {
        say("gtls: bad -shim-id\n");
        return 1;
      }
    } else if (scope == SCOPE_ALL && word_is(base, "-ipv6")) {
      a->ipv6 = 1;
    } else if (scope == SCOPE_ALL && word_is(base, "-resume-count")) {
      long v;

      if (parse_int(value, 0, MAX_CONNS - 1, &v) != 0) {
        return unimplemented(arg, "more resumptions than the shim makes");
      }
      a->resume_count = (int)v;
    } else if (word_is(base, "-server")) {
      a->server = 1;
    }
    a->items[a->item_count].scope = scope;
    a->items[a->item_count].def = def;
    a->items[a->item_count].name = arg;
    a->items[a->item_count].value = value;
    a->item_count++;
  }
  if (a->port == 0) {
    say("gtls: no -port\n");
    return 1;
  }
  if (a->verify_peer_scoped && !a->server) {
    /* A client always checks the server's chain, so a -verify-peer scoped to
     * some connections cannot leave the others unchecked. */
    return unimplemented("-verify-peer", "a client always verifies the server, so -verify-peer cannot be scoped to some connections");
  }
  return 0;
}

/*
 * The reasons for early data's fate (the runner's names) that the API
 * establishes exactly, by role: whether this end enabled it, the version,
 * whether a session was offered, whether the server accepted, retried or
 * resumed. A client also knows that it offered a session whose ticket
 * permits no early data. Why a server refused it otherwise (an ALPN
 * mismatch, the ticket's age, ...) the API does not say.
 */
static const char * const kEarlyReasonsClient[] = {
    "accept", "disabled", "protocol_version", "no_session_offered", "unsupported_for_session",
    "hello_retry_request", "session_not_resumed", "peer_declined"};
static const char * const kEarlyReasonsServer[] = {
    "accept", "disabled", "protocol_version", "hello_retry_request", "session_not_resumed"};

static int early_reason_known(int server, const char * reason) {
  const char * const * list = server ? kEarlyReasonsServer : kEarlyReasonsClient;
  size_t n = server ? sizeof kEarlyReasonsServer / sizeof kEarlyReasonsServer[0]
                    : sizeof kEarlyReasonsClient / sizeof kEarlyReasonsClient[0];

  for (size_t i = 0; i < n; i++) {
    if (word_is(reason, list[i])) {
      return 1;
    }
  }
  return 0;
}

/**
 * The connection's early data reason as the API establishes it, in the
 * runner's names, or NULL when it cannot tell (a server that refused for a
 * reason of its own). @p session_offered: a client offered a session.
 */
static const char * early_reason(const Conf * c, GTLS_Conn * conn, GTLS_EarlyStatus early, int session_offered) {
  if (!c->enable_early) {
    return "disabled";
  }
  if (gtls_conn_version(conn) != 0x0304u) {
    return "protocol_version";
  }
  if (early == GTLS_EARLY_ACCEPTED) {
    return "accept";
  }
  if (c->server) {
    /* A server decides on the session before it decides to retry; a client
     * sees the HelloRetryRequest before it learns the session's fate. */
    if (early == GTLS_EARLY_REJECTED && !gtls_conn_resumed(conn)) {
      return "session_not_resumed";
    }
    if (early == GTLS_EARLY_REJECTED && gtls_conn_retried(conn)) {
      return "hello_retry_request";
    }
    return NULL;
  }
  if (!session_offered) {
    return "no_session_offered";
  }
  if (early == GTLS_EARLY_NONE) {
    return "unsupported_for_session"; /* the session's ticket permits none */
  }
  if (gtls_conn_retried(conn)) {
    return "hello_retry_request";
  }
  if (!gtls_conn_resumed(conn)) {
    return "session_not_resumed";
  }
  return "peer_declined";
}

/**
 * The configuration of connection @p n (0 the first), or with @p retry that
 * of a later one whose early data was refused. Returns 0, or the status to
 * exit with.
 */
static int build_conf(const Args * a, int n, int retry, Conf * c) {
  memset(c, 0, sizeof *c);
  for (size_t i = 0; i < a->item_count; i++) {
    const Item * it = &a->items[i];
    int r;

    if (!(it->scope == SCOPE_ALL || (it->scope == SCOPE_INITIAL && n == 0) ||
            (it->scope == SCOPE_RESUME && n > 0) || (it->scope == SCOPE_RETRY && n > 0 && retry))) {
      continue;
    }
    if (it->scope == SCOPE_RETRY && strncmp(a->base[i], "-expect-", 8) != 0) {
      /* The retry after rejected early data is the same connection: only what
       * is checked of it can differ, never how it is configured. */
      return unimplemented(it->name, "a retry-scoped flag that changes the configuration: the retry is the same connection");
    }
    r = it->def->apply(c, a->base[i], it->value);
    if (r == BAD_VALUE) {
      if (g_bad_why == NULL) {
        say("gtls: internal: %s was refused without a reason\n", it->name);
        return 1;
      }
      return unimplemented(it->name, g_bad_why);
    }
    if (r != 0) {
      say("gtls: bad value for %s\n", it->name);
      return 1;
    }
  }
  if (c->max_version != 0 && c->max_version < 0x0303) {
    return unimplemented("-max-version", "TLS below 1.2 is not built");
  }
  if (c->expect_early_reason != NULL && !early_reason_known(c->server, c->expect_early_reason)) {
    return unimplemented("-expect-early-data-reason", "a reason for refusing early data that the API does not report");
  }
  if (!c->server && c->no_ticket) {
    return unimplemented("-no-ticket", "a client always asks for a ticket");
  }
  if (c->server && c->verify_count != 0) {
    return unimplemented("-verify-prefs", WHY_ONE_SIG_LIST);
  }
  if (!c->server && c->signing_count != 0) {
    return unimplemented("-signing-prefs", WHY_ONE_SIG_LIST);
  }
  if (c->server && (c->expect_ca_list != NULL || c->expect_cert_types != NULL || c->old_cert_cb)) {
    return unimplemented(c->expect_ca_list != NULL ? "-expect-client-ca-list"
            : c->expect_cert_types != NULL ? "-expect-certificate-types" : "-use-old-client-cert-callback",
        WHY_OTHER_ROLE);
  }
  if (!c->server && (c->require_any || c->use_ca_list != NULL)) {
    return unimplemented(c->require_any ? "-require-any-client-certificate" : "-use-client-ca-list",
        WHY_OTHER_ROLE);
  }
  /* A client's OCSP callbacks: one that judges the staple, one that fails over it, and the server's
   * two given to a client. (A server's -use-ocsp-callback and -set-ocsp-in-callback need nothing: its
   * status store already staples what it holds, which is what that callback does.) */
  if (!c->server && c->ocsp_cb) {
    return unimplemented("-use-ocsp-callback", WHY_OCSP_CLIENT_CB);
  }
  if (!c->server && c->ocsp_cb_fail) {
    return unimplemented("-fail-ocsp-callback", WHY_OCSP_CLIENT_FAIL);
  }
  if (!c->server && (c->ocsp_cb_decline || c->ocsp_cb_set)) {
    return unimplemented(c->ocsp_cb_decline ? "-decline-ocsp-callback" : "-set-ocsp-in-callback",
        WHY_OCSP_SERVER_CB_ON_CLIENT);
  }
  if (c->server && c->ocsp_cb_fail) {
    return unimplemented("-fail-ocsp-callback", WHY_OCSP_SERVER_FAIL);
  }
  for (size_t k = 0; k < c->cred_count; k++) {
    if (c->creds[k].cert == NULL || c->creds[k].key == NULL) {
      return unimplemented("-new-x509-credential", "a credential without both a chain and a key");
    }
  }
  return 0;
}

static unsigned versions_of(const Conf * c) {
  unsigned v = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;

  if (c->max_version != 0 && c->max_version < 0x0304) {
    v &= ~GTLS_VERSION_TLS13;
  }
  if (c->max_version != 0 && c->max_version < 0x0303) {
    v &= ~GTLS_VERSION_TLS12;
  }
  if (c->min_version > 0x0303) {
    v &= ~GTLS_VERSION_TLS12;
  }
  if (c->no13) {
    v &= ~GTLS_VERSION_TLS13;
  }
  if (c->no12) {
    v &= ~GTLS_VERSION_TLS12;
  }
  return v;
}

/**
 * What the flags ask for that no context can be made with, found before any
 * connection: the test is then unimplemented, blaming the flag that asks.
 * (What gtls_context_new itself refuses is found by making the context, up
 * front too; see main.)
 */
static int validate_conf(const Conf * c) {
  if (versions_of(c) == 0) {
    if (c->min_version != 0 && c->max_version != 0 && c->min_version > c->max_version) {
      return unimplemented("-min-version", "a minimum version above the maximum leaves no version");
    }
    return unimplemented(c->no13 ? "-no-tls13" : "-no-tls12", "no version this library has is left enabled");
  }
  if (c->suite12_count != 0 && !(versions_of(c) & GTLS_VERSION_TLS12)) {
    return unimplemented("-cipher", "TLS 1.2 suites for a context without TLS 1.2");
  }
  if (!c->server && (c->trust == NULL || *c->trust == 0)) {
    return unimplemented("-trust-cert", "a client needs an anchor: there is no mode that skips the chain check");
  }
  return 0;
}

/* ------------------------------------------------------------------ material */

static int read_file(const char * path, unsigned char ** data, size_t * len) {
  FILE * f = fopen(path, "rb");
  unsigned char * buf = NULL;
  size_t cap = 0;
  size_t n = 0;

  if (f == NULL) {
    return -1;
  }
  for (;;) {
    size_t got;

    if (n == cap) {
      unsigned char * bigger = realloc(buf, cap == 0 ? 8192 : cap * 2);

      if (bigger == NULL) {
        free(buf);
        fclose(f);
        return -1;
      }
      buf = bigger;
      cap = cap == 0 ? 8192 : cap * 2;
    }
    got = fread(buf + n, 1, cap - n, f);
    if (got == 0) {
      break;
    }
    n += got;
  }
  fclose(f);
  *data = buf;
  *len = n;
  return 0;
}

#define MAX_CHAIN 8

/** One loaded identity: its chain in DER and its key. */
typedef struct Loaded {
  unsigned char * der[MAX_CHAIN];
  size_t lens[MAX_CHAIN];
  const void * chain[MAX_CHAIN];
  size_t count;
  GCERT_Key * key;
} Loaded;

static void free_loaded(Loaded * l) {
  for (size_t i = 0; i < l->count; i++) {
    free(l->der[i]);
  }
  gcert_key_free(l->key);
  memset(l, 0, sizeof *l);
}

/** Every CERTIFICATE block of a PEM file, in order. */
static int load_chain(const char * path, Loaded * l) {
  unsigned char * text = NULL;
  size_t len = 0;
  size_t pos = 0;

  if (read_file(path, &text, &len) != 0) {
    say("gtls: %s: %s\n", path, strerror(errno));
    return -1;
  }
  for (;;) {
    unsigned char buf[16384];
    size_t got = 0;
    char label[GCERT_PEM_LABEL_MAX + 1u];
    GCERT_Result r;

    r = gcert_pem_next(text, len, &pos, buf, sizeof buf, &got, label, sizeof label);

    if (r == GCERT_ERR_FORMAT) {
      break;
    }
    if (r != GCERT_OK) {
      say("gtls: %s: gcert_pem_next: %s\n", path, gcert_result_string(r));
      free(text);
      return -1;
    }
    if (!word_is(label, "CERTIFICATE")) {
      continue;
    }
    if (l->count >= MAX_CHAIN || (l->der[l->count] = malloc(got)) == NULL) {
      free(text);
      return -1;
    }
    memcpy(l->der[l->count], buf, got);
    l->lens[l->count] = got;
    l->chain[l->count] = l->der[l->count];
    l->count++;
  }
  if (l->count == 0) {
    say("gtls: %s: no certificate in %zu bytes\n", path, len);
  }
  free(text);
  return l->count == 0 ? -1 : 0;
}

static int load_cred(const Cred * cred, Loaded * l) {
  unsigned char * text = NULL;
  size_t len = 0;
  GCERT_Result r;

  if (load_chain(cred->cert, l) != 0) {
    say("gtls: could not read the chain %s\n", cred->cert);
    return -1;
  }
  if (read_file(cred->key, &text, &len) != 0) {
    say("gtls: could not read the key %s\n", cred->key);
    return -1;
  }
  r = gcert_key_from_pem(NULL, text, len, NULL, 0, NULL, &l->key);
  memset(text, 0, len);
  free(text);
  if (r != GCERT_OK) {
    say("gtls: the key %s is refused by gcert_key_from_pem (%s)\n", cred->key, gcert_result_string(r));
    return -1;
  }
  return 0;
}

/* ---------------------------------------------------------------- the context */

static GTLS_TicketKey g_ticket_key;

static int accept_early(void * user, const unsigned char id[32], int64_t issued, uint32_t age_ms) {
  (void)user;
  (void)id;
  (void)issued;
  (void)age_ms;
  return 1;
}

/** What a client was asked for: the CertificateRequest its selection callback was shown. */
typedef struct SeenRequest {
  int seen;
  unsigned char authorities[65535]; /* as much as either version's list can carry */
  size_t authorities_len;
  unsigned char types[255];         /* as many as a TLS 1.2 request can carry */
  size_t type_count;
  int too_long;                     /* a list did not fit: no expectation can be met */
} SeenRequest;

typedef struct Ctx {
  GTLS_Context * context;
  GCERT_TrustStore * trust;
  GTLS_StatusStore * status;  /* the credentials' OCSP responses (-ocsp-response), or NULL */
  Loaded ids[MAX_CREDS + 1];
  size_t id_count;
  int legacy_index;           /* where the -cert-file credential is among the identities, or -1 */
  const char * alpn[MAX_LIST];
  unsigned char * ca_names[MAX_LIST]; /* a server's -use-client-ca-list, DER */
  const void * ca_views[MAX_LIST];  /* the same, as the config takes them */
  size_t ca_name_lens[MAX_LIST];
  size_t ca_name_count;
  SeenRequest seen;
} Ctx;

static void free_ctx(Ctx * x) {
  gtls_context_free(x->context);
  gcert_trust_free(x->trust);
  gtls_status_store_free(x->status);
  for (size_t i = 0; i < x->id_count; i++) {
    free_loaded(&x->ids[i]);
  }
  for (size_t i = 0; i < x->ca_name_count; i++) {
    free(x->ca_names[i]);
  }
  memset(x, 0, sizeof *x);
}

static int hex_value(int ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return ch - 'a' + 10;
  }
  if (ch >= 'A' && ch <= 'F') {
    return ch - 'A' + 10;
  }
  return -1;
}

/**
 * The runner's list of DER values (`-use-client-ca-list`,
 * `-expect-client-ca-list`): hex, separated by commas; `<NULL>` and
 * `<EMPTY>` are no names at all. Each name is passed to @p put. Returns 0,
 * or -1 for a value that is not such a list.
 */
static int der_list(const char * v, int (*put)(void * user, const unsigned char * der, size_t len), void * user) {
  unsigned char buf[4096];

  if (word_is(v, "<NULL>") || word_is(v, "<EMPTY>")) {
    return 0;
  }
  while (*v != 0) {
    size_t n = 0;

    while (*v != 0 && *v != ',') {
      int hi = hex_value((unsigned char)v[0]);
      int lo = v[1] != 0 ? hex_value((unsigned char)v[1]) : -1;

      if (hi < 0 || lo < 0 || n >= sizeof buf) {
        return -1;
      }
      buf[n++] = (unsigned char)(hi * 16 + lo);
      v += 2;
    }
    if (n == 0 || put(user, buf, n) != 0) {
      return -1;
    }
    if (*v == ',') {
      v++;
    }
  }
  return 0;
}

static int put_ca_name(void * user, const unsigned char * der, size_t len) {
  Ctx * x = user;

  if (x->ca_name_count >= MAX_LIST || (x->ca_names[x->ca_name_count] = malloc(len)) == NULL) {
    return -1;
  }
  memcpy(x->ca_names[x->ca_name_count], der, len);
  x->ca_name_lens[x->ca_name_count] = len;
  x->ca_name_count++;
  return 0;
}

typedef struct WireList {
  unsigned char data[16384];
  size_t len;
} WireList;

/** A name as certificate_authorities carries it: a 2-byte length, then the DER. */
static int put_wire_name(void * user, const unsigned char * der, size_t len) {
  WireList * w = user;

  if (len > 0xffffu || w->len + 2u + len > sizeof w->data) {
    return -1;
  }
  w->data[w->len++] = (unsigned char)(len >> 8);
  w->data[w->len++] = (unsigned char)len;
  memcpy(w->data + w->len, der, len);
  w->len += len;
  return 0;
}

/** Standard base64 with padding (the runner's base64FlagValue). Returns the length, or -1. */
static long base64_decode(const char * in, unsigned char * out, size_t cap) {
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  unsigned long acc = 0;
  int bits = 0;
  size_t n = 0;

  for (; *in != 0 && *in != '='; in++) {
    const char * at = strchr(alphabet, *in);

    if (at == NULL) {
      return -1;
    }
    acc = (acc << 6) | (unsigned long)(at - alphabet);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (n >= cap) {
        return -1;
      }
      out[n++] = (unsigned char)(acc >> bits);
    }
  }
  return (long)n;
}

/**
 * A client's identity choice, installed only to see the CertificateRequest
 * (-expect-client-ca-list, -expect-certificate-types) or because BoringSSL's
 * test asks for its older certificate callback (-use-old-client-cert-callback,
 * which in this API is the same selection): it records the request and
 * sends what the library would.
 */
static int see_request(void * user, const GTLS_Conn * conn, const GTLS_CertRequestInfo * request, size_t * choice) {
  SeenRequest * seen = user;

  (void)conn;
  seen->seen = 1;
  seen->too_long = 0;
  seen->authorities_len = 0;
  if (request->authorities != NULL) {
    if (request->authorities_len <= sizeof seen->authorities) {
      memcpy(seen->authorities, request->authorities, request->authorities_len);
      seen->authorities_len = request->authorities_len;
    } else {
      seen->too_long = 1;
    }
  }
  seen->type_count = 0;
  if (request->certificate_types != NULL) {
    if (request->certificate_type_count <= sizeof seen->types) {
      memcpy(seen->types, request->certificate_types, request->certificate_type_count);
      seen->type_count = request->certificate_type_count;
    } else {
      seen->too_long = 1;
    }
  }
  if (request->suggested == GTLS_NO_IDENTITY) {
    return 0;
  }
  *choice = request->suggested;
  return 1;
}

/** Load the -cert-file credential and each -new-x509-credential, as identities. Returns 0, or 1. */
static int load_identities(const Conf * c, Ctx * x, GTLS_Identity * identity) {
  size_t k = 0;

  for (size_t i = 0; i < c->cred_count; i++, k++) {
    if (load_cred(&c->creds[i], &x->ids[k]) != 0) {
      x->id_count = k + 1;
      say("gtls: could not load the credential %s\n", c->creds[i].cert);
      return 1;
    }
  }
  if (c->legacy.cert != NULL && c->legacy.key != NULL) {
    if (load_cred(&c->legacy, &x->ids[k]) != 0) {
      x->id_count = k + 1;
      say("gtls: could not load %s\n", c->legacy.cert);
      return 1;
    }
    x->legacy_index = (int)k;
    k++;
  }
  x->id_count = k;
  for (size_t i = 0; i < k; i++) {
    memset(&identity[i], 0, sizeof identity[i]);
    identity[i].chain = x->ids[i].chain;
    identity[i].chain_lens = x->ids[i].lens;
    identity[i].chain_count = x->ids[i].count;
    identity[i].key = x->ids[i].key;
  }
  return 0;
}

/**
 * Each credential's `-ocsp-response` into a status store, for its leaf, checked against the next
 * certificate of its chain: the store refuses what it cannot check, and so the test is then
 * unimplemented. A server whose installed OCSP callback declines staples nothing: no store.
 * Returns 0, or the status to exit with.
 */
static int load_staples(const Conf * c, Ctx * x, int64_t now) {
  GTLS_Limits limits;
  unsigned char * der;

  if (c->server && c->ocsp_cb && c->ocsp_cb_decline) {
    return 0;
  }
  for (size_t i = 0; i <= c->cred_count; i++) {
    const Cred * cred = i < c->cred_count ? &c->creds[i] : &c->legacy;
    int at = i < c->cred_count ? (int)i : x->legacy_index;
    const Loaded * l;
    long len;

    if (cred->ocsp == NULL) {
      continue;
    }
    if (at < 0) {
      return unimplemented("-ocsp-response", WHY_OCSP_LEGACY);
    }
    l = &x->ids[at];
    /* The store takes a response of up to the default limit (it is made with no policy). */
    gtls_limits_default(&limits);
    if (strlen(cred->ocsp) / 4u * 3u > (size_t)limits.max_status_response_bytes + 2u) {
      return unimplemented("-ocsp-response", WHY_OCSP_TOO_LONG);
    }
    der = malloc((size_t)limits.max_status_response_bytes + 3u);
    if (der == NULL) {
      say("gtls: out of memory\n");
      return 1;
    }
    len = base64_decode(cred->ocsp, der, (size_t)limits.max_status_response_bytes + 3u);
    if (len <= 0 || l->count < 2) {
      free(der);
      return unimplemented("-ocsp-response", WHY_OCSP_RESPONSE);
    }
    if (x->status == NULL && gtls_status_store_new(NULL, &x->status) != GTLS_OK) {
      free(der);
      say("gtls: could not make the status store\n");
      return 1;
    }
    if (gtls_status_store_set(x->status, l->der[0], l->lens[0], l->der[1], l->lens[1], der, (size_t)len, NULL, now,
            NULL) != GTLS_OK) {
      free(der);
      return unimplemented("-ocsp-response", WHY_OCSP_RESPONSE);
    }
    free(der);
  }
  return 0;
}

/** Make the context of one connection. Returns 0, or the status to exit with. */
static int make_ctx(const Conf * c, int64_t now, Ctx * x) {
  GTLS_ContextConfig config;
  GTLS_Identity identity[MAX_CREDS + 1];
  GTLS_Result r;

  memset(x, 0, sizeof *x);
  x->legacy_index = -1;
  {
    int invalid = validate_conf(c);

    if (invalid != 0) {
      return invalid;
    }
  }
  gtls_context_config_default(&config);
  config.role = c->server ? GTLS_ROLE_SERVER : GTLS_ROLE_CLIENT;
  config.versions = versions_of(c);
  if (c->group_count != 0) {
    config.groups = c->groups;
    config.group_count = c->group_count;
  }
  if (c->suite12_count != 0) {
    config.tls12_suites = c->suites12;
    config.tls12_suite_count = c->suite12_count;
  }
  if (load_identities(c, x, identity) != 0) {
    return 1;
  }
  {
    int staples = load_staples(c, x, now);

    if (staples != 0) {
      return staples;
    }
  }
  config.status_store = x->status;
  if (c->server) {
    if (x->id_count == 0) {
      say("gtls: a server with no credential\n");
      return 1;
    }
    config.identities = identity;
    config.identity_count = x->id_count;
    if (c->verify_peer || c->require_any) {
      /* -verify-peer asks for a certificate and goes on without one;
       * -require-any-client-certificate refuses a client with none. The
       * chain is checked against -trust-cert, which the runner gives
       * whenever its client holds a credential: the root that issued it.
       * With none, the store is empty, and a client that sends a chain is
       * refused (BoringSSL's test shim takes any chain there). */
      if (gcert_trust_new(NULL, NULL, &x->trust) != GCERT_OK ||
          (c->trust != NULL && *c->trust != 0 && gcert_trust_add_file(x->trust, c->trust, NULL, NULL) != GCERT_OK)) {
        say("gtls: could not load the trust anchor %s\n", c->trust != NULL ? c->trust : "(none)");
        return 1;
      }
      config.trust = x->trust;
      config.client_auth = c->require_any ? GTLS_CLIENT_AUTH_REQUIRE : GTLS_CLIENT_AUTH_REQUEST;
      /* BoringSSL names no CAs unless told to (-use-client-ca-list); `<NULL>`
       * and `<EMPTY>` are that list empty. */
      config.ca_hints = GTLS_CA_HINTS_NONE;
      if (c->use_ca_list != NULL) {
        if (der_list(c->use_ca_list, put_ca_name, x) != 0) {
          return unimplemented("-use-client-ca-list", "a CA list that is not hex DER names separated by commas");
        }
        if (x->ca_name_count != 0) {
          config.ca_hints = GTLS_CA_HINTS_LIST;
          for (size_t i = 0; i < x->ca_name_count; i++) {
            x->ca_views[i] = x->ca_names[i];
          }
          config.ca_hint_names = x->ca_views;
          config.ca_hint_name_lens = x->ca_name_lens;
          config.ca_hint_count = x->ca_name_count;
        }
      }
    }
    if (c->signing_count != 0) {
      config.sig_algs = c->signing;
      config.sig_alg_count = c->signing_count;
    }
    if (c->select_alpn != NULL && !c->decline_alpn) {
      x->alpn[0] = c->select_alpn;
      config.alpn = x->alpn;
      config.alpn_count = 1;
    }
    if (c->no_ticket) {
      config.ticket_count = 0;
    } else {
      g_ticket_key.not_before = now - 3600;
      g_ticket_key.not_after = now + 7 * 86400;
      config.ticket_keys = &g_ticket_key;
      config.ticket_key_count = 1;
    }
    if (c->enable_early) {
      config.max_early_data = EARLY_DATA_MAX;
      config.anti_replay = accept_early;
    }
  } else {
    if (gcert_trust_new(NULL, NULL, &x->trust) != GCERT_OK ||
        gcert_trust_add_file(x->trust, c->trust, NULL, NULL) != GCERT_OK) {
      say("gtls: could not load the trust anchor %s\n", c->trust);
      return 1;
    }
    config.trust = x->trust;
    if (x->id_count != 0) {
      config.identities = identity;
      config.identity_count = x->id_count;
    }
    if (c->expect_ca_list != NULL || c->expect_cert_types != NULL || c->old_cert_cb) {
      if (x->id_count == 0) {
        return unimplemented(c->expect_ca_list != NULL ? "-expect-client-ca-list"
                : c->expect_cert_types != NULL ? "-expect-certificate-types" : "-use-old-client-cert-callback",
            WHY_NO_CALLBACK_WITHOUT_ID);
      }
      config.select_identity = see_request;
      config.select_identity_user = &x->seen;
    }
    /* The runner's server expects the client's dummy change_cipher_spec in every
     * TLS 1.3 handshake, which RFC 8446 appendix D.4 makes part of
     * compatibility mode: the client is in it. */
    config.middlebox_compat = 1;
    if (c->verify_count != 0) {
      config.sig_algs = c->verify;
      config.sig_alg_count = c->verify_count;
    }
    for (size_t i = 0; i < c->alpn_count; i++) {
      x->alpn[i] = c->alpn_names[i];
    }
    if (c->alpn_count != 0) {
      config.alpn = x->alpn;
      config.alpn_count = c->alpn_count;
    }
    if (c->enable_early) {
      config.max_early_data = EARLY_DATA_MAX;
    }
  }
  r = gtls_context_new(NULL, &config, &x->context);
  if (r == GTLS_ERR_INVALID || r == GTLS_ERR_UNSUPPORTED || r == GTLS_ERR_LIMIT) {
    /* A configuration the API refuses: the flags asked for something it cannot do. */
    say("gtls: gtls_context_new: %s\n", gtls_result_string(r));
    return unimplemented("(context)", "the configuration the flags ask for is one gtls_context_new refuses");
  }
  if (r != GTLS_OK) {
    say("gtls: gtls_context_new: %s\n", gtls_result_string(r));
    return 1;
  }
  return 0;
}

/* ------------------------------------------------------------------- the I/O */

typedef struct Io {
  int fd;
  GTLS_Conn * conn;
  int async;
  int64_t now;
  unsigned char in[65536];
  size_t in_len;
  int eof;                    /* the socket reported end of file */
  int eof_handled;
} Io;

static int dial(int ipv6, int port) {
  int fd;
  int one = 1;

  if (ipv6) {
    struct sockaddr_in6 a6;

    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((unsigned short)port);
    a6.sin6_addr = in6addr_loopback;
    fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a6, sizeof a6) != 0) {
      if (fd >= 0) {
        close(fd);
      }
      return -1;
    }
  } else {
    struct sockaddr_in a4;

    memset(&a4, 0, sizeof a4);
    a4.sin_family = AF_INET;
    a4.sin_port = htons((unsigned short)port);
    a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a4, sizeof a4) != 0) {
      if (fd >= 0) {
        close(fd);
      }
      return -1;
    }
  }
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  return fd;
}

static int send_all(int fd, const unsigned char * p, size_t n) {
  while (n > 0) {
    ssize_t sent = send(fd, p, n, MSG_NOSIGNAL);

    if (sent < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    p += sent;
    n -= (size_t)sent;
  }
  return 0;
}

static int io_feed(Io * io);
static int io_recv(Io * io);

/**
 * After a send has failed: the peer may have written something before it
 * went (an alert, most often, saying why), so take whatever is still to be
 * read and hand it to the library, until the stream ends, the library fails
 * or takes no more.
 */
static void io_drain(Io * io) {
  for (;;) {
    int fed = io_feed(io);

    if (fed < 0 || gtls_conn_is_failed(io->conn)) {
      return;
    }
    if (fed > 0) {
      continue;
    }
    if (io->eof || io->in_len == sizeof io->in || io_recv(io) != 0) {
      return;
    }
  }
}

/**
 * Say why a send failed: the library's own failure when what the peer sent
 * before it went made the library fail (the alert it received is named),
 * else that the peer went @p when.
 */
static void say_send_failed(Io * io, const char * when) {
  if (gtls_conn_is_failed(io->conn)) {
    report("the connection failed", io->conn, GTLS_ERR_FAILED);
  } else {
    say("gtls: the peer closed %s\n", when);
  }
}

/**
 * Send what the connection has queued; under -async a byte at a time. When
 * the peer has gone, what it sent first is still fed to the library
 * (io_drain), so that the caller can report it.
 */
static int io_flush(Io * io) {
  for (;;) {
    const unsigned char * p = NULL;
    size_t n = 0;

    if (gtls_conn_stream_output(io->conn, &p, &n) != GTLS_OK) {
      return -1;
    }
    if (n == 0) {
      return 0;
    }
    if (io->async) {
      n = 1;
    }
    if (send_all(io->fd, p, n) != 0) {
      /* The peer has gone: what is left cannot be sent. */
      (void)gtls_conn_stream_consume(io->conn, n);
      io_drain(io);
      return -1;
    }
    if (gtls_conn_stream_consume(io->conn, n) != GTLS_OK) {
      return -1;
    }
  }
}

/**
 * Hand the library what has arrived and is not yet taken. Returns 1 if it
 * took any, 0 if it took none (nothing there, or its buffer is full until the
 * application data is read), -1 on failure.
 */
static int io_feed(Io * io) {
  int took = 0;

  while (io->in_len > 0) {
    size_t used = 0;
    size_t offer = io->async ? 1u : io->in_len;
    GTLS_Result r = gtls_conn_stream_feed(io->conn, io->in, offer, io->now, &used);

    if (used > 0) {
      memmove(io->in, io->in + used, io->in_len - used);
      io->in_len -= used;
      took = 1;
    }
    if (r != GTLS_OK) {
      return -1;
    }
    if (used == 0) {
      break;
    }
  }
  return took;
}

/**
 * Wait for bytes from the socket. Returns 0, or -1 on a timeout or error. A
 * full buffer is an error, not an end of stream: the caller asks for more
 * only when the library took none of what is there, and a recv into no room
 * would return 0, which reads as the peer's end of file.
 */
static int io_recv(Io * io) {
  struct pollfd p;
  ssize_t n;

  if (io->eof) {
    return 0;
  }
  if (io->in_len == sizeof io->in) {
    say("gtls: the input buffer is full and the library takes none of it\n");
    return -1;
  }
  p.fd = io->fd;
  p.events = POLLIN;
  p.revents = 0;
  if (poll(&p, 1, IO_TIMEOUT_MS) <= 0) {
    say("gtls: timed out waiting for the peer\n");
    return -1;
  }
  n = recv(io->fd, io->in + io->in_len, sizeof io->in - io->in_len, 0);
  if (n < 0) {
    if (errno == EINTR) {
      return 0;
    }
    if (errno == ECONNRESET) {
      io->eof = 1;
      return 0;
    }
    say("gtls: recv: %s\n", strerror(errno));
    return -1;
  }
  if (n == 0) {
    io->eof = 1;
    return 0;
  }
  io->in_len += (size_t)n;
  return 0;
}

/** Write all of @p data as application data, draining the output as needed. */
static int io_write(Io * io, const unsigned char * data, size_t len) {
  while (len > 0) {
    size_t w = 0;
    GTLS_Result r = gtls_conn_write(io->conn, data, len, &w);

    if (r != GTLS_OK) {
      report("write failed", io->conn, r);
      (void)io_flush(io);
      return -1;
    }
    data += w;
    len -= w;
    if (io_flush(io) != 0) {
      say_send_failed(io, "while the shim was writing");
      return -1;
    }
  }
  return 0;
}

/* ------------------------------------------------------------ one connection */

typedef struct Run {
  const Args * args;
  GTLS_Session * session;     /* a client's: the latest one it was sent */
  int64_t start;              /* the clock of connection 0, in Unix seconds */
} Run;

static int peer_cert_matches(const GTLS_Conn * conn, const char * path) {
  Loaded l;
  const unsigned char * der = NULL;
  size_t len = 0;
  int same;

  memset(&l, 0, sizeof l);
  if (load_chain(path, &l) != 0) {
    return 0;
  }
  same = gtls_conn_peer_certificate(conn, &der, &len) == GTLS_OK && len == l.lens[0] &&
      memcmp(der, l.der[0], len) == 0;
  free_loaded(&l);
  return same;
}

/**
 * Close after a failure without a reset. The alert the library queued is
 * sent, the write side is shut, and what the peer still sends is read and
 * dropped until it closes or goes quiet: closing a socket with unread bytes
 * in it sends a reset, which can reach the peer while it is still writing
 * and before it has read the alert, so that it reports the reset and not
 * the alert.
 */
static void close_after_failure(Io * io) {
  unsigned char sink[4096];
  struct pollfd p;

  (void)io_flush(io);
  (void)shutdown(io->fd, SHUT_WR);
  p.fd = io->fd;
  p.events = POLLIN;
  for (;;) {
    p.revents = 0;
    if (poll(&p, 1, LINGER_QUIET_MS) <= 0 || recv(io->fd, sink, sizeof sink, 0) <= 0) {
      return;
    }
  }
}

/** The checks a test asks for once the handshake is done. Returns 0, or 1 having said why. */
static int check_connection(const Conf * c, const Ctx * x, GTLS_Conn * conn, int n, int early_offered,
    int session_offered) {
  GTLS_EarlyStatus early = GTLS_EARLY_NONE;

  (void)gtls_conn_early_status(conn, &early);
  if (c->expect_version != 0 && gtls_conn_version(conn) != c->expect_version) {
    say("gtls: check failed: version %04x, expected %04x\n", gtls_conn_version(conn), c->expect_version);
    return 1;
  }
  if (c->expect_cipher != 0 && gtls_conn_suite(conn) != c->expect_cipher) {
    say("gtls: check failed: suite %04x, expected %04x\n", gtls_conn_suite(conn), c->expect_cipher);
    return 1;
  }
  if (c->expect_curve != 0 && (int)gtls_conn_group(conn) != c->expect_curve) {
    say("gtls: check failed: group %04x, expected %04x\n", (unsigned)gtls_conn_group(conn), c->expect_curve);
    return 1;
  }
  if (c->expect_alpn != NULL || c->expect_no_alpn) {
    const unsigned char * p = NULL;
    size_t len = 0;
    const char * want = c->expect_alpn != NULL ? c->expect_alpn : "";

    (void)gtls_conn_alpn(conn, &p, &len);
    if (len != strlen(want) || (len != 0 && memcmp(p, want, len) != 0)) {
      say("gtls: check failed: ALPN protocol '%.*s', expected '%s'\n", (int)len, p != NULL ? (const char *)p : "",
          want);
      return 1;
    }
  }
  if (c->expect_server_name != NULL || c->expect_no_server_name) {
    const unsigned char * p = NULL;
    size_t len = 0;
    const char * want = c->expect_server_name != NULL ? c->expect_server_name : "";

    (void)gtls_conn_server_name(conn, &p, &len);
    if (len != strlen(want) || (len != 0 && memcmp(p, want, len) != 0)) {
      say("gtls: check failed: server name '%.*s', expected '%s'\n", (int)len, p != NULL ? (const char *)p : "",
          want);
      return 1;
    }
  }
  if (n > 0 && !c->expect_session_miss && !gtls_conn_resumed(conn)) {
    say("gtls: check failed: the session was not resumed\n");
    return 1;
  }
  if ((n == 0 || c->expect_session_miss) && gtls_conn_resumed(conn)) {
    say("gtls: check failed: the session was resumed\n");
    return 1;
  }
  if (c->expect_hrr && !gtls_conn_retried(conn)) {
    say("gtls: check failed: no HelloRetryRequest\n");
    return 1;
  }
  if (c->expect_no_hrr && gtls_conn_retried(conn)) {
    say("gtls: check failed: a HelloRetryRequest\n");
    return 1;
  }
  if (c->expect_accept_early && early != GTLS_EARLY_ACCEPTED) {
    say("gtls: check failed: early data was not accepted\n");
    return 1;
  }
  if (c->expect_reject_early && early != GTLS_EARLY_REJECTED) {
    say("gtls: check failed: early data was not rejected\n");
    return 1;
  }
  if (c->expect_no_offer_early && early_offered) {
    say("gtls: check failed: early data was offered\n");
    return 1;
  }
  if (c->expect_early_reason != NULL) {
    const char * got = early_reason(c, conn, early, session_offered);

    if (got == NULL || !word_is(got, c->expect_early_reason)) {
      say("gtls: check failed: early data reason %s, expected %s\n", got != NULL ? got : "(not reported)",
          c->expect_early_reason);
      return 1;
    }
  }
  if (c->expect_cred_set) {
    size_t index = 0;
    int want = c->expect_cred == -1 ? x->legacy_index : c->expect_cred;

    if (c->server) {
      if (gtls_conn_identity(conn, &index) != GTLS_OK || (int)index != want) {
        say("gtls: check failed: credential %zu, expected %d\n", index, want);
        return 1;
      }
    } else {
      /* A client's credential is the identity it answered a request with;
       * -1 with no -cert-file is none at all. */
      GTLS_ClientAuthStatus status = GTLS_CLIENT_AUTH_NOT_REQUESTED;

      index = GTLS_NO_IDENTITY;
      (void)gtls_conn_client_auth(conn, &status, &index);
      if (want < 0 ? index != GTLS_NO_IDENTITY : index != (size_t)want) {
        say("gtls: check failed: client credential %d, expected %d\n",
            index == GTLS_NO_IDENTITY ? -1 : (int)index, want);
        return 1;
      }
    }
  }
  if (c->expect_ca_list != NULL) {
    WireList want;

    want.len = 0;
    if (der_list(c->expect_ca_list, put_wire_name, &want) != 0) {
      say("gtls: bad -expect-client-ca-list\n");
      return 1;
    }
    if (!x->seen.seen || x->seen.too_long) {
      say("gtls: check failed: %s\n", x->seen.seen ? "the request's lists did not fit the shim's record of them"
                                                     : "no CertificateRequest was seen");
      return 1;
    }
    if (x->seen.authorities_len != want.len ||
        (want.len != 0 && memcmp(x->seen.authorities, want.data, want.len) != 0)) {
      say("gtls: check failed: the request named other CAs (%zu bytes, expected %zu)\n", x->seen.authorities_len,
          want.len);
      return 1;
    }
  }
  if (c->expect_cert_types != NULL) {
    unsigned char want[255];
    long n = base64_decode(c->expect_cert_types, want, sizeof want);

    if (n < 0) {
      say("gtls: bad -expect-certificate-types\n");
      return 1;
    }
    if (!x->seen.seen || x->seen.too_long) {
      say("gtls: check failed: %s\n", x->seen.seen ? "the request's lists did not fit the shim's record of them"
                                                     : "no CertificateRequest was seen");
      return 1;
    }
    if (x->seen.type_count != (size_t)n || (n != 0 && memcmp(x->seen.types, want, (size_t)n) != 0)) {
      say("gtls: check failed: the request's certificate_types differ\n");
      return 1;
    }
  }
  if (c->expect_ocsp != NULL && !gtls_conn_resumed(conn)) {
    /* The API says whether the peer stapled a response for its leaf, and what the check made of it,
     * not its bytes; a resumed connection is sent no Certificate, so nothing is stapled to it, but
     * any full handshake is (a resumption the server declined among them). Every pinned test that
     * passes this flag fails before it gets here today: the runner's response is not an OCSP
     * response, which the client refuses. */
    GTLS_RevocationReport rev;

    if (gtls_conn_revocation(conn, &rev) != GTLS_OK || rev.count == 0 || !rev.outcome[0].stapled) {
      say("gtls: check failed: the peer stapled no OCSP response\n");
      return 1;
    }
  }
  if (c->expect_peer_cert_file != NULL && !peer_cert_matches(conn, c->expect_peer_cert_file)) {
    say("gtls: check failed: the peer's certificate is not %s\n", c->expect_peer_cert_file);
    return 1;
  }
  if (c->expect_no_peer_cert) {
    const unsigned char * der = NULL;
    size_t len = 0;

    /* Asked of the connection either way: a resumed one has no certificate,
     * a server that asks for none has none, a full client handshake has one. */
    if (gtls_conn_peer_certificate(conn, &der, &len) != GTLS_OK || len != 0) {
      say("gtls: check failed: the peer sent a certificate\n");
      return 1;
    }
  }
  if (c->expect_ems && !gtls_conn_extended_master_secret(conn)) {
    say("gtls: check failed: no extended master secret\n");
    return 1;
  }
  return 0;
}

/** Read until the peer's close_notify or the end of the stream. Returns 0 on a close_notify. */
static int wait_for_close(Io * io) {
  for (;;) {
    unsigned char sink[4096];
    size_t k = 0;

    if (gtls_conn_peer_closed(io->conn)) {
      return 0;
    }
    if (io_feed(io) < 0) {
      (void)io_flush(io);
      return -1;
    }
    while (gtls_conn_read(io->conn, sink, sizeof sink, &k) == GTLS_OK && k != 0) {
    }
    if (gtls_conn_peer_closed(io->conn)) {
      return 0;
    }
    if (io->eof && io->in_len == 0) {
      return -2;
    }
    if (io_recv(io) != 0) {
      return -1;
    }
  }
}

static int run_connection(Run * run, int n) {
  const Args * a = run->args;
  Conf c;
  Conf retry;
  Ctx x;
  Io io;
  int status;
  int early_offered = 0;
  size_t early_written = 0;   /* of SHIM_INITIAL_WRITE, taken as early data */
  int session_offered = 0;    /* a client: gtls_conn_set_session took the session */
  unsigned char early_got[EARLY_DATA_MAX];
  size_t early_len = 0;
  /* Connection n runs at the first connection's clock plus n resumption
   * delays, not at the wall clock plus them: the runner asks for a session to
   * be offered 19 s into a 20 s lifetime, and the wall clock moves on between
   * connections, by a second or more on a loaded host, which put the offer
   * past the lifetime. */
  int64_t now = run->start;
  unsigned char id[8];

  if ((status = build_conf(a, n, 0, &c)) != 0 || (status = build_conf(a, n, 1, &retry)) != 0) {
    return status;
  }
  now += (int64_t)n * c.resumption_delay;
  if ((status = make_ctx(&c, now, &x)) != 0) {
    free_ctx(&x);
    return status;
  }
  memset(&io, 0, sizeof io);
  io.async = c.async;
  io.now = now;
  io.fd = dial(a->ipv6, a->port);
  if (io.fd < 0) {
    say("gtls: could not connect to the runner: %s\n", strerror(errno));
    free_ctx(&x);
    return 1;
  }
  for (int i = 0; i < 8; i++) {
    id[i] = (unsigned char)(a->shim_id >> (8 * i));
  }
  status = 1;
  if (send_all(io.fd, id, sizeof id) != 0) {
    say("gtls: could not send the shim id\n");
    goto done;
  }
  if (c.server) {
    if (gtls_conn_new_server(x.context, &io.conn) != GTLS_OK) {
      say("gtls: gtls_conn_new_server failed\n");
      goto done;
    }
  } else {
    const char * host = c.host != NULL ? c.host : "test";
    GTLS_Result r = gtls_conn_new(x.context, host, strlen(host), &io.conn);

    if (r != GTLS_OK) {
      say("gtls: gtls_conn_new refuses the host name '%s' (%s)\n", host, gtls_result_string(r));
      status = unimplemented("-host-name", "a host name gtls_conn_new refuses (an IP address or a malformed name)");
      goto done;
    }
    if (n > 0 && run->session != NULL) {
      r = gtls_conn_set_session(io.conn, run->session, now);
      session_offered = r == GTLS_OK;
      if (r != GTLS_OK && !c.expect_session_miss) {
        report("the session could not be offered", io.conn, r);
        goto done;
      }
    }
  }
  {
    GTLS_Result r = gtls_conn_start(io.conn);

    if (r != GTLS_OK) {
      report("gtls_conn_start failed", io.conn, r);
      goto done;
    }
  }
  if (!c.server && n > 0 && c.enable_early && c.shim_writes_first) {
    /* As much of the first write as the library takes as early data; a
     * call may take less than offered when the output is full, so the
     * output is drained and the rest offered again. What it never took is
     * written after the handshake, and nothing twice. */
    while (early_written < strlen(SHIM_INITIAL_WRITE)) {
      size_t w = 0;
      GTLS_Result r = gtls_conn_write_early(io.conn, SHIM_INITIAL_WRITE + early_written,
          strlen(SHIM_INITIAL_WRITE) - early_written, &w);

      if (r != GTLS_OK) {
        break;
      }
      early_written += w;
      if (w == 0 && io_flush(&io) != 0) {
        say_send_failed(&io, "while the shim was writing early data");
        goto done;
      }
    }
    early_offered = early_written > 0;
  }

  /* The handshake. */
  while (!gtls_conn_is_connected(io.conn)) {
    int fed;

    if (io_flush(&io) != 0 && !gtls_conn_is_failed(io.conn)) {
      say_send_failed(&io, "during the handshake");
      goto done;
    }
    fed = io_feed(&io);
    if (c.server) {
      size_t k = 0;

      while (early_len < sizeof early_got &&
             gtls_conn_read_early(io.conn, early_got + early_len, sizeof early_got - early_len, &k) == GTLS_OK &&
             k != 0) {
        early_len += k;
      }
    }
    if (fed < 0 || gtls_conn_is_failed(io.conn)) {
      (void)io_flush(&io);
      report("handshake failed", io.conn, GTLS_ERR_FAILED);
      goto done;
    }
    if (gtls_conn_is_connected(io.conn)) {
      break;
    }
    if (fed > 0) {
      continue;
    }
    if (io.eof) {
      GTLS_Result r = gtls_conn_stream_eof(io.conn);

      report("the peer closed the connection during the handshake", io.conn, r);
      goto done;
    }
    if (io_recv(&io) != 0) {
      goto done;
    }
  }
  if (io_flush(&io) != 0) {
    say_send_failed(&io, "at the end of the handshake");
    goto done;
  }
  {
    GTLS_EarlyStatus early = GTLS_EARLY_NONE;

    (void)gtls_conn_early_status(io.conn, &early);
    if (check_connection(early == GTLS_EARLY_REJECTED && n > 0 ? &retry : &c, &x, io.conn, n, early_offered,
            session_offered) != 0) {
      goto done;
    }
  }

  /* Early data a server took is echoed, flipped, as soon as it can write. */
  if (early_len > 0) {
    for (size_t i = 0; i < early_len; i++) {
      early_got[i] ^= 0xffu;
    }
    if (io_write(&io, early_got, early_len) != 0) {
      goto done;
    }
  }
  if (c.key_update) {
    GTLS_Result r = gtls_conn_key_update(io.conn, 0);

    if (r != GTLS_OK) {
      report("key update refused", io.conn, r);
      goto done;
    }
  }
  if (c.shim_writes_first) {
    GTLS_EarlyStatus early = GTLS_EARLY_NONE;

    (void)gtls_conn_early_status(io.conn, &early);
    if (early_written > 0 && early != GTLS_EARLY_ACCEPTED) {
      /* Refused. The library hands back what it took (RFC 8446 section
       * 4.2.10), and it must be exactly what was written. It is not sent
       * again: in the runner's model a refused early write is abandoned,
       * and the connection goes on as the -on-retry- flags configure it,
       * with the runner writing first. */
      unsigned char back[EARLY_DATA_MAX];
      size_t total = 0;
      size_t k = 0;
      GTLS_Result r;

      while ((r = gtls_conn_early_resend(io.conn, back + total, sizeof back - total, &k)) == GTLS_OK && k > 0) {
        total += k;
      }
      if (r != GTLS_OK || total != early_written || memcmp(back, SHIM_INITIAL_WRITE, total) != 0) {
        report("the refused early data was not handed back as written", io.conn, r);
        goto done;
      }
    } else if (early_written < strlen(SHIM_INITIAL_WRITE) &&
               io_write(&io, (const unsigned char *)SHIM_INITIAL_WRITE + early_written,
                   strlen(SHIM_INITIAL_WRITE) - early_written) != 0) {
      /* What was not taken as early data (none of it, or the rest of a
       * partial early write) goes now, and nothing twice. */
      goto done;
    }
  }
  if (io_flush(&io) != 0) {
    say_send_failed(&io, "after the handshake");
    goto done;
  }

  if (c.shim_shuts_down) {
    GTLS_Result r = gtls_conn_close(io.conn);
    int w;

    if (r != GTLS_OK) {
      report("close failed", io.conn, r);
      goto done;
    }
    (void)io_flush(&io);
    if (!c.check_close_notify) {
      status = 0;
      goto done;
    }
    w = wait_for_close(&io);
    if (w == 0) {
      status = 0;
    } else if (w == -2) {
      say("gtls: the stream ended without the peer's close_notify (Unexpected SSL_shutdown result)\n");
    } else {
      report("the bidirectional shutdown failed", io.conn, GTLS_ERR_FAILED);
    }
    goto done;
  }

  /* The echo: every byte back, flipped, until the peer closes. */
  {
    int key_update_due = 1;

    for (;;) {
      unsigned char buf[16384];
      size_t cap = c.read_size > 0 && (size_t)c.read_size < sizeof buf ? (size_t)c.read_size : sizeof buf;
      size_t k = 0;
      GTLS_Result r = gtls_conn_read(io.conn, buf, cap, &k);
      int fed;

      if (r == GTLS_OK && k > 0) {
        for (size_t i = 0; i < k; i++) {
          buf[i] ^= 0xffu;
        }
        if (io_write(&io, buf, k) != 0) {
          goto done;
        }
        key_update_due = 1;
        continue;
      }
      if (r == GTLS_ERR_CLOSED) {
        /* The peer's close_notify: answer it, and the test is done. */
        (void)gtls_conn_close(io.conn);
        (void)io_flush(&io);
        status = 0;
        goto done;
      }
      if (r != GTLS_OK) {
        (void)io_flush(&io);
        report("read failed", io.conn, r);
        goto done;
      }
      fed = io_feed(&io);
      if (fed < 0) {
        (void)io_flush(&io);
        report("the connection failed", io.conn, GTLS_ERR_FAILED);
        goto done;
      }
      if (io_flush(&io) != 0 && !gtls_conn_peer_closed(io.conn)) {
        say_send_failed(&io, "while the shim was answering");
        goto done;
      }
      if (fed > 0) {
        continue;
      }
      if (io.eof) {
        GTLS_Result e = gtls_conn_stream_eof(io.conn);

        if (e == GTLS_OK) {
          status = 0;
        } else {
          report("the stream ended", io.conn, e);
        }
        goto done;
      }
      if (c.key_update_before_read && key_update_due) {
        GTLS_Result u = gtls_conn_key_update(io.conn, 0);

        if (u != GTLS_OK) {
          report("key update refused", io.conn, u);
          goto done;
        }
        if (io_flush(&io) != 0) {
          say_send_failed(&io, "before the key update");
          goto done;
        }
        key_update_due = 0;
      }
      if (io_recv(&io) != 0) {
        goto done;
      }
    }
  }

done:
  if (status == 0 && !c.server && io.conn != NULL) {
    size_t count = gtls_conn_session_count(io.conn);

    if (count > 0) {
      GTLS_Session * s = NULL;

      if (gtls_conn_session(io.conn, count - 1, &s) == GTLS_OK) {
        gtls_session_free(run->session);
        run->session = s;
      }
    }
    if (c.expect_ticket_supports_early) {
      GTLS_SessionInfo info;

      if (run->session == NULL || gtls_session_info(run->session, &info) != GTLS_OK || info.max_early_data == 0) {
        say("gtls: check failed: the ticket does not permit early data\n");
        status = 1;
      }
    }
  }
  if (io.fd >= 0 && status != 0 && io.conn != NULL) {
    close_after_failure(&io);
  }
  gtls_conn_free(io.conn);
  if (io.fd >= 0) {
    close(io.fd);
  }
  free_ctx(&x);
  return status;
}

int main(int argc, char ** argv) {
  Args * a;
  Run run;
  int status = 0;

  for (int i = 1; i < argc; i++) {
    if (word_is(argv[i], "-is-handshaker-supported")) {
      printf("No\n");
      return 0;
    }
    /* Read ahead of every other flag, so that a refusal of any of them
     * names the test. */
    if (word_is(argv[i], "-write-settings") && i + 1 < argc) {
      const char * slash = strrchr(argv[i + 1], '/');
      const char * name = slash != NULL ? slash + 1 : argv[i + 1];
      size_t len = strlen(name);

      if (len > 0 && name[len - 1] == '-') {
        len--;
      }
      if (len < sizeof g_test_name) {
        memcpy(g_test_name, name, len);
        g_test_name[len] = '\0';
      }
    }
  }
  a = calloc(1, sizeof *a);
  if (a == NULL) {
    return 1;
  }
  status = parse_args(argc, argv, a);
  if (status != 0) {
    free(a);
    return status;
  }
  /* Every connection's configuration is checked before the first is made, so
   * that a test the shim cannot do is unimplemented rather than half-run. */
  for (int n = 0; n <= a->resume_count; n++) {
    Conf c;
    Ctx x;

    if ((status = build_conf(a, n, 0, &c)) != 0 || (status = build_conf(a, n, 1, &c)) != 0) {
      free(a);
      return status;
    }
    /* The context too, so that one the API refuses for a later connection
     * is found before the first connection, not after it has run. */
    status = build_conf(a, n, 0, &c);
    if (status == 0) {
      status = validate_conf(&c);
    }
    if (status == 0) {
      status = make_ctx(&c, (int64_t)time(NULL), &x);
      free_ctx(&x);
    }
    if (status != 0) {
      free(a);
      return status;
    }
  }
  if (gsec_random_bytes(g_ticket_key.name, sizeof g_ticket_key.name, NULL) != GSEC_OK ||
      gsec_random_bytes(g_ticket_key.key, sizeof g_ticket_key.key, NULL) != GSEC_OK) {
    say("gtls: the generator failed\n");
    free(a);
    return 1;
  }
  run.args = a;
  run.session = NULL;
  run.start = (int64_t)time(NULL);
  for (int n = 0; n <= a->resume_count && status == 0; n++) {
    status = run_connection(&run, n);
  }
  gtls_session_free(run.session);
  memset(&g_ticket_key, 0, sizeof g_ticket_key);
  free(a);
  return status;
}
