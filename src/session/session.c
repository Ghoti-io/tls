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
 * @file session.c
 *
 * The session a client holds for a ticket: its allocation, wiping, copying
 * and serialisation, and the connection's calls that hand sessions out and
 * take one in.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/conn.h>
#include <ghoti.io/tls/session.h>

#include "../core/core_internal.h"
#include "../client/client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>

#include <stddef.h>
#include <string.h>

/* The blob's layout version. 1 was the layout before TLS 1.2 sessions, 2
 * the layout before a session recorded its client's identity, and 3 the
 * layout before it recorded the server's path (its notAfter and its
 * revocation); each is refused as GTLS_ERR_UNSUPPORTED, never read as this
 * one. */
#define SESSION_VERSION 4u

GTLS_Session * gtls_session_alloc(const GTLS_Allocator * allocator, size_t ticket_len) {
  GTLS_Session * s = gcu_allocator_calloc(allocator, 1, sizeof *s);

  if (s == NULL) {
    return NULL;
  }
  s->allocator = allocator;
  s->server_not_after = INT64_MAX; /* unknown until a handshake says */
  s->ticket = gcu_allocator_malloc(allocator, ticket_len == 0 ? 1u : ticket_len);
  if (s->ticket == NULL) {
    gcu_allocator_free(allocator, s);
    return NULL;
  }
  s->ticket_len = ticket_len;
  return s;
}

void gtls_session_free(GTLS_Session * s) {
  const GTLS_Allocator * allocator;
  unsigned char * ticket;

  if (s == NULL) {
    return;
  }
  allocator = s->allocator;
  ticket = s->ticket;
  if (ticket != NULL) {
    (void)gsec_wipe(ticket, s->ticket_len);
  }
  (void)gsec_wipe(s, sizeof *s);
  gcu_allocator_free(allocator, ticket);
  gcu_allocator_free(allocator, s);
}

GTLS_Session * gtls_session_copy(const GTLS_Allocator * allocator, const GTLS_Session * from) {
  GTLS_Session * s = gtls_session_alloc(allocator, from->ticket_len);

  if (s == NULL) {
    return NULL;
  }
  s->version = from->version;
  s->suite = from->suite;
  s->lifetime = from->lifetime;
  s->age_add = from->age_add;
  s->max_early_data = from->max_early_data;
  s->received = from->received;
  memcpy(s->host, from->host, from->host_len);
  s->host_len = from->host_len;
  memcpy(s->alpn, from->alpn, from->alpn_len);
  s->alpn_len = from->alpn_len;
  memcpy(s->psk, from->psk, from->psk_len);
  s->psk_len = from->psk_len;
  memcpy(s->master12, from->master12, sizeof s->master12);
  s->ems = from->ems;
  memcpy(s->sid, from->sid, from->sid_len);
  s->sid_len = from->sid_len;
  memcpy(s->ticket, from->ticket, from->ticket_len);
  s->client_auth = from->client_auth;
  memcpy(s->client_leaf, from->client_leaf, sizeof s->client_leaf);
  s->server_not_after = from->server_not_after;
  memcpy(s->rev_fp, from->rev_fp, sizeof s->rev_fp);
  s->rev = from->rev;
  s->rev_bound = from->rev_bound;
  s->rev_id_count = from->rev_id_count <= GTLS_REV_IDS_MAX ? from->rev_id_count : 0u;
  memcpy(s->rev_ids, from->rev_ids, s->rev_id_count * sizeof s->rev_ids[0]);
  return s;
}

GTLS_Result gtls_session_info(const GTLS_Session * s, GTLS_SessionInfo * info) {
  if (s == NULL || info == NULL) {
    return GTLS_ERR_INVALID;
  }
  info->version = s->version;
  info->suite = (uint16_t)s->suite;
  info->host = s->host;
  info->host_len = s->host_len;
  info->alpn = s->alpn_len != 0 ? s->alpn : NULL;
  info->alpn_len = s->alpn_len;
  info->received = s->received;
  info->lifetime = s->lifetime;
  /* Saturating: a session built by hand can hold any received time. */
  info->expires = s->received > INT64_MAX - (int64_t)s->lifetime
      ? INT64_MAX : s->received + (int64_t)s->lifetime;
  info->max_early_data = s->max_early_data;
  info->client_authenticated = s->client_auth;
  info->server_not_after = s->server_not_after;
  info->revocation_sealed = s->rev != 0;
  info->revocation_bound = s->rev ? s->rev_bound : INT64_MAX;
  return GTLS_OK;
}

/* ------------------------------------------------------------ serialising */

/* version 4: u8 version, u16 protocol version, u16 suite, u32 lifetime,
 * u32 age_add, u32 max_early_data, i64 received, u8 ems, u8 host_len, host,
 * u8 alpn_len, alpn, u8 secret_len, secret (the PSK of a 1.3 session, the
 * master secret of a 1.2 one), u8 sid_len, sid, u16 ticket_len, ticket, u8
 * client_auth (0 or 1), the 32-byte SHA-256 of the client's certificate (zero
 * without client_auth), i64 the server path's earliest notAfter, the 32-byte
 * revocation fingerprint, u8 rev (0 or 1), i64 the revocation bound, u8 the
 * number of identifiers (0 without rev, else 1 to GTLS_REV_IDS_MAX) and each
 * identifier's 105 octets (both zero without rev), then the SHA-256 of
 * everything before it. */
#define IDENTITY_LEN (1u + 32u)
#define REV_FIXED (8u + GTLS_TICKET_FP_LEN + 1u + 8u + 1u)
#define FIXED_PREFIX (1u + 2u + 2u + 4u + 4u + 4u + 8u + 1u)
#define AT_LIFETIME 5u
#define AT_AGE_ADD 9u
#define AT_EARLY 13u
#define AT_RECEIVED 17u
#define AT_EMS 25u

/** The secret a session holds and its length: the PSK under 1.3, the master secret under 1.2. */
static const unsigned char * secret_of(const GTLS_Session * s, size_t * len) {
  if (s->version == 0x0303u) {
    *len = sizeof s->master12;
    return s->master12;
  }
  *len = s->psk_len;
  return s->psk;
}

/** The identifiers a blob of @p s carries: none without a revocation. */
static size_t rev_count(const GTLS_Session * s) {
  return s->rev && s->rev_id_count <= GTLS_REV_IDS_MAX ? s->rev_id_count : 0u;
}

static size_t blob_len(const GTLS_Session * s) {
  size_t secret_len;

  (void)secret_of(s, &secret_len);
  return FIXED_PREFIX + 1u + s->host_len + 1u + s->alpn_len + 1u + secret_len +
      1u + s->sid_len + 2u + s->ticket_len + IDENTITY_LEN + REV_FIXED +
      rev_count(s) * GTLS_REV_ID_LEN + GSEC_SHA256_DIGEST_LEN;
}

static unsigned char * w64(unsigned char * p, int64_t v) {
  uint64_t u = (uint64_t)v;
  unsigned i;

  for (i = 0; i < 8u; i++) {
    p[i] = (unsigned char)(u >> (56u - 8u * i));
  }
  return p + 8;
}

static int64_t r64(const unsigned char * p) {
  uint64_t u = 0;
  unsigned i;

  for (i = 0; i < 8u; i++) {
    u = (u << 8) | p[i];
  }
  return (int64_t)u;
}

static unsigned char * w32(unsigned char * p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)v;
  return p + 4;
}

GTLS_Result gtls_session_serialize(const GTLS_Session * s, void * out, size_t cap,
    size_t * len) {
  unsigned char * p = out;
  unsigned char * q;
  const unsigned char * secret;
  size_t secret_len;
  uint64_t r;
  unsigned i;
  size_t total;

  if (s == NULL || len == NULL || (out == NULL && cap != 0)) {
    return GTLS_ERR_INVALID;
  }
  total = blob_len(s);
  *len = total;
  if (out == NULL || cap < total) {
    return GTLS_ERR_LIMIT;
  }
  secret = secret_of(s, &secret_len);
  q = p;
  *q++ = (unsigned char)SESSION_VERSION;
  *q++ = (unsigned char)(s->version >> 8);
  *q++ = (unsigned char)s->version;
  *q++ = (unsigned char)(s->suite >> 8);
  *q++ = (unsigned char)s->suite;
  q = w32(q, s->lifetime);
  q = w32(q, s->age_add);
  q = w32(q, s->max_early_data);
  r = (uint64_t)s->received;
  for (i = 0; i < 8u; i++) {
    *q++ = (unsigned char)(r >> (56u - 8u * i));
  }
  *q++ = (unsigned char)s->ems;
  *q++ = (unsigned char)s->host_len;
  memcpy(q, s->host, s->host_len);
  q += s->host_len;
  *q++ = (unsigned char)s->alpn_len;
  memcpy(q, s->alpn, s->alpn_len);
  q += s->alpn_len;
  *q++ = (unsigned char)secret_len;
  memcpy(q, secret, secret_len);
  q += secret_len;
  *q++ = (unsigned char)s->sid_len;
  memcpy(q, s->sid, s->sid_len);
  q += s->sid_len;
  *q++ = (unsigned char)(s->ticket_len >> 8);
  *q++ = (unsigned char)s->ticket_len;
  memcpy(q, s->ticket, s->ticket_len);
  q += s->ticket_len;
  *q++ = (unsigned char)(s->client_auth != 0);
  memcpy(q, s->client_leaf, sizeof s->client_leaf);
  q += sizeof s->client_leaf;
  q = w64(q, s->server_not_after);
  memcpy(q, s->rev_fp, sizeof s->rev_fp);
  q += sizeof s->rev_fp;
  *q++ = (unsigned char)(rev_count(s) != 0);
  q = w64(q, rev_count(s) != 0 ? s->rev_bound : 0);
  *q++ = (unsigned char)rev_count(s);
  memcpy(q, s->rev_ids, rev_count(s) * GTLS_REV_ID_LEN);
  q += rev_count(s) * GTLS_REV_ID_LEN;
  if (gsec_sha256(p, (size_t)(q - p), q) != GSEC_OK) {
    (void)gsec_wipe(p, total);
    return GTLS_ERR_INTERNAL;
  }
  return GTLS_OK;
}

static uint32_t r32(const unsigned char * p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/**
 * 1 when the fields of a blob describe a session that could exist. Under
 * 1.3: a suite of 1.3, a PSK of its hash's length, a ticket, and none of
 * 1.2's fields. Under 1.2: a suite of 1.2, a 48-byte master secret, the EMS
 * flag set (this library resumes no session without it, RFC 7627 section
 * 5.3), no age_add or early-data allowance, and exactly one of a ticket and
 * a session id of 1 to 32 bytes.
 */
static int blob_fields_ok(const unsigned char * p, size_t secret_len, size_t sid_len,
    size_t ticket_len) {
  const unsigned version = ((unsigned)p[1] << 8) | p[2];
  const uint32_t suite = ((uint32_t)p[3] << 8) | p[4];
  GTLS_Hash hash;

  if (version == 0x0304u) {
    hash = gtls_suite_hash(suite);
    return hash != GTLS_HASH_NONE && secret_len == gtls_hash_len(hash) && p[AT_EMS] == 0 &&
        sid_len == 0 && ticket_len != 0;
  }
  if (version == 0x0303u) {
    return gtls_tls12_suite_params(suite, NULL, NULL, NULL, NULL) &&
        secret_len == GTLS_TLS12_MASTER_LEN && p[AT_EMS] == 1 &&
        r32(p + AT_AGE_ADD) == 0 && r32(p + AT_EARLY) == 0 && sid_len <= 32u &&
        (ticket_len != 0) != (sid_len != 0);
  }
  return 0;
}

/**
 * 1 when a blob's identity is one a session could hold: no client
 * authentication and a zero digest, or client authentication and any.
 */
static int identity_ok(const unsigned char * p) {
  size_t i;
  unsigned char any = 0;

  if (p[0] > 1u) {
    return 0;
  }
  for (i = 1; i < IDENTITY_LEN; i++) {
    any |= p[i];
  }
  return p[0] == 1u || any == 0;
}

/**
 * 1 when a blob's revocation (@p p, REV_FIXED bytes, then @p count
 * identifiers) is one a session could hold: none, with a zero bound; or one
 * with 1 to GTLS_REV_IDS_MAX identifiers, each with a serial of 1 to 20
 * octets.
 */
/* rev_ok reads an identifier's serial length from its last octet: the
 * identifiers are GCERT_RevocationId copied as they are, with no padding
 * and serial_len last. */
_Static_assert(sizeof(GCERT_RevocationId) == GTLS_REV_ID_LEN, "an identifier is its octets, with no padding");
_Static_assert(offsetof(GCERT_RevocationId, serial_len) == GTLS_REV_ID_LEN - 1u,
    "an identifier's serial length is its last octet");

static int rev_ok(const unsigned char * p, size_t count) {
  const unsigned char * rev = p + 8u + GTLS_TICKET_FP_LEN;
  size_t i;

  if (rev[0] == 0u) {
    return count == 0 && r64(rev + 1u) == 0;
  }
  if (rev[0] != 1u || count == 0 || count > GTLS_REV_IDS_MAX) {
    return 0;
  }
  for (i = 0; i < count; i++) {
    unsigned serial_len = p[REV_FIXED + i * GTLS_REV_ID_LEN + GTLS_REV_ID_LEN - 1u];

    if (serial_len < 1u || serial_len > GCERT_REVOCATION_ID_SERIAL_MAX) {
      return 0;
    }
  }
  return 1;
}

GTLS_Result gtls_session_parse(const GTLS_Allocator * allocator,
    const GTLS_Limits * limits, const void * data, size_t len, GTLS_Session ** out) {
  const unsigned char * p = data;
  GTLS_Limits l;
  GTLS_Session * s;
  unsigned char digest[GSEC_SHA256_DIGEST_LEN];
  size_t host_len;
  size_t alpn_len;
  size_t secret_len;
  size_t sid_len;
  size_t ticket_len;
  size_t rev_at;
  size_t id_count;
  size_t at;
  uint64_t r = 0;
  unsigned i;

  if (data == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = gtls_allocator_default();
  }
  gtls_limits_resolve(limits, &l);
  /* The version first: a blob of a layout this library does not read (version
   * 1, the layout before TLS 1.2 sessions, replaced in place, or one it never
   * wrote) is that, whatever its length. */
  if (len >= 1u && p[0] != SESSION_VERSION) {
    return GTLS_ERR_UNSUPPORTED;
  }
  /* Even the largest blob this limit allows is bounded before it is read. A
   * session id and a ticket are never both there, so the larger of the two
   * counts. */
  if (len > FIXED_PREFIX + 1u + 255u + 1u + 255u + 1u + GTLS_HASH_MAX + 1u + 2u +
          (l.max_ticket_bytes > 32u ? (size_t)l.max_ticket_bytes : 32u) +
          IDENTITY_LEN + REV_FIXED + GTLS_REV_IDS_MAX * GTLS_REV_ID_LEN +
          GSEC_SHA256_DIGEST_LEN) {
    return GTLS_ERR_LIMIT;
  }
  if (len < FIXED_PREFIX + 1u + 1u + 1u + 1u + 2u + IDENTITY_LEN + REV_FIXED +
          GSEC_SHA256_DIGEST_LEN) {
    return GTLS_ERR_CORRUPT;
  }
  at = FIXED_PREFIX;
  host_len = p[at++];
  if (len - at < host_len + 1u) {
    return GTLS_ERR_CORRUPT;
  }
  at += host_len;
  alpn_len = p[at++];
  if (len - at < alpn_len + 1u) {
    return GTLS_ERR_CORRUPT;
  }
  at += alpn_len;
  secret_len = p[at++];
  if (len - at < secret_len + 1u) {
    return GTLS_ERR_CORRUPT;
  }
  at += secret_len;
  sid_len = p[at++];
  if (len - at < sid_len + 2u) {
    return GTLS_ERR_CORRUPT;
  }
  at += sid_len;
  ticket_len = ((size_t)p[at] << 8) | p[at + 1u];
  at += 2;
  if (ticket_len > l.max_ticket_bytes) {
    return GTLS_ERR_LIMIT;
  }
  if (len - at < ticket_len + IDENTITY_LEN + REV_FIXED + GSEC_SHA256_DIGEST_LEN) {
    return GTLS_ERR_CORRUPT;
  }
  rev_at = at + ticket_len + IDENTITY_LEN;
  id_count = p[rev_at + REV_FIXED - 1u];
  if (len - at != ticket_len + IDENTITY_LEN + REV_FIXED + id_count * GTLS_REV_ID_LEN +
          GSEC_SHA256_DIGEST_LEN) {
    return GTLS_ERR_CORRUPT;
  }
  if (gsec_sha256(p, len - GSEC_SHA256_DIGEST_LEN, digest) != GSEC_OK) {
    return GTLS_ERR_INTERNAL;
  }
  if (gsec_equal(digest, p + len - GSEC_SHA256_DIGEST_LEN, GSEC_SHA256_DIGEST_LEN) != GSEC_OK) {
    return GTLS_ERR_CORRUPT;
  }
  if (!identity_ok(p + at + ticket_len) || !rev_ok(p + rev_at, id_count)) {
    return GTLS_ERR_CORRUPT;
  }
  for (i = 0; i < 8u; i++) {
    r = (r << 8) | p[AT_RECEIVED + i];
  }
  if (!blob_fields_ok(p, secret_len, sid_len, ticket_len) || host_len == 0 ||
      r32(p + AT_LIFETIME) > GTLS_TICKET_LIFETIME_MAX ||
      (int64_t)r > INT64_MAX - (int64_t)r32(p + AT_LIFETIME)) {
    /* The last test: received plus lifetime must be a time (it is signed). */
    return GTLS_ERR_CORRUPT;
  }
  s = gtls_session_alloc(allocator, ticket_len);
  if (s == NULL) {
    return GTLS_ERR_OOM;
  }
  s->version = (uint16_t)(((unsigned)p[1] << 8) | p[2]);
  s->suite = ((uint32_t)p[3] << 8) | p[4];
  s->lifetime = r32(p + AT_LIFETIME);
  s->age_add = r32(p + AT_AGE_ADD);
  s->max_early_data = r32(p + AT_EARLY);
  s->received = (int64_t)r;
  s->ems = p[AT_EMS];
  at = FIXED_PREFIX + 1u;
  memcpy(s->host, p + at, host_len);
  s->host_len = host_len;
  at += host_len + 1u;
  memcpy(s->alpn, p + at, alpn_len);
  s->alpn_len = alpn_len;
  at += alpn_len + 1u;
  if (s->version == 0x0303u) {
    memcpy(s->master12, p + at, secret_len);
  } else {
    memcpy(s->psk, p + at, secret_len);
    s->psk_len = secret_len;
  }
  at += secret_len + 1u;
  memcpy(s->sid, p + at, sid_len);
  s->sid_len = sid_len;
  at += sid_len + 2u;
  memcpy(s->ticket, p + at, ticket_len);
  at += ticket_len;
  s->client_auth = p[at];
  memcpy(s->client_leaf, p + at + 1u, sizeof s->client_leaf);
  at = rev_at;
  s->server_not_after = r64(p + at);
  at += 8u;
  memcpy(s->rev_fp, p + at, sizeof s->rev_fp);
  at += sizeof s->rev_fp;
  s->rev = p[at];
  s->rev_bound = r64(p + at + 1u);
  at += 1u + 8u + 1u;
  s->rev_id_count = id_count;
  memcpy(s->rev_ids, p + at, id_count * GTLS_REV_ID_LEN);
  *out = s;
  return GTLS_OK;
}

/* ------------------------------------------------- the connection's calls */

int gtls_conn_resumed(const GTLS_Conn * c) {
  return c != NULL && c->resumed;
}

size_t gtls_conn_session_count(const GTLS_Conn * c) {
  return c == NULL || c->state == GTLS_STATE_FAILED ? 0u : c->session_count;
}

GTLS_Result gtls_conn_session(const GTLS_Conn * c, size_t index, GTLS_Session ** out) {
  GTLS_Session * copy;

  if (c == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->role != GTLS_ROLE_CLIENT || index >= c->session_count) {
    return GTLS_ERR_INVALID;
  }
  copy = gtls_session_copy(c->allocator, c->sessions[index]);
  if (copy == NULL) {
    return GTLS_ERR_OOM;
  }
  *out = copy;
  return GTLS_OK;
}

static int names_match(const unsigned char * a, const unsigned char * b, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    unsigned char x = a[i];
    unsigned char y = b[i];

    if (x >= 'A' && x <= 'Z') {
      x = (unsigned char)(x + ('a' - 'A'));
    }
    if (y >= 'A' && y <= 'Z') {
      y = (unsigned char)(y + ('a' - 'A'));
    }
    if (x != y) {
      return 0;
    }
  }
  return 1;
}

GTLS_Result gtls_conn_set_session(GTLS_Conn * c, const GTLS_Session * session,
    int64_t unix_time) {
  size_t i;
  int offered = 0;

  if (c == NULL || session == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->role != GTLS_ROLE_CLIENT || c->state != GTLS_STATE_NEW || c->offer != NULL) {
    return GTLS_ERR_INVALID;
  }
  /* A session is offered only under its own version: a 1.3 one as a PSK, a
   * 1.2 one as 1.2 resumption, and neither on a context without its version
   * (RFC 8446 appendix E.1 forbids a PSK across versions, and no hello could
   * carry it). A context without 1.2 enables no 1.2 suite, so the suite
   * check below is what refuses a 1.2 session there. */
  if (session->version == 0x0304u) {
    if ((c->context->versions & GTLS_VERSION_TLS13) == 0) {
      return GTLS_ERR_INVALID;
    }
  } else if (session->version != 0x0303u) {
    return GTLS_ERR_INVALID;
  }
  /* A session is for the name it was issued for and the hash of its suite;
   * the suite itself must be one this connection offers, or no server could
   * pick it. A name differing in case is the same name. */
  if (session->host_len != c->host_len ||
      !names_match(session->host, c->host, c->host_len)) {
    return GTLS_ERR_INVALID;
  }
  if (session->version == 0x0304u) {
    for (i = 0; i < c->context->suite_count; i++) {
      if ((uint32_t)c->context->suites[i] == session->suite) {
        offered = 1;
      }
    }
  } else {
    for (i = 0; i < c->context->tls12_suite_count; i++) {
      if ((uint32_t)c->context->tls12_suites[i] == session->suite) {
        offered = 1;
      }
    }
  }
  if (!offered) {
    return GTLS_ERR_INVALID;
  }
  /* A session whose handshake authenticated this client resumes as that
   * client: the server holds the certificate it sent. It is offered only
   * from a context that still has an identity with that certificate, so a
   * client never resumes as an identity it no longer holds (one taken out
   * of its configuration, say, because it was replaced or revoked). */
  if (session->client_auth) {
    int found = 0;

    for (i = 0; i < c->context->identity_count && !found; i++) {
      const GTLS_ServerIdentity * id = &c->context->identities[i];
      unsigned char digest[GSEC_SHA256_DIGEST_LEN];

      if (gsec_sha256(id->chain, id->chain_len[0], digest) != GSEC_OK) {
        return GTLS_ERR_INTERNAL;
      }
      if (gsec_equal(digest, session->client_leaf, sizeof digest) == GSEC_OK) {
        c->offer_identity = i;
        found = 1;
      }
    }
    if (!found) {
      return GTLS_ERR_INVALID;
    }
  }
  /* Not yet received, or run out: no use to offer. The difference is unsigned,
   * so a time before the arrival comes out enormous and one comparison refuses
   * both. */
  if ((uint64_t)unix_time - (uint64_t)session->received >= session->lifetime) {
    return GTLS_ERR_INVALID;
  }
  /* What the session knows of the server's path: past the path's earliest
   * notAfter its certificates no longer validate (RFC 5280 section 4.1.2.5;
   * the notAfter itself is inside), a session made under another
   * revocation configuration was not checked as this one checks, and past
   * the revocation bound, or with a certificate this context's store now
   * holds evidence of revocation for, the check is due again. Such a
   * session is passed over: nothing is offered, and the handshake is a full
   * one, which checks the path anew. */
  if (unix_time > session->server_not_after ||
      gsec_equal(session->rev_fp, c->context->rev_fp, sizeof session->rev_fp) != GSEC_OK ||
      !gtls_revocation_resumable(c->context, session->rev, session->rev_bound,
          session->rev_ids, session->rev_id_count, unix_time)) {
    return GTLS_OK;
  }
  c->offer = gtls_session_copy(c->allocator, session);
  if (c->offer == NULL) {
    return GTLS_ERR_OOM;
  }
  c->offer_time = unix_time;
  return GTLS_OK;
}
