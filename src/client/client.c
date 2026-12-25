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
 * @file client.c
 *
 * The client's side of the TLS 1.3 handshake: the state table, message
 * reassembly, and what each state does with the message it is waiting for.
 * RFC 8446 sections 4 and 7 and appendix A.1.
 *
 * Every failure goes through gtls_conn_fail(), which records the reason and the alert,
 * wipes the secrets, and makes the connection terminal, so no failure leaves
 * a secret behind. A handshake that succeeds keeps its secrets until the
 * connection is freed or fails.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/conn.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/ecdh_p256.h>
#include <ghoti.io/security/ecdh_p384.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/x25519.h>

#include <stdint.h>
#include <string.h>

/* Orders of the two NIST curves, big-endian, for rejection sampling. */
static const unsigned char p256_order[32] = {
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
  0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
};

static const unsigned char p384_order[48] = {
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58,
  0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a,
  0xcc, 0xc5, 0x29, 0x73
};

/** The most a ClientHello this library builds can come to, header included. */

/**
 * Limits for parsing a hello this library wrote itself. The caps in a
 * connection's limits are for what a peer sends; applying them to our own
 * message would let a small cap break the connection's memory of what it
 * offered.
 */
GTLS_Limits gtls_conn_own_limits(const GTLS_Conn * c) {
  GTLS_Limits l = c->limits;

  l.max_extensions = GTLS_EXT_MAX;
  return l;
}

/* ----------------------------------------------------------------- failure */

/** Wipe and free the decapsulation key, if one is held. */
static void drop_mlkem_dk(GTLS_Conn * c) {
  if (c->mlkem_dk != NULL) {
    (void)gsec_wipe(c->mlkem_dk, c->mlkem_dk_len);
    gcu_allocator_free(c->allocator, c->mlkem_dk);
    c->mlkem_dk = NULL;
  }
}

static void wipe_secrets(GTLS_Conn * c) {
  (void)gsec_wipe(&c->sec, sizeof c->sec);
  drop_mlkem_dk(c);
}

GTLS_Result gtls_conn_fail(GTLS_Conn * c, GTLS_Result result, unsigned alert) {
  if (c->state != GTLS_STATE_FAILED) {
    /* The alert is sealed under the keys the peer has been sent, which are
     * wiped just below: it has to be built first. */
    if (c->mode == GTLS_MODE_STREAM && alert != GTLS_ALERT_NONE) {
      gtls_stream_send_alert(c, 2u, alert);
    }
    c->state = GTLS_STATE_FAILED;
    c->failure = result;
    c->alert = alert;
    wipe_secrets(c);
    gtls_conn_raw_drop(c);
    gtls_conn_drop_sessions(c);
    if (c->app_in.data != NULL) {
      (void)gsec_wipe(c->app_in.data, c->app_in.cap);
    }
    c->app_in.len = 0;
    /* Early data neither side may use once the connection has failed. */
    if (c->early_in.data != NULL) {
      (void)gsec_wipe(c->early_in.data, c->early_in.cap);
    }
    c->early_in.len = 0;
    if (c->early_sent.data != NULL) {
      (void)gsec_wipe(c->early_sent.data, c->early_sent.cap);
    }
    c->early_sent.len = 0;
    /* A suspension ends with the connection, and what it held with it. */
    gtls_conn_revocation_drop(c);
  }
  return result;
}

void gtls_conn_drop_sessions(GTLS_Conn * c) {
  size_t i;

  for (i = 0; i < c->session_count; i++) {
    gtls_session_free(c->sessions[i]);
  }
  gcu_allocator_free(c->allocator, c->sessions);
  c->sessions = NULL;
  c->session_count = 0;
  c->session_cap = 0;
  gtls_session_free(c->offer);
  c->offer = NULL;
  gtls_session_free(c->pending12);
  c->pending12 = NULL;
}

/** Failure of a parser or a buffer, with the alert its result calls for. */
GTLS_Result gtls_conn_fail_parse(GTLS_Conn * c, GTLS_Result result) {
  switch (result) {
    case GTLS_ERR_CORRUPT:
    case GTLS_ERR_LIMIT:
      return gtls_conn_fail(c, result, GTLS_ALERT_DECODE_ERROR);
    case GTLS_ERR_PROTOCOL:
      return gtls_conn_fail(c, result, GTLS_ALERT_ILLEGAL_PARAMETER);
    default:
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
}

GTLS_Result gtls_conn_illegal(GTLS_Conn * c) {
  return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
}

GTLS_Result gtls_conn_unexpected(GTLS_Conn * c) {
  return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

/* ------------------------------------------- the TLS 1.2 raw transcript */

/** @p a + @p b, or SIZE_MAX when the sum does not fit. */
static size_t add_capped(size_t a, size_t b) {
  return a > SIZE_MAX - b ? SIZE_MAX : a + b;
}

GTLS_Result gtls_conn_raw_start(GTLS_Conn * c, const unsigned char * hello, size_t len) {
  size_t out = c->limits.max_output_bytes;
  size_t max = add_capped(add_capped(c->limits.max_handshake_total, out), out);
  GTLS_Result result = gtls_raw_transcript_start(&c->raw, c->allocator, max);

  if (result == GTLS_OK) {
    result = gtls_raw_transcript_append(&c->raw, hello, len);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_absorb(GTLS_Conn * c, const unsigned char * msg, size_t len) {
  GTLS_Result result = gtls_transcript_update(&c->sec.transcript, msg, len);

  if (result == GTLS_OK) {
    result = gtls_raw_transcript_append(&c->raw, msg, len); /* a no-op when not held */
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

void gtls_conn_raw_drop(GTLS_Conn * c) {
  gtls_raw_transcript_end(&c->raw); /* wipes the bytes before it frees them */
}

/* ------------------------------------------------------------------ object */

GTLS_Result gtls_conn_alloc(const GTLS_Context * context, GTLS_Conn ** out) {
  GTLS_Conn * c;
  const GTLS_Allocator * allocator = context->allocator;
  size_t i;

  c = gcu_allocator_calloc(allocator, 1, sizeof *c);
  if (c == NULL) {
    return GTLS_ERR_OOM;
  }
  c->context = context;
  c->allocator = allocator;
  c->role = context->role;
  c->state = GTLS_STATE_NEW;
  c->limits = context->limits;
  c->random_fn = NULL;
  gtls_buf_init(&c->in, allocator, (size_t)c->limits.max_handshake_message + 4u);
  gtls_buf_init(&c->hello, allocator, GTLS_HELLO_MAX);
  for (i = 0; i < GTLS_EPOCH_COUNT; i++) {
    gtls_buf_init(&c->out[i], allocator, c->limits.max_output_bytes);
  }
  gtls_buf_init(&c->rbuf, allocator, GTLS_RECORD_HEADER + GTLS_RECORD_CIPHER_MAX);
  /* Room for what a flush of a full handshake queue can add, besides the
   * application data, which stops at max_output_bytes, and for one whole
   * record on top of that, so a write into an empty output always fits. */
  gtls_buf_init(&c->wire, allocator,
      2u * (size_t)c->limits.max_output_bytes + 4096u + GTLS_RECORD_HEADER +
          GTLS_RECORD_CIPHER_MAX);
  gtls_buf_init(&c->app_in, allocator,
      c->limits.max_app_buffer > GTLS_RECORD_PLAIN_MAX
          ? c->limits.max_app_buffer
          : GTLS_RECORD_PLAIN_MAX);
  /* What is fed while the handshake is suspended for revocation evidence:
   * gtls_conn_hold bounds what it counts, and the framing beside that is at
   * most as much again. */
  gtls_buf_init(&c->held_msg, allocator, gtls_conn_hold_room(c));
  gtls_buf_init(&c->held_rec, allocator, gtls_conn_hold_room(c));
  /* Sized when early data is offered or accepted: nothing before then. */
  gtls_buf_init(&c->early_in, allocator, 0);
  gtls_buf_init(&c->early_sent, allocator, 0);
  *out = c;
  return GTLS_OK;
}

GTLS_Result gtls_conn_new(const GTLS_Context * context, const char * host,
    size_t host_len, GTLS_Conn ** out) {
  GTLS_Conn * c;
  unsigned char ip[16];
  size_t ip_len = 0;
  const GTLS_Allocator * allocator;
  GTLS_Result result;

  size_t i;

  if (context == NULL || host == NULL || host_len == 0 || host_len > 255u ||
      out == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* What reaches the wire and the name check is ASCII, with no NUL and no
   * trailing dot: an A-label, as gcert_x509_verify_host wants it. */
  for (i = 0; i < host_len; i++) {
    if (host[i] == 0 || (unsigned char)host[i] > 0x7fu) {
      return GTLS_ERR_INVALID;
    }
  }
  if (host[host_len - 1u] == '.') {
    return GTLS_ERR_INVALID;
  }
  if (context->role != GTLS_ROLE_CLIENT) {
    return GTLS_ERR_INVALID;
  }
  allocator = context->allocator;
  result = gtls_conn_alloc(context, &c);
  if (result != GTLS_OK) {
    return result;
  }
  c->host = gcu_allocator_malloc(allocator, host_len);
  if (c->host == NULL) {
    gtls_conn_free(c);
    return GTLS_ERR_OOM;
  }
  memcpy(c->host, host, host_len);
  c->host_len = host_len;
  c->host_is_ip = gcert_ip_parse(host, host_len, ip, &ip_len) == GCERT_OK;
  (void)gsec_wipe(ip, sizeof ip);
  *out = c;
  return GTLS_OK;
}

void gtls_conn_free(GTLS_Conn * c) {
  size_t i;
  const GTLS_Allocator * allocator;

  if (c == NULL) {
    return;
  }
  allocator = c->allocator;
  gtls_conn_drop_sessions(c);
  gtls_conn_raw_drop(c);
  gtls_buf_free(&c->in);
  gtls_buf_free(&c->hello);
  for (i = 0; i < GTLS_EPOCH_COUNT; i++) {
    gtls_buf_free(&c->out[i]);
  }
  gtls_stream_free(c);
  if (c->host != NULL) {
    (void)gsec_wipe(c->host, c->host_len); /* who this client went to */
  }
  gcu_allocator_free(allocator, c->host);
  if (c->leaf != NULL) {
    (void)gsec_wipe(c->leaf, c->leaf_len); /* a 1.3 server's is protected */
  }
  gcu_allocator_free(allocator, c->leaf);
  if (c->peer != NULL) {
    /* As the leaf: protected under 1.3, either role's. The whole block: one
     * recovered from a ticket goes on past the certificate. */
    (void)gsec_wipe(c->peer, c->peer_block_len);
  }
  gcu_allocator_free(allocator, c->peer);
  if (c->staples != NULL) {
    (void)gsec_wipe(c->staples, c->staples_len); /* as the chain they came with */
  }
  gcu_allocator_free(allocator, c->staples);
  gtls_conn_revocation_drop(c);
  gtls_conn_refresh_drop(c);
  if (c->revocation != NULL) {
    (void)gsec_wipe(c->revocation, sizeof *c->revocation); /* what the peer's path was found to be */
  }
  gcu_allocator_free(allocator, c->revocation);
  if (c->client_sni != NULL) {
    (void)gsec_wipe(c->client_sni, c->client_sni_len);
  }
  gcu_allocator_free(allocator, c->client_sni);
  drop_mlkem_dk(c);
  /* The one wipe of the connection: its secrets are in it, and wiping them
   * separately first would leave this wipe untestable. */
  (void)gsec_wipe(c, sizeof *c);
  gcu_allocator_free(allocator, c);
}

void gtls_conn_set_hooks(GTLS_Conn * c, GTLS_RandomFn random_fn,
    void * random_user, GTLS_ChainFn chain_fn, void * chain_user) {
  c->random_fn = random_fn;
  c->random_user = random_user;
  c->chain_fn = chain_fn;
  c->chain_user = chain_user;
}

GTLS_Result gtls_conn_draw(GTLS_Conn * c, void * out, size_t n) {
  if (c->random_fn != NULL) {
    return c->random_fn(c->random_user, out, n);
  }
  return gtls_from_gsec(gsec_random_bytes(out, n, NULL));
}

/* ------------------------------------------------------ what was offered */

static GTLS_Result hello_view(const GTLS_Conn * c, GTLS_ClientHello * v) {
  GTLS_Limits l = gtls_conn_own_limits(c);

  if (c->hello.len < 4u) {
    return GTLS_ERR_INTERNAL;
  }
  return gtls_msg_parse_client_hello(c->hello.data + 4, c->hello.len - 4u, &l,
      v);
}

static int offered_suite(const GTLS_Conn * c, unsigned suite) {
  GTLS_ClientHello v;
  size_t i;

  if (hello_view(c, &v) != GTLS_OK) {
    return 0;
  }
  for (i = 0; i + 1u < v.suites_len; i += 2u) {
    if ((((unsigned)v.suites[i] << 8) | v.suites[i + 1u]) == suite) {
      return 1;
    }
  }
  return 0;
}

/** 1 when the u16-length-prefixed list of u16 values in extension @p type holds @p want. */
static int offered_u16(const GTLS_Conn * c, unsigned type, unsigned want) {
  GTLS_ClientHello v;
  const GTLS_Ext * e;
  GTLS_Reader r;
  GTLS_Reader list;

  if (hello_view(c, &v) != GTLS_OK) {
    return 0;
  }
  e = gtls_msg_find_ext(v.exts, v.ext_count, type);
  if (e == NULL) {
    return 0;
  }
  gtls_reader_init(&r, e->data, e->len);
  if (gtls_reader_vector(&r, 2, 2, 0, &list) != GTLS_OK) {
    return 0;
  }
  while (gtls_reader_left(&list) >= 2u) {
    unsigned x = 0;

    (void)gtls_reader_u16(&list, &x);
    if (x == want) {
      return 1;
    }
  }
  return 0;
}

static int offered_ext(const GTLS_Conn * c, unsigned type) {
  GTLS_ClientHello v;

  if (hello_view(c, &v) != GTLS_OK) {
    return 0;
  }
  return gtls_msg_find_ext(v.exts, v.ext_count, type) != NULL;
}

/**
 * Did the client send every extension a TLS 1.3 ServerHello or
 * HelloRetryRequest carries that the version does not take there: the 1.2
 * ones, a pre_shared_key in a HelloRetryRequest, a cookie in a ServerHello,
 * and every one the parser does not name. (A pre_shared_key in a
 * ServerHello is the PSK check's to judge.)
 */
static int sh13_exts_offered(const GTLS_Conn * c, const GTLS_ServerHello * sh) {
  static const struct {
    unsigned flag;
    unsigned type;
  } kFlagExt[] = {
    {GTLS_SH_FLAG_EMS, GTLS_EXT_EXTENDED_MASTER_SECRET},
    {GTLS_SH_FLAG_RENEGOTIATION, GTLS_EXT_RENEGOTIATION_INFO},
    {GTLS_SH_FLAG_POINT_FORMATS, GTLS_EXT_EC_POINT_FORMATS},
    {GTLS_SH_FLAG_ALPN, GTLS_EXT_ALPN},
    {GTLS_SH_FLAG_SERVER_NAME, GTLS_EXT_SERVER_NAME},
    {GTLS_SH_FLAG_SESSION_TICKET, GTLS_EXT_SESSION_TICKET},
    /* status_request is in every hello, so a ServerHello's is judged below
     * as one not specified for it. */
  };
  size_t i;

  for (i = 0; i < sizeof kFlagExt / sizeof kFlagExt[0]; i++) {
    if ((sh->flags & kFlagExt[i].flag) != 0 && !offered_ext(c, kFlagExt[i].type)) {
      return 0;
    }
  }
  if (sh->is_hrr && (sh->flags & GTLS_SH_FLAG_PSK) != 0 &&
      !offered_ext(c, GTLS_EXT_PRE_SHARED_KEY)) {
    return 0;
  }
  if (!sh->is_hrr && (sh->flags & GTLS_SH_FLAG_COOKIE) != 0 &&
      !offered_ext(c, GTLS_EXT_COOKIE)) {
    return 0;
  }
  /* The ones the parser does not name: supported_groups, signature_algorithms,
   * psk_key_exchange_modes, early_data and the rest a client may send, or
   * one nobody knows. */
  for (i = 0; i < sh->unknown_count; i++) {
    if (!offered_ext(c, sh->unknown_exts[i])) {
      return 0;
    }
  }
  return 1;
}

static int offered_alpn(const GTLS_Conn * c, const unsigned char * name,
    size_t len) {
  GTLS_ClientHello v;
  const GTLS_Ext * e;
  GTLS_Reader r;
  GTLS_Reader list;

  if (hello_view(c, &v) != GTLS_OK) {
    return 0;
  }
  e = gtls_msg_find_ext(v.exts, v.ext_count, GTLS_EXT_ALPN);
  if (e == NULL) {
    return 0;
  }
  gtls_reader_init(&r, e->data, e->len);
  if (gtls_reader_vector(&r, 2, 2, 0, &list) != GTLS_OK) {
    return 0;
  }
  while (gtls_reader_left(&list) != 0) {
    GTLS_Reader one;

    if (gtls_reader_vector(&list, 1, 1, 0, &one) != GTLS_OK) {
      return 0;
    }
    if (one.len == len && gsec_equal(one.p, name, len) == GSEC_OK) {
      return 1;
    }
  }
  return 0;
}

/* -------------------------------------------------------------- key shares */

/** 1 when 0 < s < n, without branching on s. */
static int scalar_in_range(const unsigned char * s, const unsigned char * n,
    size_t len) {
  unsigned borrow = 0;
  unsigned acc = 0;
  size_t i;

  for (i = len; i > 0; i--) {
    unsigned d = (unsigned)s[i - 1u] - n[i - 1u] - borrow;
    borrow = (d >> 8) & 1u;
    acc |= s[i - 1u];
  }
  return (int)(borrow & (((acc | (0u - acc)) >> 31) & 1u));
}

void gtls_conn_wipe_kx(GTLS_Conn * c) {
  (void)gsec_wipe(c->sec.x25519, sizeof c->sec.x25519);
  (void)gsec_wipe(c->sec.p256, sizeof c->sec.p256);
  (void)gsec_wipe(c->sec.p384, sizeof c->sec.p384);
  drop_mlkem_dk(c);
}

int gtls_group_is_hybrid(unsigned group) {
  return group == GTLS_GROUP_X25519MLKEM768 || group == GTLS_GROUP_SECP256R1MLKEM768 ||
      group == GTLS_GROUP_SECP384R1MLKEM1024;
}

/** The ECDH group of @p group: itself, or a hybrid's ECDH part. */
static GTLS_Group ecdh_group(GTLS_Group group) {
  switch (group) {
    case GTLS_GROUP_X25519MLKEM768:
      return GTLS_GROUP_X25519;
    case GTLS_GROUP_SECP256R1MLKEM768:
      return GTLS_GROUP_SECP256R1;
    case GTLS_GROUP_SECP384R1MLKEM1024:
      return GTLS_GROUP_SECP384R1;
    default:
      return group;
  }
}

/** The length of an ECDH group's public key as TLS sends it, or 0 for another group. */
static size_t ecdh_pub_len(GTLS_Group group) {
  switch (group) {
    case GTLS_GROUP_X25519:
      return 32;
    case GTLS_GROUP_SECP256R1:
      return 65;
    case GTLS_GROUP_SECP384R1:
      return 97;
    default:
      return 0;
  }
}

/** The slot an ECDH group's private key is kept in, and its length. */
static unsigned char * ecdh_slot(GTLS_Conn * c, GTLS_Group group, size_t * len) {
  switch (group) {
    case GTLS_GROUP_X25519:
      *len = sizeof c->sec.x25519;
      return c->sec.x25519;
    case GTLS_GROUP_SECP256R1:
      *len = sizeof c->sec.p256;
      return c->sec.p256;
    case GTLS_GROUP_SECP384R1:
      *len = sizeof c->sec.p384;
      return c->sec.p384;
    default:
      *len = 0;
      return NULL;
  }
}

/**
 * Draw an ECDH group's private key into its slot. A NIST scalar is drawn by
 * rejection sampling, zero and values at or above the order refused.
 */
static GTLS_Result ecdh_draw(GTLS_Conn * c, GTLS_Group group) {
  size_t plen;
  unsigned char * priv = ecdh_slot(c, group, &plen);
  const unsigned char * order = group == GTLS_GROUP_SECP256R1 ? p256_order
      : group == GTLS_GROUP_SECP384R1 ? p384_order : NULL;
  unsigned attempt;
  GTLS_Result result = GTLS_ERR_INTERNAL;

  if (priv == NULL) {
    return GTLS_ERR_INVALID;
  }
  for (attempt = 0; attempt < 8u; attempt++) {
    result = gtls_conn_draw(c, priv, plen);
    if (result != GTLS_OK) {
      return result;
    }
    if (order == NULL || scalar_in_range(priv, order, plen)) {
      return GTLS_OK;
    }
    (void)gsec_wipe(priv, plen);
    result = GTLS_ERR_INTERNAL;
  }
  return result;
}

/** The public key, as TLS sends it, of the private key in an ECDH group's slot. */
static GTLS_Result ecdh_public(GTLS_Conn * c, GTLS_Group group, unsigned char * pub) {
  switch (group) {
    case GTLS_GROUP_X25519:
      return gtls_from_gsec(gsec_x25519_public(c->sec.x25519, pub));
    case GTLS_GROUP_SECP256R1:
      pub[0] = 4;
      return gtls_from_gsec(gsec_ecdh_p256_public(c->sec.p256, pub + 1));
    case GTLS_GROUP_SECP384R1:
      pub[0] = 4;
      return gtls_from_gsec(gsec_ecdh_p384_public(c->sec.p384, pub + 1));
    default:
      return GTLS_ERR_INVALID;
  }
}

/**
 * The ECDH shared secret with a peer's public key (RFC 8446 sections
 * 4.2.8.2 and 7.4.2): a point of the wrong length or form, one the curve
 * refuses, and an X25519 result of all zeros are each the peer's fault.
 */
static GTLS_Result ecdh_secret(GTLS_Conn * c, GTLS_Group group, const unsigned char * kx,
    size_t kx_len, unsigned char * out, size_t * out_len) {
  GSEC_Result r;

  switch (group) {
    case GTLS_GROUP_X25519:
      if (kx_len != 32u) {
        return GTLS_ERR_PROTOCOL;
      }
      r = gsec_x25519(c->sec.x25519, kx, out);
      *out_len = 32;
      break;
    case GTLS_GROUP_SECP256R1:
      if (kx_len != 65u || kx[0] != 4u) {
        return GTLS_ERR_PROTOCOL;
      }
      r = gsec_ecdh_p256(c->sec.p256, kx + 1, out);
      *out_len = 32;
      break;
    case GTLS_GROUP_SECP384R1:
      if (kx_len != 97u || kx[0] != 4u) {
        return GTLS_ERR_PROTOCOL;
      }
      r = gsec_ecdh_p384(c->sec.p384, kx + 1, out);
      *out_len = 48;
      break;
    default:
      return GTLS_ERR_PROTOCOL;
  }
  return r == GSEC_OK ? GTLS_OK : GTLS_ERR_PROTOCOL;
}

/*
 * The hybrid groups (RFC 10024 section 4): each share and the shared secret
 * is the concatenation of an ML-KEM part and an ECDH part, X25519MLKEM768
 * with the ML-KEM part first and the two NIST groups, SecP256r1MLKEM768 and
 * SecP384r1MLKEM1024, with the ECDH part first. The offsets below are the
 * only place the order is written down.
 */

/** Every ML-KEM set's shared secret length. */
#define GTLS_KEM_SS_LEN 32u

_Static_assert(GSEC_MLKEM768_SS_LEN == GTLS_KEM_SS_LEN &&
    GSEC_MLKEM1024_SS_LEN == GTLS_KEM_SS_LEN, "one ML-KEM shared secret length");
/* The longest hybrid share and secret, SecP384r1MLKEM1024's, fit the buffers. */
_Static_assert(GTLS_SHARE_MAX >= 97u + GSEC_MLKEM1024_EK_LEN &&
    GTLS_SHARE_MAX >= 97u + GSEC_MLKEM1024_CT_LEN, "a key share holds every group's");
_Static_assert(GTLS_KX_MAX >= 48u + GTLS_KEM_SS_LEN, "the secret buffers hold every group's");

/** A hybrid group's ML-KEM set: its lengths and its three operations. */
typedef struct {
  size_t ek_len;
  size_t dk_len;
  size_t ct_len;
  GSEC_Result (*keygen)(void * ek, void * dk);
  GSEC_Result (*encaps)(const void * ek, size_t ek_len, void * ct, void * ss);
  GSEC_Result (*decaps)(const void * dk, size_t dk_len, const void * ct,
      size_t ct_len, void * ss);
} Kem;

/** The ML-KEM set of the hybrid group @p group. */
static const Kem * kem_of(GTLS_Group group) {
  static const Kem mlkem768 = {GSEC_MLKEM768_EK_LEN, GSEC_MLKEM768_DK_LEN,
      GSEC_MLKEM768_CT_LEN, gsec_mlkem768_keygen, gsec_mlkem768_encaps,
      gsec_mlkem768_decaps};
  static const Kem mlkem1024 = {GSEC_MLKEM1024_EK_LEN, GSEC_MLKEM1024_DK_LEN,
      GSEC_MLKEM1024_CT_LEN, gsec_mlkem1024_keygen, gsec_mlkem1024_encaps,
      gsec_mlkem1024_decaps};

  return group == GTLS_GROUP_SECP384R1MLKEM1024 ? &mlkem1024 : &mlkem768;
}

/** The length of an ECDH group's shared secret, the x-coordinate or X25519's output. */
static size_t ecdh_secret_len(GTLS_Group group) {
  return group == GTLS_GROUP_SECP384R1 ? 48u : 32u;
}

/** Where the ML-KEM part of a hybrid group's share or secret, with @p ecdh_len ECDH bytes, starts. */
static size_t kem_at(GTLS_Group group, size_t ecdh_len) {
  return group == GTLS_GROUP_X25519MLKEM768 ? 0u : ecdh_len;
}

/** Where its ECDH part starts, beside an ML-KEM part of @p kem_len bytes. */
static size_t ecdh_at(GTLS_Group group, size_t kem_len) {
  return group == GTLS_GROUP_X25519MLKEM768 ? kem_len : 0u;
}

/**
 * One share. A hybrid's ECDH key is the one its ECDH group's share holds
 * when both are sent (@p drawn says which ECDH keys this call has drawn).
 */
static GTLS_Result gen_one(GTLS_Conn * c, GTLS_Group group, GTLS_KeyShare * share,
    unsigned * drawn, int * kem_drawn) {
  GTLS_Group ecdh = ecdh_group(group);
  size_t plen = ecdh_pub_len(ecdh);
  unsigned bit = ecdh == GTLS_GROUP_X25519 ? 1u : ecdh == GTLS_GROUP_SECP256R1 ? 2u : 4u;
  size_t at = 0;
  GTLS_Result result;

  memset(share, 0, sizeof *share);
  share->group = (uint16_t)group;
  if (plen == 0) {
    return GTLS_ERR_INVALID;
  }
  if (gtls_group_is_hybrid(group)) {
    if (*kem_drawn) {
      return GTLS_ERR_INVALID; /* one decapsulation key is kept, for one hybrid share */
    }
    const Kem * kem = kem_of(group);

    /* No key is held here: gtls_conn_gen_shares freed any before, whose set
     * may have been the other, and makes one hybrid share a call. */
    c->mlkem_dk = gcu_allocator_malloc(c->allocator, kem->dk_len);
    if (c->mlkem_dk == NULL) {
      return GTLS_ERR_OOM;
    }
    c->mlkem_dk_len = kem->dk_len;
    result = gtls_from_gsec(kem->keygen(
        share->pub + kem_at(group, plen), c->mlkem_dk));
    if (result != GTLS_OK) {
      return result;
    }
    *kem_drawn = 1;
    at = ecdh_at(group, kem->ek_len);
    share->pub_len = kem->ek_len;
  }
  if ((*drawn & bit) == 0) {
    result = ecdh_draw(c, ecdh);
    if (result != GTLS_OK) {
      return result;
    }
    *drawn |= bit;
  }
  result = ecdh_public(c, ecdh, share->pub + at);
  share->pub_len += plen;
  return result;
}

GTLS_Result gtls_conn_gen_shares(GTLS_Conn * c, const GTLS_Group * groups,
    size_t count, GTLS_KeyShare * shares) {
  unsigned drawn = 0;
  int kem_drawn = 0;
  size_t i;
  GTLS_Result result = GTLS_OK;

  gtls_conn_wipe_kx(c);
  if (count == 0 || count > GTLS_CLIENT_SHARES_MAX) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < count && result == GTLS_OK; i++) {
    result = gen_one(c, groups[i], &shares[i], &drawn, &kem_drawn);
  }
  if (result != GTLS_OK) {
    gtls_conn_wipe_kx(c);
  }
  return result;
}

GTLS_Result gtls_conn_gen_share(GTLS_Conn * c, GTLS_Group group,
    GTLS_KeyShare * share) {
  return gtls_conn_gen_shares(c, &group, 1, share);
}

/**
 * The client's half of a hybrid group: the server's share is a ciphertext
 * and an ECDH public key. RFC 10024 section 4.2: a
 * ciphertext of the wrong length is illegal_parameter, any other failure to
 * decapsulate internal_error, and the ECDH part is checked as for its group
 * alone. A ciphertext that does not decrypt is not a failure: ML-KEM's
 * implicit rejection gives a key the server does not hold, and the
 * handshake fails at its Finished.
 */
static GTLS_Result hybrid_client_secret(GTLS_Conn * c, GTLS_Group group,
    const unsigned char * kx, size_t kx_len, unsigned char * out, size_t * out_len) {
  GTLS_Group ecdh = ecdh_group(group);
  size_t plen = ecdh_pub_len(ecdh);
  const Kem * kem = kem_of(group);
  size_t n = 0;
  GTLS_Result result;

  /* One comparison of the whole: the ciphertext's length is the client's
   * check, and a share shorter than its ECDH part fails it too. */
  if (kx_len != kem->ct_len + plen) {
    return GTLS_ERR_PROTOCOL;
  }
  result = ecdh_secret(c, ecdh, kx + ecdh_at(group, kem->ct_len), plen,
      out + ecdh_at(group, GTLS_KEM_SS_LEN), &n);
  if (result != GTLS_OK) {
    return result;
  }
  if (c->mlkem_dk == NULL ||
      kem->decaps(c->mlkem_dk, c->mlkem_dk_len,
          kx + kem_at(group, plen), kem->ct_len,
          out + kem_at(group, n)) != GSEC_OK) {
    return GTLS_ERR_INTERNAL;
  }
  *out_len = GTLS_KEM_SS_LEN + n;
  return GTLS_OK;
}

GTLS_Result gtls_conn_shared_secret(GTLS_Conn * c, GTLS_Group group,
    const unsigned char * kx, size_t kx_len, unsigned char * out,
    size_t * out_len) {
  if (gtls_group_is_hybrid(group)) {
    return hybrid_client_secret(c, group, kx, kx_len, out, out_len);
  }
  return ecdh_secret(c, group, kx, kx_len, out, out_len);
}

GTLS_Result gtls_conn_server_share(GTLS_Conn * c, GTLS_Group group,
    const unsigned char * kx, size_t kx_len, GTLS_KeyShare * mine,
    unsigned char * out, size_t * out_len) {
  GTLS_Group ecdh = ecdh_group(group);
  size_t plen = ecdh_pub_len(ecdh);
  const Kem * kem = kem_of(group);
  size_t n = 0;
  GSEC_Result r;
  GTLS_Result result;

  if (!gtls_group_is_hybrid(group)) {
    result = gtls_conn_gen_share(c, group, mine);
    if (result != GTLS_OK) {
      return result == GTLS_ERR_PROTOCOL ? GTLS_ERR_INTERNAL : result;
    }
    return ecdh_secret(c, group, kx, kx_len, out, out_len);
  }
  gtls_conn_wipe_kx(c);
  memset(mine, 0, sizeof *mine);
  mine->group = (uint16_t)group;
  if (kx_len != kem->ek_len + plen) {
    return GTLS_ERR_PROTOCOL; /* a share of the wrong length */
  }
  /* The encapsulation key check of FIPS 203 section 7.2 is made inside the
   * encapsulation, on the copy it then uses; a key that fails it is the
   * client's fault (RFC 10024 section 4.2). */
  r = kem->encaps(kx + kem_at(group, plen), kem->ek_len,
      mine->pub + kem_at(group, plen), out + kem_at(group, ecdh_secret_len(ecdh)));
  if (r == GSEC_ERR_CORRUPT) {
    return GTLS_ERR_PROTOCOL;
  }
  if (r != GSEC_OK) {
    return r == GSEC_ERR_IO ? GTLS_ERR_IO : GTLS_ERR_INTERNAL;
  }
  result = ecdh_draw(c, ecdh);
  if (result == GTLS_OK) {
    result = ecdh_public(c, ecdh, mine->pub + ecdh_at(group, kem->ct_len));
  }
  if (result != GTLS_OK) {
    return result == GTLS_ERR_PROTOCOL ? GTLS_ERR_INTERNAL : result;
  }
  mine->pub_len = kem->ct_len + plen;
  result = ecdh_secret(c, ecdh, kx + ecdh_at(group, kem->ek_len), plen,
      out + ecdh_at(group, GTLS_KEM_SS_LEN), &n);
  if (result != GTLS_OK) {
    return result;
  }
  *out_len = GTLS_KEM_SS_LEN + n;
  return GTLS_OK;
}

/* ------------------------------------------------------------------ output */

GTLS_Result gtls_conn_queue(GTLS_Conn * c, GTLS_Epoch epoch, const void * data,
    size_t n) {
  GTLS_Result result = gtls_buf_append(&c->out[epoch], data, n);

  if (result != GTLS_OK) {
    /* The cap is ours (max_output_bytes), not something the peer sent. */
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

/* ------------------------------------------------------------------- start */

/**
 * The session on offer as a 1.3 PSK, or NULL: a 1.2 session on offer is not
 * one, and nothing 1.3 reads it.
 */
static const GTLS_Session * offer13(const GTLS_Conn * c) {
  return c->offer != NULL && c->offer->version == 0x0304u ? c->offer : NULL;
}

/** The session on offer for TLS 1.2 resumption, or NULL. */
static const GTLS_Session * offer12(const GTLS_Conn * c) {
  return c->offer != NULL && c->offer->version == 0x0303u ? c->offer : NULL;
}

/** The hash of the PSK on offer, or ::GTLS_HASH_NONE when none is, which no suite's hash equals. */
static GTLS_Hash offered_hash(const GTLS_Conn * c) {
  return offer13(c) != NULL ? gtls_suite_hash(c->offer->suite) : GTLS_HASH_NONE;
}

/** The age to report for @p s at @p now: milliseconds since it arrived, plus its age_add, modulo 2^32 (RFC 8446 section 4.2.11.1). */
static uint32_t obfuscated_age(const GTLS_Session * s, int64_t now) {
  /* gtls_conn_set_session checked now is within [received, received + lifetime), and
   * a lifetime is at most seven days, so the product is under 2^32. */
  uint64_t elapsed = now > s->received ? (uint64_t)now - (uint64_t)s->received : 0u;

  return (uint32_t)(elapsed * 1000u) + s->age_add;
}

/**
 * Compute the binder of the offer in @p hello, whose last bytes are the zero
 * binder the builder wrote, over @p base (the transcript the binder covers
 * before this hello: empty for the first, the restarted one with the
 * HelloRetryRequest for the second) and the hello cut before the binders
 * list, and write it in place.
 */
static GTLS_Result patch_binder(GTLS_Conn * c, const GTLS_Transcript * base,
    GTLS_Buf * hello) {
  const GTLS_Session * o = c->offer;
  GTLS_Hash hash = gtls_suite_hash(o->suite);
  size_t hlen = o->psk_len;
  GTLS_Result result;

  if (hello->len < GTLS_PSK_BINDERS_TAIL(hlen)) {
    return GTLS_ERR_INTERNAL;
  }
  result = gtls_binder_transcript(base, hello->data,
      hello->len - GTLS_PSK_BINDERS_TAIL(hlen), c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_binder_compute(hash, o->psk, hlen, c->scratch.th, c->scratch.binder,
        &c->scratch.mac);
  }
  if (result == GTLS_OK) {
    memcpy(hello->data + hello->len - hlen, c->scratch.binder, hlen);
  }
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.binder, sizeof c->scratch.binder);
  return result;
}

/**
 * The client has offered early data: the early secret from the session's PSK,
 * client_early_traffic_secret over the transcript through the ClientHello
 * (which begin_handshake has just absorbed), and room for the bytes sent.
 */
static GTLS_Result begin_early(GTLS_Conn * c) {
  const GTLS_Session * o = c->offer;
  GTLS_Hash hash = gtls_suite_hash(o->suite);
  GTLS_Result result;

  result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_schedule_early_psk(&c->sec.schedule, hash, o->psk, o->psk_len);
  }
  if (result == GTLS_OK) {
    result = gtls_schedule_early_traffic(&c->sec.schedule, c->scratch.th);
  }
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->early_suite = (GTLS_Suite)o->suite;
  memcpy(c->early_alpn, o->alpn, o->alpn_len);
  c->early_alpn_len = o->alpn_len;
  c->early_max = o->max_early_data < c->context->max_early_data
      ? o->max_early_data : c->context->max_early_data;
  c->early_in.max = 0;
  c->early_sent.max = c->early_max;
  /* All the room at once, so that keeping early bytes never allocates. */
  result = gtls_buf_reserve(&c->early_sent, c->early_max);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->early_status = GTLS_EARLY_PENDING;
  return GTLS_OK;
}

/**
 * The early data was not accepted: say so, and drop the keys that sealed it.
 * What was sent stays, to be handed back.
 */
static void reject_early(GTLS_Conn * c) {
  c->early_status = GTLS_EARLY_REJECTED;
  (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);
  c->sec.schedule.has_e = 0;
  if (c->wr_epoch == GTLS_EPOCH_EARLY) {
    (void)gsec_wipe(&c->sec.wr, sizeof c->sec.wr);
    (void)gsec_wipe(c->sec.wr_secret, sizeof c->sec.wr_secret);
    c->wr_epoch = GTLS_EPOCH_INITIAL;
  }
}

static GTLS_Result begin_handshake(GTLS_Conn * c) {
  GTLS_Result result = gtls_transcript_init(&c->sec.transcript);

  if (result == GTLS_OK) {
    result = gtls_transcript_update(&c->sec.transcript, c->hello.data,
        c->hello.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, c->hello.data, c->hello.len);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* A client that could answer a TLS 1.2 CertificateRequest with a chain
   * keeps the handshake's bytes from here, for the CertificateVerify that
   * signs them (RFC 5246 section 7.4.8); until the server's answer says it
   * will not be made. */
  if (c->context->identity_count != 0 && (c->context->versions & GTLS_VERSION_TLS12) != 0) {
    result = gtls_conn_raw_start(c, c->hello.data, c->hello.len);
    if (result != GTLS_OK) {
      return result; /* the connection has been failed */
    }
  }
  c->state = GTLS_STATE_WAIT_SH;
  return GTLS_OK;
}

/**
 * The groups the first ClientHello sends shares for: the first of the
 * context's list and, when that one is a hybrid, the first after it that is
 * not, so that a server without the hybrid has a share it can use without a
 * HelloRetryRequest. Into @p out; the count is returned.
 */
static size_t first_share_groups(const GTLS_Context * x, GTLS_Group * out) {
  size_t n = 0;
  size_t i;

  out[n++] = x->groups[0];
  if (gtls_group_is_hybrid((unsigned)x->groups[0])) {
    for (i = 1; i < x->group_count; i++) {
      if (!gtls_group_is_hybrid((unsigned)x->groups[i])) {
        out[n++] = x->groups[i];
        break;
      }
    }
  }
  return n;
}

GTLS_Result gtls_conn_offer_early_data(GTLS_Conn * c, int offer) {
  if (c == NULL || c->role != GTLS_ROLE_CLIENT) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state != GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  c->decline_early = offer == 0;
  return GTLS_OK;
}

GTLS_Result gtls_conn_start(GTLS_Conn * c) {
  GTLS_HelloParams p;
  GTLS_KeyShare share2;
  GTLS_PskParams psk;
  GTLS_Result result;
  const GTLS_Session * o13;
  const GTLS_Session * o12;
  int p_early;

  if (c == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->role == GTLS_ROLE_SERVER) {
    return gtls_server_start(c);
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state != GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  o13 = offer13(c);
  o12 = offer12(c);
  memset(&p, 0, sizeof p);
  result = gtls_conn_draw(c, p.random, 32);
  if (result == GTLS_OK && (c->context->middlebox_compat ||
                            (o12 != NULL && o12->ticket_len != 0))) {
    /* A ticket goes with a fresh random session id, which the server echoes
     * when it accepts (RFC 5077 section 3.4); the one drawn for middlebox
     * compatibility is that. */
    result = gtls_conn_draw(c, p.session_id, 32);
    p.session_id_len = 32;
  }
  if (o12 != NULL && o12->ticket_len != 0) {
    p.ticket = o12->ticket;
    p.ticket_len = o12->ticket_len;
  } else if (o12 != NULL) {
    /* Resumption by id: the server's own id, which it echoes when it
     * accepts (RFC 5246 section 7.4.1.2). */
    memcpy(p.session_id, o12->sid, o12->sid_len);
    p.session_id_len = o12->sid_len;
  }
  /* Every hello that offers 1.2 asks for a ticket, or holds one; a hello
   * that offers only 1.3 has no use for the extension. */
  p.session_ticket = (c->context->versions & GTLS_VERSION_TLS12) != 0;
  if (result == GTLS_OK && (c->context->versions & GTLS_VERSION_TLS13) != 0) {
    /* A 1.2-only hello carries no key share: the server's curve comes in its
     * ServerKeyExchange, and the client's key is drawn then. */
    GTLS_KeyShare shares[GTLS_CLIENT_SHARES_MAX];

    c->share_count = first_share_groups(c->context, c->share_groups);
    result = gtls_conn_gen_shares(c, c->share_groups, c->share_count, shares);
    p.share = shares[0];
    if (c->share_count > 1u) {
      share2 = shares[1];
      p.share2 = &share2;
    }
    (void)gsec_wipe(shares, sizeof shares);
  }
  if (result != GTLS_OK) {
    (void)gsec_wipe(&p, sizeof p);
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  p.versions = c->context->versions;
  p.suites = c->context->suites;
  p.suite_count = c->context->suite_count;
  p.host = c->host_is_ip ? NULL : (const char *)c->host;
  p.host_len = c->host_is_ip ? 0 : c->host_len;
  p.alpn = c->context->alpn;
  p.alpn_len = c->context->alpn_len;
  p.groups = c->context->groups;
  p.group_count = c->context->group_count;
  p.sig_algs = c->context->accept_algs;
  p.sig_alg_count = c->context->accept_alg_count;
  p.sig_algs_cert = c->context->sig_alg_cert_count != 0 ? c->context->sig_algs_cert : NULL;
  p.sig_alg_cert_count = c->context->sig_alg_cert_count;
  if (p.sig_alg_cert_count == 0 && c->context->accept_alg_count != c->context->sig_alg_count) {
    /* Without this list signature_algorithms speaks for certificates too, and
     * the schemes max_signature_bytes leaves out of it may still sign them. */
    p.sig_algs_cert = c->context->sig_algs;
    p.sig_alg_cert_count = c->context->sig_alg_count;
  }
  p.tls12_suites = c->context->tls12_suites;
  p.tls12_suite_count = c->context->tls12_suite_count;
  /* The context needs TLS 1.3 for it, which every hello it builds offers. */
  p.post_handshake_auth = c->context->post_handshake_auth;
  /* Every hello asks for a staple (RFC 6066 section 8), in both versions,
   * whatever the revocation mode: a staple is evidence the check can use,
   * and a must-staple leaf needs one. A retry copies it. */
  p.status_request = 1;
  c->pha_offered = c->context->post_handshake_auth;
  memcpy(c->session_id, p.session_id, 32);
  c->session_id_len = p.session_id_len;
  if (o13 != NULL) {
    memset(&psk, 0, sizeof psk);
    psk.identity = o13->ticket;
    psk.identity_len = o13->ticket_len;
    psk.obfuscated_age = obfuscated_age(o13, c->offer_time);
    psk.binder_len = o13->psk_len;
    p.psk = &psk;
  }
  /* Early data is offered when the caller's context allows it and the session
   * permits it, and the caller has not declined it for this connection;
   * nothing else turns it on. */
  p_early = o13 != NULL && o13->max_early_data != 0 &&
      c->context->max_early_data != 0 && !c->decline_early;
  p.early_data = p_early;
  result = gtls_msg_build_client_hello(&p, &c->hello);
  (void)gsec_wipe(&p, sizeof p);
  (void)gsec_wipe(&share2, sizeof share2);
  if (result == GTLS_OK && o13 != NULL) {
    /* Nothing precedes the first ClientHello in the transcript. */
    GTLS_Transcript empty;

    result = gtls_transcript_init(&empty);
    if (result == GTLS_OK) {
      result = gtls_transcript_select(&empty, gtls_suite_hash(c->offer->suite));
    }
    if (result == GTLS_OK) {
      result = patch_binder(c, &empty, &c->hello);
    }
    gtls_transcript_wipe(&empty);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = begin_handshake(c);
  if (result == GTLS_OK && p_early) {
    result = begin_early(c);
  }
  return result;
}

GTLS_Result gtls_conn_start_raw(GTLS_Conn * c, const void * hello,
    size_t hello_len, const void * x25519_private) {
  GTLS_ClientHello v;
  GTLS_Result result;

  if (c == NULL || hello == NULL || x25519_private == NULL || hello_len < 4u ||
      c->role != GTLS_ROLE_CLIENT) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state != GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  result = gtls_buf_append(&c->hello, hello, hello_len);
  if (result == GTLS_OK) {
    result = hello_view(c, &v);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  memcpy(c->session_id, v.session_id, v.session_id_len);
  c->session_id_len = v.session_id_len;
  memcpy(c->sec.x25519, x25519_private, 32);
  c->share_groups[0] = GTLS_GROUP_X25519;
  c->share_count = 1;
  return begin_handshake(c);
}

/* ------------------------------------------------------------- the messages */

/** 1 when the ClientHello in flight carries a share for @p group. */
static int share_sent(const GTLS_Conn * c, unsigned group) {
  size_t i;

  for (i = 0; i < c->share_count; i++) {
    if ((unsigned)c->share_groups[i] == group) {
      return 1;
    }
  }
  return 0;
}

static GTLS_Result on_hrr(GTLS_Conn * c, const GTLS_ServerHello * sh,
    const unsigned char * msg, size_t msg_len, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash(sh->suite);
  GTLS_KeyShare share;
  const GTLS_KeyShare * sp = NULL;
  GTLS_PskParams psk;
  const GTLS_PskParams * pp = NULL;
  GTLS_Buf h2;
  GTLS_Result result;
  size_t i;
  int ours = 0;

  if (c->state == GTLS_STATE_WAIT_SH2) {
    return gtls_conn_unexpected(c); /* a second HelloRetryRequest */
  }
  if ((sh->flags & (GTLS_SH_FLAG_KEY_SHARE | GTLS_SH_FLAG_COOKIE)) == 0) {
    return gtls_conn_illegal(c); /* it asks for nothing: the retry would be identical */
  }
  if ((sh->flags & GTLS_SH_FLAG_KEY_SHARE) != 0) {
    for (i = 0; i < c->context->group_count; i++) {
      if ((unsigned)c->context->groups[i] == sh->group) {
        ours = 1;
      }
    }
    /* RFC 8446 section 4.2.8: a group the client did not list, or one it
     * already sent a share for, is illegal_parameter. */
    if (!ours || !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, sh->group) ||
        share_sent(c, sh->group)) {
      return gtls_conn_illegal(c);
    }
  }
  result = gtls_transcript_select(&c->sec.transcript, hash);
  if (result == GTLS_OK) {
    result = gtls_transcript_restart(&c->sec.transcript, hash);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (c->early_status == GTLS_EARLY_PENDING) {
    /* The second ClientHello offers none (section 4.2.10): what was sent is
     * refused, whichever way the retry goes. */
    reject_early(c);
  }
  if ((sh->flags & GTLS_SH_FLAG_KEY_SHARE) != 0) {
    result = gtls_conn_gen_share(c, (GTLS_Group)sh->group, &share);
    if (result != GTLS_OK) {
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
    sp = &share;
    c->share_groups[0] = (GTLS_Group)sh->group;
    c->share_count = 1;
  }
  /* A PSK is for one hash. The suite the server chose decides whether the
   * offer goes on: with the same hash it is made again, with a fresh age and
   * a binder over the new transcript; with another it is dropped, and the
   * handshake that follows is a full one (section 4.1.2 and 4.2.11). */
  if (c->offer != NULL) {
    /* A 1.2 session is dropped too: the server has chosen 1.3, which cannot
     * resume it. The second hello keeps its session_ticket extension as the
     * first had it, since RFC 8446 section 4.1.2 lets a second ClientHello
     * change nothing but what it lists, and a 1.3 server ignores it. */
    if (offer13(c) != NULL && hash == gtls_suite_hash(c->offer->suite)) {
      memset(&psk, 0, sizeof psk);
      psk.identity = c->offer->ticket;
      psk.identity_len = c->offer->ticket_len;
      psk.obfuscated_age = obfuscated_age(c->offer, now);
      psk.binder_len = c->offer->psk_len;
      pp = &psk;
    } else {
      gtls_session_free(c->offer);
      c->offer = NULL;
    }
  }
  gtls_buf_init(&h2, c->allocator, GTLS_HELLO_MAX);
  {
    GTLS_Limits l = gtls_conn_own_limits(c);

    result = gtls_msg_retry_client_hello_psk(c->hello.data, c->hello.len, sp,
        (sh->flags & GTLS_SH_FLAG_COOKIE) != 0 ? sh->cookie : NULL,
        (sh->flags & GTLS_SH_FLAG_COOKIE) != 0 ? sh->cookie_len : 0, pp, &l, &h2);
  }
  if (result == GTLS_OK && pp != NULL) {
    result = patch_binder(c, &c->sec.transcript, &h2);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(&c->sec.transcript, h2.data, h2.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, h2.data, h2.len);
  }
  if (result == GTLS_OK) {
    /* From here on "what was offered" is the retried hello: it carries the
     * cookie, and it may have dropped early_data or the PSK (RFC 8446
     * 4.1.2), so the second ServerHello is judged against it. */
    gtls_buf_free(&c->hello);
    c->hello = h2;
  } else {
    gtls_buf_free(&h2);
  }
  (void)gsec_wipe(&share, sizeof share);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED
        ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->suite = (GTLS_Suite)sh->suite;
  c->hrr_group = c->share_groups[0];
  c->retried = 1;
  c->state = GTLS_STATE_WAIT_SH2;
  return GTLS_OK;
}

/** 1 for a TLS 1.2 suite the ClientHello offered. */
static int offered_suite12(const GTLS_Conn * c, unsigned suite) {
  return gtls_tls12_suite_params(suite, NULL, NULL, NULL, NULL) &&
      (c->context->versions & GTLS_VERSION_TLS12) != 0 && offered_suite(c, suite);
}

/**
 * A resumption of a session whose handshake authenticated this client: the
 * server holds the identity the client sent then (its ticket, or its
 * session cache, carries it), so the client reports it again, by the index
 * gtls_conn_set_session found its certificate at. Nothing is sent: a
 * resumed handshake has no CertificateRequest.
 */
static void resumed_identity(GTLS_Conn * c) {
  if (c->offer != NULL && c->offer->client_auth) {
    c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;
    c->cauth_identity = c->offer_identity;
  }
}

/**
 * A ServerHello that echoed the session id of the 1.2 session on offer: the
 * server resumes it (RFC 5246 section 7.3, RFC 5077 section 3.4). What the
 * session settled must hold again: its suite, and its ALPN protocol or none
 * (both illegal_parameter otherwise); extended_master_secret is required of
 * every 1.2 ServerHello already (RFC 7627 section 5.3). A server resuming
 * acknowledges no server_name (RFC 6066 section 3). The keys come from the
 * session's master secret and the two new randoms; no certificate or key
 * exchange follows.
 */
static GTLS_Result accept_resumption12(GTLS_Conn * c, const GTLS_ServerHello * sh,
    const GTLS_Session * o) {
  uint32_t suite = sh->suite;
  GTLS_Result result;

  /* The ALPN protocol is not compared with the session's: on resumption the
   * previous one is irrelevant (RFC 7301 section 3.1). It is one this client
   * offered (the ServerHello's parse checked that), and the connection reports
   * it as for a full handshake. */
  if (suite != o->suite || (sh->flags & GTLS_SH_FLAG_SERVER_NAME) != 0) {
    return gtls_conn_illegal(c);
  }
  memcpy(c->sec.master12, o->master12, sizeof c->sec.master12);
  result = gtls_tls12_traffic_keys_in(suite, c->sec.master12, c->hello.data + 6, sh->random,
      &c->scratch.keys12, &c->scratch.prf12);
  /* Both directions now, as after a full flight: the read keys once the
   * server's ChangeCipherSpec has come, the write keys once the client's has
   * gone, which is after the server's Finished. */
  if (result == GTLS_OK) {
    result = gtls_record12_keys_install(&c->sec.wr, suite, &c->scratch.keys12, 1,
        c->limits.max_records_per_key);
  }
  if (result == GTLS_OK) {
    result = gtls_record12_keys_install(&c->sec.rd, suite, &c->scratch.keys12, 0, 0);
  }
  (void)gsec_wipe(&c->scratch.keys12, sizeof c->scratch.keys12);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->resumed = 1;
  resumed_identity(c);
  gtls_client_resumed_revocation(c);
  return GTLS_OK;
}

/**
 * A ServerHello that chose TLS 1.2 (RFC 5246 section 7.4.1.3), under the
 * RFC 9325 profile: extended_master_secret (RFC 7627) and an empty
 * renegotiation_info (RFC 5746) required, and nothing the hello did not
 * offer for 1.2.
 */
static GTLS_Result on_server_hello12(GTLS_Conn * c, const GTLS_ServerHello * sh,
    const unsigned char * msg, size_t msg_len) {
  int sentinel = gtls_msg_downgrade_sentinel(sh->random);
  GTLS_Hash hash = GTLS_HASH_NONE;
  GTLS_Result result;

  if (sh->legacy_version < 0x0303u) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_PROTOCOL_VERSION);
  }
  if (sh->legacy_version != 0x0303u) {
    return gtls_conn_illegal(c);
  }
  if (sh->is_hrr) {
    /* The HelloRetryRequest random is 1.3's, and a HelloRetryRequest always
     * carries supported_versions (RFC 8446 section 4.1.4): one without it is
     * neither a 1.2 ServerHello nor a 1.3 retry. */
    return gtls_conn_illegal(c);
  }
  /* RFC 8446 section 4.1.3: a server that speaks 1.3 and answered with 1.2
   * says so in its random, and one that answered with 1.1 or below always
   * does. Either here means someone downgraded the offer. */
  if (sentinel == 3 ||
      (sentinel == 2 && (c->context->versions & GTLS_VERSION_TLS13) != 0)) {
    return gtls_conn_fail(c, GTLS_ERR_DOWNGRADE, GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  if (c->early_status == GTLS_EARLY_PENDING) {
    /* Early data was sent for 1.3; a 1.2 server cannot have it (RFC 8446
     * appendix D.3). */
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_PROTOCOL_VERSION);
  }
  if (c->ccs_seen != 0) {
    return gtls_conn_unexpected(c); /* a ChangeCipherSpec ahead of a 1.2 ServerHello */
  }
  if (sh->compression != 0 || !offered_suite12(c, sh->suite)) {
    return gtls_conn_illegal(c);
  }
  if ((sh->flags & ~GTLS_SH_FLAGS_TLS12) != 0 ||
      ((sh->flags & GTLS_SH_FLAG_ALPN) != 0 && !offered_ext(c, GTLS_EXT_ALPN)) ||
      ((sh->flags & GTLS_SH_FLAG_SERVER_NAME) != 0 && !offered_ext(c, GTLS_EXT_SERVER_NAME)) ||
      ((sh->flags & GTLS_SH_FLAG_SESSION_TICKET) != 0 && !offered_ext(c, GTLS_EXT_SESSION_TICKET)) ||
      ((sh->flags & GTLS_SH_FLAG_STATUS_REQUEST) != 0 && !offered_ext(c, GTLS_EXT_STATUS_REQUEST))) {
    /* key_share, pre_shared_key, cookie: 1.3's; anything else unknown or
     * not offered. */
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
  }
  /* RFC 6066 section 8: an empty status_request says a CertificateStatus
   * may follow the Certificate. */
  if ((sh->flags & GTLS_SH_FLAG_STATUS_REQUEST) != 0) {
    result = gtls_msg_parse_sh_status_request(sh->status_request, sh->status_request_len);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    c->status_echoed = 1;
  }
  /* RFC 7627 section 5.2: a client that requires the extension aborts a
   * full handshake without it, with a fatal handshake_failure. */
  if ((sh->flags & GTLS_SH_FLAG_EMS) == 0) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  if (sh->ems_len != 0) {
    return gtls_conn_fail(c, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  }
  c->ems12 = 1; /* the client always offers it */
  /* RFC 5746 section 3.4: missing is a server that may renegotiate
   * insecurely; anything but an empty renegotiated_connection is a
   * handshake failure. */
  if ((sh->flags & GTLS_SH_FLAG_RENEGOTIATION) == 0) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  if (sh->renegotiation_len != 1u || sh->renegotiation[0] != 0) {
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  if ((sh->flags & GTLS_SH_FLAG_POINT_FORMATS) != 0) {
    int uncompressed = 0;

    result = gtls_msg_parse_point_formats(sh->point_formats, sh->point_formats_len,
        &uncompressed);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    if (!uncompressed) {
      return gtls_conn_illegal(c); /* RFC 8422 section 5.2 */
    }
  }
  if ((sh->flags & GTLS_SH_FLAG_ALPN) != 0) {
    const unsigned char * name = NULL;
    size_t name_len = 0;

    result = gtls_msg_parse_alpn_answer(sh->alpn, sh->alpn_len, &name, &name_len);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    if (!offered_alpn(c, name, name_len)) {
      return gtls_conn_illegal(c);
    }
    memcpy(c->alpn_selected, name, name_len);
    c->alpn_selected_len = name_len;
  }
  if ((sh->flags & GTLS_SH_FLAG_SERVER_NAME) != 0) {
    if (sh->server_name_len != 0) {
      return gtls_conn_fail(c, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
    }
    c->sni_acknowledged = 1;
  }
  /* RFC 5077 section 3.2: the server's session_ticket is empty. */
  if ((sh->flags & GTLS_SH_FLAG_SESSION_TICKET) != 0 && sh->session_ticket_len != 0) {
    return gtls_conn_fail(c, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  }
  /* The session id echoed is a resumption of the 1.2 session on offer; any
   * other is a full handshake, which is the fallback. Ours back with no
   * session on offer would resume a session this client never offered. */
  if (sh->session_id_len != 0 && sh->session_id_len == c->session_id_len &&
      gsec_equal(sh->session_id, c->session_id, sh->session_id_len) == GSEC_OK) {
    if (offer12(c) == NULL) {
      return gtls_conn_illegal(c);
    }
    result = accept_resumption12(c, sh, c->offer);
    if (result != GTLS_OK) {
      return result;
    }
  }
  c->ticket12_acked = (sh->flags & GTLS_SH_FLAG_SESSION_TICKET) != 0;
  memcpy(c->sid12, sh->session_id, sh->session_id_len);
  c->sid12_len = sh->session_id_len;
  memcpy(c->server_random, sh->random, GTLS_TLS12_RANDOM_LEN);
  (void)gtls_tls12_suite_params(sh->suite, &hash, NULL, NULL, NULL);
  result = gtls_transcript_select(&c->sec.transcript, hash);
  /* The 1.3 key share and any session on offer have no use under 1.2. */
  gtls_conn_wipe_kx(c);
  gtls_session_free(c->offer);
  c->offer = NULL;
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  if (c->resumed) {
    gtls_conn_raw_drop(c); /* an abbreviated handshake has no CertificateRequest */
  }
  c->suite12 = (GTLS_Tls12Suite)sh->suite;
  c->version = 0x0303u;
  /* Resuming, the server's ChangeCipherSpec and Finished come next, with a
   * NewSessionTicket ahead of them if session_ticket was acknowledged (RFC
   * 5077 section 3.3). */
  c->state = !c->resumed ? GTLS_STATE_WAIT_CERT12
      : c->ticket12_acked ? GTLS_STATE_WAIT_NST12 : GTLS_STATE_WAIT_CCS12;
  return GTLS_OK;
}

static GTLS_Result on_server_hello_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  const unsigned char * body = msg + 4;
  size_t len = msg_len - 4u;
  GTLS_ServerHello sh;
  GTLS_Result result;
  size_t ecdhe_len = 0;
  GTLS_Hash hash;

  if ((c->context->versions & GTLS_VERSION_TLS12) != 0 && c->state == GTLS_STATE_WAIT_SH) {
    /* The version is chosen first: a ServerHello without supported_versions
     * is a 1.2 one, judged by the 1.2 rules (its sentinel included). After a
     * HelloRetryRequest the server has chosen 1.3 already. */
    result = gtls_msg_parse_server_hello(body, len, &c->limits, &sh);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    if ((sh.flags & GTLS_SH_FLAG_VERSION) == 0) {
      return on_server_hello12(c, &sh, msg, msg_len);
    }
    if ((c->context->versions & GTLS_VERSION_TLS13) == 0) {
      /* A 1.2-only hello offers no supported_versions, and an answer to an
       * extension nobody sent is unsupported_extension (RFC 8446 section
       * 4.2). */
      return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
    }
  }
  /* TLS 1.3 from here, a ServerHello or a HelloRetryRequest: no TLS 1.2
   * CertificateVerify will be made, so the bytes kept for one go. */
  gtls_conn_raw_drop(c);
  /* Before anything else is believed: a sentinel here means a 1.2 server
   * answered a 1.3 offer because someone made it say so. */
  if (len >= 34u && gtls_msg_downgrade_sentinel(body + 2) != 0) {
    return gtls_conn_fail(c, GTLS_ERR_DOWNGRADE, GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  result = gtls_msg_parse_server_hello(body, len, &c->limits, &sh);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  if (sh.legacy_version != 0x0303u || sh.compression != 0 ||
      sh.session_id_len != c->session_id_len ||
      gsec_equal(sh.session_id, c->session_id, sh.session_id_len) != GSEC_OK) {
    return gtls_conn_illegal(c);
  }
  if ((sh.flags & GTLS_SH_FLAG_VERSION) == 0) {
    if (c->state == GTLS_STATE_WAIT_SH2) {
      /* After a HelloRetryRequest the version was chosen, and RFC 8446
       * section 4.1.4 makes a change to it an illegal_parameter. */
      return gtls_conn_illegal(c);
    }
    /* No supported_versions: a server that speaks something older. */
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_PROTOCOL_VERSION);
  }
  if (sh.selected_version != 0x0304u) {
    return gtls_conn_illegal(c);
  }
  /* RFC 8446 section 4.2: an extension the client did not send is
   * unsupported_extension, and one it sent that is not specified for this
   * message is illegal_parameter. A pre_shared_key nobody offered in a
   * ServerHello is judged below, by section 4.2.11. */
  if (!sh13_exts_offered(c, &sh)) {
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
  }
  if ((sh.flags & (GTLS_SH_FLAG_UNKNOWN | GTLS_SH_FLAGS_TLS12)) != 0 ||
      (sh.is_hrr && (sh.flags & GTLS_SH_FLAG_PSK) != 0) ||
      (!sh.is_hrr && (sh.flags & GTLS_SH_FLAG_COOKIE) != 0)) {
    return gtls_conn_illegal(c);
  }
  if (!gtls_suite_valid(sh.suite) || !offered_suite(c, sh.suite)) {
    return gtls_conn_illegal(c);
  }
  if (sh.is_hrr) {
    return on_hrr(c, &sh, msg, msg_len, now);
  }
  if (c->retried && sh.suite != (unsigned)c->suite) {
    return gtls_conn_illegal(c);
  }
  if ((sh.flags & GTLS_SH_FLAG_PSK) != 0) {
    /* RFC 8446 section 4.2.11: a PSK that was not offered, an identity out
     * of the range of those offered (one was), and a suite whose hash is not
     * the PSK's are each illegal_parameter. */
    if (sh.psk_identity != 0 || gtls_suite_hash(sh.suite) != offered_hash(c)) {
      return gtls_conn_illegal(c);
    }
    c->resumed = 1;
    resumed_identity(c);
    gtls_client_resumed_revocation(c);
  } else if (c->early_status == GTLS_EARLY_PENDING) {
    reject_early(c); /* early data rides on the PSK; without it there is none */
  }
  if ((sh.flags & GTLS_SH_FLAG_KEY_SHARE) == 0) {
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION);
  }
  if (!share_sent(c, sh.group)) {
    return gtls_conn_illegal(c);
  }
  hash = gtls_suite_hash(sh.suite);
  c->suite = (GTLS_Suite)sh.suite;
  c->group = (GTLS_Group)sh.group;
  result = gtls_conn_shared_secret(c, c->group, sh.key_exchange, sh.key_exchange_len,
      c->scratch.ecdhe, &ecdhe_len);
  if (result == GTLS_ERR_PROTOCOL) {
    return gtls_conn_illegal(c);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR); /* a decapsulation that failed */
  }
  if (!c->retried) {
    result = gtls_transcript_select(&c->sec.transcript, hash);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  if (result == GTLS_OK) {
    const GTLS_Session * psk = c->resumed ? c->offer : NULL;

    /* An offer of early data has the PSK's early stage already, with the
     * traffic secret derived from it; deriving it again would lose that. */
    if (c->early_status != GTLS_EARLY_PENDING) {
      result = psk != NULL
          ? gtls_schedule_early_psk(&c->sec.schedule, hash, psk->psk, psk->psk_len)
          : gtls_schedule_early(&c->sec.schedule, hash);
    }
  }
  if (result == GTLS_OK) {
    result = gtls_schedule_handshake(&c->sec.schedule, c->scratch.ecdhe, ecdhe_len, c->scratch.th);
  }
  gtls_conn_wipe_kx(c);
  /* The offered PSK has done its work, or been passed over. */
  gtls_session_free(c->offer);
  c->offer = NULL;
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->version = 0x0304u;
  c->state = GTLS_STATE_WAIT_EE;
  return GTLS_OK;
}

static GTLS_Result on_server_hello(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = on_server_hello_inner(c, msg, msg_len, now);

  /* The one place the shared secret and the hash are wiped, on every path out. */
  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  return result;
}

/** Extensions an EncryptedExtensions message may carry, RFC 8446 section 4.2. */
static int ee_allowed(unsigned type) {
  switch (type) {
    case GTLS_EXT_SERVER_NAME:
    case GTLS_EXT_MAX_FRAGMENT_LENGTH:
    case GTLS_EXT_SUPPORTED_GROUPS:
    case GTLS_EXT_USE_SRTP:
    case GTLS_EXT_HEARTBEAT:
    case GTLS_EXT_ALPN:
    case GTLS_EXT_CLIENT_CERT_TYPE:
    case GTLS_EXT_SERVER_CERT_TYPE:
    case GTLS_EXT_EARLY_DATA:
    case GTLS_EXT_RECORD_SIZE_LIMIT:
      return 1;
    default:
      return 0;
  }
}

static GTLS_Result on_encrypted_extensions(GTLS_Conn * c,
    const unsigned char * msg, size_t msg_len) {
  GTLS_EncryptedExtensions ee;
  GTLS_Result result;
  size_t i;

  result = gtls_msg_parse_encrypted_extensions(msg + 4, msg_len - 4u,
      &c->limits, &ee);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  for (i = 0; i < ee.ext_count; i++) {
    unsigned type = ee.exts[i].type;

    /* An extension the client did not offer may not be answered, except
     * supported_groups, which a server may send on its own; one it offered
     * that is not specified for EncryptedExtensions is illegal_parameter
     * (RFC 8446 section 4.2). */
    if (type != GTLS_EXT_SUPPORTED_GROUPS && !offered_ext(c, type)) {
      return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
    }
    if (!ee_allowed(type)) {
      return gtls_conn_illegal(c);
    }
  }
  if (ee.has_alpn) {
    if (!offered_alpn(c, ee.alpn, ee.alpn_len)) {
      return gtls_conn_illegal(c);
    }
    memcpy(c->alpn_selected, ee.alpn, ee.alpn_len);
    c->alpn_selected_len = ee.alpn_len;
  }
  c->sni_acknowledged = ee.has_server_name;
  if (ee.has_early_data && c->early_status != GTLS_EARLY_PENDING) {
    /* The hello that counts offered none (it was dropped on a retry). */
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
  }
  if (c->early_status == GTLS_EARLY_PENDING) {
    if (!ee.has_early_data) {
      reject_early(c);
    } else if (c->suite != c->early_suite ||
        c->alpn_selected_len != c->early_alpn_len ||
        gsec_equal(c->alpn_selected, c->early_alpn, c->early_alpn_len) != GSEC_OK) {
      /* Accepted with another suite or protocol than the ticket's (section
       * 4.2.10): the server must not have. (Accepted without the PSK is not
       * asked: the offer is still open only if the ServerHello selected it,
       * and a ServerHello that did not rejected the early data there.) */
      return gtls_conn_illegal(c);
    } else {
      c->early_status = GTLS_EARLY_ACCEPTED;
      (void)gsec_wipe(c->early_sent.data, c->early_sent.cap);
      c->early_sent.len = 0;
    }
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* A resumed handshake authenticates with the PSK: no Certificate follows. */
  c->state = c->resumed ? GTLS_STATE_WAIT_FIN : GTLS_STATE_WAIT_CERT;
  return GTLS_OK;
}

static GTLS_Result on_certificate(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_CertificateMsg cert;
  GTLS_Result result;

  result = gtls_msg_parse_certificate(msg + 4, msg_len - 4u, &c->limits,
      &cert);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  if (cert.context_len != 0) {
    return gtls_conn_illegal(c); /* only a CertificateRequest gives a nonempty one */
  }
  if (cert.count == 0) {
    /* RFC 8446 section 4.4.2: a server's Certificate must not be empty, and
     * the alert for one that is is decode_error. */
    return gtls_conn_fail(c, GTLS_ERR_CERT_INVALID, GTLS_ALERT_DECODE_ERROR);
  }
  if (cert.has_sct || cert.has_unknown_entry_ext) {
    /* signed_certificate_timestamp was not offered, nor anything unnamed;
     * status_request was, and its staples are kept for the check. */
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
  }
  result = gtls_conn_check_peer_chain(c, &cert, now);
  if (result != GTLS_OK) {
    return result;
  }
  /* A well-formed staple is judged only by the revocation check, once the
   * server has proven possession of its key. */
  result = gtls_conn_keep_staples(c, cert.staple, cert.staple_len, cert.count);
  if (result != GTLS_OK) {
    return result;
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->state = GTLS_STATE_WAIT_CV;
  return GTLS_OK;
}

static GTLS_Result on_certificate_verify(GTLS_Conn * c,
    const unsigned char * msg, size_t msg_len) {
  GTLS_CertificateVerifyMsg cv;
  GCERT_X509 leaf;
  unsigned char content[GTLS_CV_CONTENT_MAX];
  unsigned char th[GTLS_HASH_MAX];
  size_t n = 0;
  size_t hlen = gtls_hash_len(gtls_suite_hash((uint32_t)c->suite));
  GTLS_Result result;
  GCERT_Result verdict;

  result = gtls_msg_parse_certificate_verify(msg + 4, msg_len - 4u, &c->limits,
      &cv);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  if (!gtls_cv_scheme_ok(cv.scheme) ||
      !offered_u16(c, GTLS_EXT_SIGNATURE_ALGORITHMS, cv.scheme)) {
    return gtls_conn_illegal(c);
  }
  if (gcert_x509_parse(c->leaf, c->leaf_len, &leaf) != GCERT_OK ||
      !gcert_key_scheme_fits((GCERT_SigScheme)cv.scheme, leaf.key)) {
    return gtls_conn_illegal(c);
  }
  /* RFC 8446 section 4.4.3: the transcript hash through Certificate. */
  result = gtls_transcript_snapshot(&c->sec.transcript,
      gtls_suite_hash((uint32_t)c->suite), th);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  n = gtls_cv_content(1, th, hlen, content);
  verdict = gcert_x509_verify_signature(&leaf, (GCERT_SigScheme)cv.scheme,
      content, n, cv.signature, cv.signature_len);
  if (verdict == GCERT_ERR_OOM) {
    /* Verification allocates (ML-DSA): nothing is known about the signature. */
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (verdict != GCERT_OK) {
    return gtls_conn_fail(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->state = GTLS_STATE_WAIT_FIN;
  return GTLS_OK;
}

/**
 * The server's Finished has verified and its path passed the revocation
 * check (at once, or once the handshake resumed with what the caller
 * fetched): the caller's policy, and then this client's flight.
 */
static GTLS_Result client13_after_check(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  GTLS_Result result;

  result = gtls_conn_run_peer_policy(c);
  if (result != GTLS_OK) {
    return result;
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result == GTLS_OK) {
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  if (result == GTLS_OK) {
    result = gtls_schedule_master(&c->sec.schedule, c->scratch.th);
  }
  /* Accepted early data is ended before the Finished, under the early key,
   * and it is part of what the Finished covers (section 4.5). The application
   * secrets above are over the transcript through the server's Finished. Under
   * QUIC (RFC 9001 section 8.3) nothing ends it here: the transport does, and
   * the Finished covers the transcript without the message. */
  if (result == GTLS_OK && c->early_status == GTLS_EARLY_ACCEPTED &&
      !c->context->omit_end_of_early_data) {
    GTLS_Buf eoed;

    gtls_buf_init(&eoed, c->allocator, 16u);
    result = gtls_msg_build_end_of_early_data(&eoed);
    if (result == GTLS_OK) {
      result = gtls_transcript_update(&c->sec.transcript, eoed.data, eoed.len);
    }
    if (result == GTLS_OK) {
      result = gtls_conn_queue(c, GTLS_EPOCH_EARLY, eoed.data, eoed.len);
      if (result != GTLS_OK) {
        gtls_buf_free(&eoed);
        return result; /* gtls_conn_queue() has already failed the connection */
      }
    }
    gtls_buf_free(&eoed);
    if (result == GTLS_OK && c->mode == GTLS_MODE_STREAM) {
      /* The record that carries it is sealed later, under the early write keys:
       * have them installed before the secret they come from is wiped. */
      result = gtls_stream_pin_early(c);
      if (result != GTLS_OK) {
        return result; /* the installer has already failed the connection */
      }
    }
    /* The early traffic secret has no further use, here or for the caller. */
    (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);
    c->sec.schedule.has_e = 0;
    if (result == GTLS_OK) {
      result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
    }
  }
  /* Asked for a certificate, the client answers after EndOfEarlyData and
   * before its Finished (section 4.4): Certificate, and CertificateVerify
   * when it has a chain. */
  if (result == GTLS_OK && c->cert_requested) {
    result = gtls_client_send_answer(c, now);
    if (result != GTLS_OK) {
      return result; /* the answer has already failed the connection */
    }
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  /* The client's Finished is over the transcript through the server's
   * Finished and this client's answer to a request. */
  if (result == GTLS_OK) {
    result = gtls_finished_verify_data(hash, c->sec.schedule.c_hs, c->scratch.th,
        c->scratch.verify, &c->scratch.mac);
  }
  if (result == GTLS_OK) {
    c->scratch.fin[0] = GTLS_HS_FINISHED;
    c->scratch.fin[1] = 0;
    c->scratch.fin[2] = 0;
    c->scratch.fin[3] = (unsigned char)hlen;
    memcpy(c->scratch.fin + 4, c->scratch.verify, hlen);
    result = gtls_transcript_update(&c->sec.transcript, c->scratch.fin, 4u + hlen);
  }
  /* The resumption secret is over the transcript through this Finished. */
  if (result == GTLS_OK) {
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  if (result == GTLS_OK) {
    result = gtls_schedule_keep_resumption(&c->sec.schedule, c->scratch.th);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_HANDSHAKE, c->scratch.fin, 4u + hlen);
    if (result != GTLS_OK) {
      return result; /* gtls_conn_queue() has already failed the connection */
    }
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (c->cert_requested) {
    /* The answer and this Finished are queued: what it stapled stands. */
    gtls_staples_commit(c, &c->staple_pending);
  }
  c->state = GTLS_STATE_CONNECTED;
  return GTLS_OK;
}

static GTLS_Result on_finished_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  GTLS_Result result;

  result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_finished_check(hash, c->sec.schedule.s_hs, c->scratch.th, msg + 4,
        msg_len - 4u, &c->scratch.mac);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, result == GTLS_ERR_FINISHED
        ? GTLS_ALERT_DECRYPT_ERROR : GTLS_ALERT_INTERNAL_ERROR);
  }
  c->server_finished_read = 1;
  /* The server is authenticated: its path is checked for revocation, and
   * then the caller's policy may still refuse its chain, before anything of
   * this client's goes out. The check may suspend the handshake here for
   * evidence the caller fetches; the rest then runs when it resumes. */
  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);
  if (result != GTLS_OK || gtls_conn_suspended(c)) {
    return result;
  }
  return client13_after_check(c, msg, msg_len, now);
}

/** The temporaries of the server's Finished's handler, wiped on every path out. */
static void finished_wipe(GTLS_Conn * c) {
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);
  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);
}

static GTLS_Result on_finished(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = on_finished_inner(c, msg, msg_len, now);

  /* The one place the temporaries of the handler are wiped, on every path out. */
  finished_wipe(c);
  return result;
}

GTLS_Result gtls_client13_after_revocation(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = client13_after_check(c, msg, msg_len, now);

  finished_wipe(c);
  return result;
}

/* ------------------------------------------------------------- TLS 1.2 */

/** The PRF and transcript hash of the 1.2 suite chosen. */
static GTLS_Hash hash12(const GTLS_Conn * c) {
  GTLS_Hash hash = GTLS_HASH_NONE;

  (void)gtls_tls12_suite_params((uint32_t)c->suite12, &hash, NULL, NULL, NULL);
  return hash;
}

int gtls_tls12_key_fits_suite(uint32_t suite, uint32_t key) {
  /* The ECDHE_ECDSA suites' certificate carries an ECDSA or EdDSA key (RFC
   * 8422 section 5.3); the ECDHE_RSA ones' an RSA key. */
  if (suite == GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ||
      suite == GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ||
      suite == GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256) {
    return key == GCERT_X509_P256 || key == GCERT_X509_P384 || key == GCERT_X509_ED25519;
  }
  return key == GCERT_X509_RSA;
}

static GTLS_Result on_certificate12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_CertificateMsg cert;
  GCERT_X509 leaf;
  GTLS_Result result;
  int fits;

  result = gtls_msg_parse_certificate12(msg + 4, msg_len - 4u, &c->limits, &cert);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  result = gtls_conn_check_peer_chain(c, &cert, now);
  if (result != GTLS_OK) {
    return result;
  }
  if (gcert_x509_parse(c->leaf, c->leaf_len, &leaf) != GCERT_OK) {
    return gtls_conn_fail(c, GTLS_ERR_CERT_INVALID, GTLS_ALERT_BAD_CERTIFICATE);
  }
  /* The suite names the kind of key that signs the ServerKeyExchange. */
  fits = gtls_tls12_key_fits_suite((uint32_t)c->suite12, leaf.key);
  if (!fits) {
    return gtls_conn_fail(c, GTLS_ERR_CERT_INVALID, GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  c->state = GTLS_STATE_WAIT_SKE;
  return GTLS_OK;
}

static GTLS_Result on_certificate_status12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  const unsigned char * response = NULL;
  size_t response_len = 0;
  GTLS_Result result;

  result = gtls_msg_parse_certificate_status(msg + 4, msg_len - 4u, &c->limits,
      &response, &response_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  c->status_seen = 1;
  /* The staple is the leaf's, and is judged only by the revocation check,
   * once the ServerKeyExchange has proven possession of the key. */
  result = gtls_conn_keep_staples(c, &response, &response_len, 1u);
  if (result != GTLS_OK) {
    return result;
  }
  return gtls_conn_absorb(c, msg, msg_len); /* on failure the connection has been failed */
}

static GTLS_Result on_server_key_exchange(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  GTLS_ServerKeyExchange ske;
  GCERT_X509 leaf;
  GTLS_KeyShare share;
  unsigned char content[GTLS_SKE_SIGNED_MAX];
  GTLS_Result result;
  GCERT_Result verdict;
  size_t n;

  result = gtls_msg_parse_server_key_exchange(msg + 4, msg_len - 4u, &c->limits, &ske);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  /* The curve must be one this client offered, and the point must be that
   * curve's, whole and uncompressed (RFC 8422 section 5.4). */
  if ((ske.group != GTLS_GROUP_X25519 && ske.group != GTLS_GROUP_SECP256R1 &&
          ske.group != GTLS_GROUP_SECP384R1) ||
      !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, ske.group)) {
    return gtls_conn_illegal(c);
  }
  if ((ske.group == GTLS_GROUP_X25519 && ske.point_len != 32u) ||
      (ske.group == GTLS_GROUP_SECP256R1 && (ske.point_len != 65u || ske.point[0] != 4u)) ||
      (ske.group == GTLS_GROUP_SECP384R1 && (ske.point_len != 97u || ske.point[0] != 4u))) {
    return gtls_conn_illegal(c);
  }
  /* The scheme must be one this client offered, which is never MD5 or SHA-1
   * (RFC 9155 section 4), and one the leaf's key can make. */
  if (!offered_u16(c, GTLS_EXT_SIGNATURE_ALGORITHMS, ske.scheme)) {
    return gtls_conn_illegal(c);
  }
  if (gcert_x509_parse(c->leaf, c->leaf_len, &leaf) != GCERT_OK ||
      !gcert_key_scheme_fits_tls12((GCERT_SigScheme)ske.scheme, leaf.key)) {
    return gtls_conn_illegal(c);
  }
  /* An ECDSA key must be on a curve the client offered (RFC 8422 section 5.1.3). */
  if ((leaf.key == GCERT_X509_P256 &&
          !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, GTLS_GROUP_SECP256R1)) ||
      (leaf.key == GCERT_X509_P384 &&
          !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, GTLS_GROUP_SECP384R1))) {
    return gtls_conn_illegal(c);
  }
  if (ske.params_len > GTLS_SKE_SIGNED_MAX - 2u * GTLS_TLS12_RANDOM_LEN) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR); /* the parser bounds it */
  }
  /* RFC 5246 section 7.4.3: ClientHello.random, ServerHello.random, params. */
  memcpy(content, c->hello.data + 6, GTLS_TLS12_RANDOM_LEN);
  memcpy(content + GTLS_TLS12_RANDOM_LEN, c->server_random, GTLS_TLS12_RANDOM_LEN);
  memcpy(content + 2u * GTLS_TLS12_RANDOM_LEN, ske.params, ske.params_len);
  n = 2u * GTLS_TLS12_RANDOM_LEN + ske.params_len;
  verdict = gcert_x509_verify_signature_tls12(&leaf, (GCERT_SigScheme)ske.scheme, content, n,
      ske.signature, ske.signature_len);
  if (verdict == GCERT_ERR_OOM) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (verdict != GCERT_OK) {
    return gtls_conn_fail(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);
  }
  /* The client's key on the server's curve, and the premaster secret: the
   * x-coordinate (RFC 8422 section 5.10). */
  result = gtls_conn_gen_share(c, (GTLS_Group)ske.group, &share);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* A key share holds up to a hybrid's 1665 bytes, the ClientKeyExchange's
   * copy an ECDH point's 97: only the curve check above keeps a hybrid out,
   * so the copy is bounded here too rather than by that check alone. */
  if (share.pub_len > sizeof c->kx12_pub) {
    gtls_conn_wipe_kx(c);
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  memcpy(c->kx12_pub, share.pub, share.pub_len);
  c->kx12_pub_len = share.pub_len;
  result = gtls_conn_shared_secret(c, (GTLS_Group)ske.group, ske.point, ske.point_len,
      c->sec.pms12, &c->sec.pms12_len);
  gtls_conn_wipe_kx(c);
  if (result != GTLS_OK) {
    return gtls_conn_illegal(c); /* not a point, or one of small order */
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  c->group = (GTLS_Group)ske.group;
  c->state = GTLS_STATE_WAIT_SHD;
  return GTLS_OK;
}

/**
 * ServerHelloDone, and the client's flight that answers it: the Certificate a
 * CertificateRequest asked for (RFC 5246 section 7.4.6), ClientKeyExchange,
 * the master secret over the session hash (RFC 7627 sections 3 and 4: the
 * transcript through ClientKeyExchange, that Certificate included), the
 * CertificateVerify when a chain went (section 7.4.8), the record keys of
 * both directions, and the client's Finished. The stream layer sends the
 * plaintext messages in the clear, then ChangeCipherSpec, then the Finished
 * under the new keys; the read keys wait for the server's ChangeCipherSpec.
 */
static GTLS_Result client12_after_check(GTLS_Conn * c);

static GTLS_Result on_server_hello_done_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result;

  result = gtls_msg_parse_server_hello_done(msg + 4, msg_len - 4u);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  if (!c->cert_requested) {
    gtls_conn_raw_drop(c); /* no request, so no CertificateVerify to sign */
  }
  /* The server is authenticated: its chain checked and its ServerKeyExchange
   * signed. Its path is checked for revocation, and then the caller's policy
   * may still refuse its chain, before anything of this client's goes out,
   * its certificate included. The check may suspend the handshake here for
   * evidence the caller fetches; the rest then runs when it resumes. */
  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT12, NULL, 0);
  if (result != GTLS_OK || gtls_conn_suspended(c)) {
    return result;
  }
  return client12_after_check(c);
}

/**
 * The server's ServerHelloDone is in and its path passed the revocation
 * check: the caller's policy, then this client's flight.
 */
static GTLS_Result client12_after_check(GTLS_Conn * c) {
  GTLS_Hash hash = hash12(c);
  uint32_t suite = (uint32_t)c->suite12;
  GTLS_Buf cke;
  GTLS_Result result;

  result = gtls_conn_run_peer_policy(c);
  if (result == GTLS_OK) {
    result = gtls_client_send_certificate12(c);
  }
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  gtls_buf_init(&cke, c->allocator, 4u + 1u + GTLS_KX_MAX);
  result = gtls_msg_build_client_key_exchange(c->kx12_pub, c->kx12_pub_len, &cke);
  if (result == GTLS_OK) {
    result = gtls_conn_absorb(c, cke.data, cke.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, cke.data, cke.len);
    if (result != GTLS_OK) {
      gtls_buf_free(&cke);
      return result; /* gtls_conn_queue() has already failed the connection */
    }
  }
  gtls_buf_free(&cke);
  /* The session hash is the transcript through ClientKeyExchange. */
  if (result == GTLS_OK) {
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  if (result == GTLS_OK) {
    result = gtls_tls12_master_secret_in(hash, c->sec.pms12, c->sec.pms12_len, c->scratch.th,
        c->sec.master12, &c->scratch.prf12);
  }
  (void)gsec_wipe(c->sec.pms12, sizeof c->sec.pms12);
  c->sec.pms12_len = 0;
  /* The CertificateVerify comes after ClientKeyExchange, outside the session
   * hash and inside what the Finished covers. */
  if (result == GTLS_OK) {
    result = gtls_client_send_certificate_verify12(c);
    if (result != GTLS_OK) {
      return result; /* the connection has been failed */
    }
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  if (result == GTLS_OK) {
    result = gtls_tls12_traffic_keys_in(suite, c->sec.master12, c->hello.data + 6,
        c->server_random, &c->scratch.keys12, &c->scratch.prf12);
  }
  /* Both directions now, so the key block need not outlive this call. The
   * write keys are used once the ChangeCipherSpec has gone, the read keys
   * once the server's has come; a key-usage limit binds what is sealed. */
  if (result == GTLS_OK) {
    result = gtls_record12_keys_install(&c->sec.wr, suite, &c->scratch.keys12, 1,
        c->limits.max_records_per_key);
  }
  if (result == GTLS_OK) {
    result = gtls_record12_keys_install(&c->sec.rd, suite, &c->scratch.keys12, 0, 0);
  }
  /* The client's Finished, over the transcript through ClientKeyExchange, or
   * through CertificateVerify. */
  if (result == GTLS_OK) {
    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 1, c->scratch.th,
        c->scratch.verify, &c->scratch.prf12);
  }
  if (result == GTLS_OK) {
    c->scratch.fin[0] = GTLS_HS_FINISHED;
    c->scratch.fin[1] = 0;
    c->scratch.fin[2] = 0;
    c->scratch.fin[3] = GTLS_TLS12_VERIFY_LEN;
    memcpy(c->scratch.fin + 4, c->scratch.verify, GTLS_TLS12_VERIFY_LEN);
    result = gtls_transcript_update(&c->sec.transcript, c->scratch.fin,
        4u + GTLS_TLS12_VERIFY_LEN);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_HANDSHAKE, c->scratch.fin, 4u + GTLS_TLS12_VERIFY_LEN);
    if (result != GTLS_OK) {
      return result; /* gtls_conn_queue() has already failed the connection */
    }
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->state = c->ticket12_acked ? GTLS_STATE_WAIT_NST12 : GTLS_STATE_WAIT_CCS12;
  return GTLS_OK;
}

/** The temporaries of the ServerHelloDone's handler, wiped on every path out. */
static void server_hello_done_wipe(GTLS_Conn * c) {
  (void)gsec_wipe(&c->scratch.keys12, sizeof c->scratch.keys12);
  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);
  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
}

static GTLS_Result on_server_hello_done(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = on_server_hello_done_inner(c, msg, msg_len, now);

  /* The one place the temporaries of the handler are wiped, on every path out. */
  server_hello_done_wipe(c);
  return result;
}

GTLS_Result gtls_client12_after_revocation(GTLS_Conn * c, int64_t now) {
  GTLS_Result result;

  (void)now; /* nothing after the check reads the time under 1.2 */
  result = client12_after_check(c);
  server_hello_done_wipe(c);
  return result;
}

/**
 * Add @p s to the sessions the connection holds, taking it: on failure it is
 * freed and the connection failed.
 */
static GTLS_Result keep_session(GTLS_Conn * c, GTLS_Session * s) {
  if (c->session_count == c->session_cap) {
    size_t cap = c->session_cap == 0 ? 4u : 2u * c->session_cap;
    GTLS_Session ** grown = gcu_allocator_calloc(c->allocator, cap, sizeof *grown);

    if (grown == NULL) {
      gtls_session_free(s);
      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
    }
    if (c->session_count != 0) {
      memcpy(grown, c->sessions, c->session_count * sizeof *grown);
    }
    gcu_allocator_free(c->allocator, c->sessions);
    c->sessions = grown;
    c->session_cap = cap;
  }
  c->sessions[c->session_count++] = s;
  return GTLS_OK;
}

/**
 * Record in @p s whether this connection's client authenticated, and the
 * SHA-256 of the certificate it sent, so that a resumption offers the
 * session only from a context that still has that identity and reports it.
 * 0 when the digest could not be made.
 */
static int session_identity(const GTLS_Conn * c, GTLS_Session * s) {
  const GTLS_ServerIdentity * id;

  if (c->cauth != GTLS_CLIENT_AUTH_AUTHENTICATED || c->cauth_identity >= c->context->identity_count) {
    return 1;
  }
  id = &c->context->identities[c->cauth_identity];
  if (gsec_sha256(id->chain, id->chain_len[0], s->client_leaf) != GSEC_OK) {
    return 0;
  }
  s->client_auth = 1;
  return 1;
}

/**
 * 1 when this connection can make a session. Not when the server's path was
 * validated but its earliest notAfter could not be read (a session would be
 * offered past it); not under a configured revocation check before the
 * check has let the path through (or a resumption brought what its session
 * sealed); and not when there is a revocation to seal
 * (GTLS_Conn::rev_seals) with a certificate unidentified. A session without
 * what it should carry is never made; the connection says so
 * (::gtls_conn_ticket_withheld).
 */
static int session_sealable(GTLS_Conn * c) {
  if ((c->peer_has_path && !c->peer_not_after_known) ||
      (c->context->rev_configured && !c->rev_ready) ||
      (c->rev_seals && (c->rev_unidentified || c->rev_id_count == 0))) {
    c->ticket_withheld = 1;
    return 0;
  }
  return 1;
}

/**
 * What @p s seals of the server's path: its earliest notAfter (INT64_MAX
 * when a test's verdict stood in for the path, which has none), this
 * context's revocation fingerprint, and when there is a revocation to seal
 * (a configured check, or one that decided anything from a staple) its
 * bound and identifiers.
 */
static void session_revocation(const GTLS_Conn * c, GTLS_Session * s) {
  const GTLS_Context * x = c->context;

  s->server_not_after = c->peer_not_after_known ? c->peer_not_after : INT64_MAX;
  memcpy(s->rev_fp, x->rev_fp, sizeof s->rev_fp);
  if (c->rev_seals && c->rev_id_count <= GTLS_REV_IDS_MAX) {
    s->rev = 1;
    s->rev_bound = c->rev_bound;
    memcpy(s->rev_ids, c->rev_ids, c->rev_id_count * sizeof c->rev_ids[0]);
    s->rev_id_count = c->rev_id_count;
  }
}

void gtls_client_resumed_revocation(GTLS_Conn * c) {
  const GTLS_Session * o = c->offer;

  if (o == NULL) {
    return;
  }
  c->peer_not_after = o->server_not_after;
  c->peer_not_after_known = o->server_not_after != INT64_MAX;
  c->rev_ready = 1;
  c->rev_seals = o->rev;
  c->rev_unidentified = 0;
  c->rev_bound = o->rev ? o->rev_bound : INT64_MAX;
  c->rev_id_count = o->rev && o->rev_id_count <= GTLS_REV_IDS_MAX ? o->rev_id_count : 0u;
  if (c->rev_id_count != 0) {
    memcpy(c->rev_ids, o->rev_ids, c->rev_id_count * sizeof c->rev_ids[0]);
  }
}

/**
 * A TLS 1.2 session of this connection: its suite, master secret, name and
 * ALPN protocol, and either @p ticket or (with none) the server's session id.
 * NULL when there is no memory for it.
 */
static GTLS_Session * session12(const GTLS_Conn * c, const unsigned char * ticket,
    size_t ticket_len, uint32_t lifetime, int64_t now) {
  GTLS_Session * s = gtls_session_alloc(c->allocator, ticket_len);

  if (s == NULL) {
    return NULL;
  }
  s->version = 0x0303u;
  s->suite = (uint32_t)c->suite12;
  memcpy(s->master12, c->sec.master12, sizeof s->master12);
  s->ems = 1; /* no 1.2 handshake completes without it */
  s->lifetime = lifetime;
  s->received = now;
  memcpy(s->host, c->host, c->host_len);
  s->host_len = c->host_len;
  memcpy(s->alpn, c->alpn_selected, c->alpn_selected_len);
  s->alpn_len = c->alpn_selected_len;
  if (ticket_len != 0) {
    memcpy(s->ticket, ticket, ticket_len);
  } else {
    memcpy(s->sid, c->sid12, c->sid12_len);
    s->sid_len = c->sid12_len;
  }
  if (!session_identity(c, s)) {
    gtls_session_free(s);
    return NULL;
  }
  session_revocation(c, s);
  return s;
}

/**
 * A TLS 1.2 NewSessionTicket (RFC 5077 section 3.3), where the
 * acknowledgement of session_ticket said it would come: ahead of the server's
 * ChangeCipherSpec. Its ticket makes the session this connection gives once
 * the server's Finished verifies; an empty one makes none. A hint of 0 says
 * nothing of the lifetime, which is then a session id's, and no hint is taken
 * past seven days.
 */
static GTLS_Result on_new_session_ticket12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_NewSessionTicket12 t;
  GTLS_Result result;
  uint32_t lifetime;

  result = gtls_msg_parse_new_session_ticket12(msg + 4, msg_len - 4u, &c->limits, &t);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (t.ticket_len != 0 && session_sealable(c)) {
    lifetime = t.lifetime_hint == 0 ? GTLS_SESSION12_ID_LIFETIME
        : t.lifetime_hint < GTLS_TICKET_LIFETIME_MAX ? t.lifetime_hint : GTLS_TICKET_LIFETIME_MAX;
    c->pending12 = session12(c, t.ticket, t.ticket_len, lifetime, now);
    if (c->pending12 == NULL) {
      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
    }
  }
  c->state = GTLS_STATE_WAIT_CCS12;
  return GTLS_OK;
}

/**
 * The client's own Finished of an abbreviated handshake, over the transcript
 * through the server's (RFC 5246 section 7.4.9), queued to go after its
 * ChangeCipherSpec: which is only now, once the server's Finished is read.
 */
static GTLS_Result queue_finished12(GTLS_Conn * c, GTLS_Hash hash) {
  GTLS_Result result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);

  if (result == GTLS_OK) {
    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 1, c->scratch.th,
        c->scratch.verify, &c->scratch.prf12);
  }
  if (result == GTLS_OK) {
    c->scratch.fin[0] = GTLS_HS_FINISHED;
    c->scratch.fin[1] = 0;
    c->scratch.fin[2] = 0;
    c->scratch.fin[3] = GTLS_TLS12_VERIFY_LEN;
    memcpy(c->scratch.fin + 4, c->scratch.verify, GTLS_TLS12_VERIFY_LEN);
    result = gtls_transcript_update(&c->sec.transcript, c->scratch.fin,
        4u + GTLS_TLS12_VERIFY_LEN);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return gtls_conn_queue(c, GTLS_EPOCH_HANDSHAKE, c->scratch.fin, 4u + GTLS_TLS12_VERIFY_LEN);
}

/** The server's Finished, after its ChangeCipherSpec: the handshake is done. */
static GTLS_Result on_finished12_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Hash hash = hash12(c);
  const unsigned char * verify = NULL;
  GTLS_Result result;

  result = gtls_msg_parse_finished(msg + 4, msg_len - 4u, GTLS_TLS12_VERIFY_LEN, &verify);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  /* Over the transcript through the client's Finished. */
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_tls12_finished_check(hash, c->sec.master12, 0, c->scratch.th, verify,
        GTLS_TLS12_VERIFY_LEN, &c->scratch.prf12);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, result == GTLS_ERR_FINISHED
        ? GTLS_ALERT_DECRYPT_ERROR : GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The caller's policy saw the server's chain before this client's flight
   * went (a resumption received none). */
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (c->resumed) {
    result = queue_finished12(c, hash);
    if (result != GTLS_OK) {
      return result; /* the connection has been failed */
    }
  }
  /* The session the connection gives: a new ticket's; or, after a full
   * handshake without one, the session id the server gave, if any. A
   * resumption by id keeps the session the caller already holds. */
  if (c->pending12 != NULL) {
    GTLS_Session * s = c->pending12;

    c->pending12 = NULL;
    result = keep_session(c, s);
  } else if (!c->resumed && c->sid12_len != 0 && session_sealable(c)) {
    GTLS_Session * s = session12(c, NULL, 0, GTLS_SESSION12_ID_LIFETIME, now);

    result = s == NULL ? gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR)
                       : keep_session(c, s);
  }
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  /* Any session has its copy, so nothing here needs the master secret again. */
  (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);
  c->state = GTLS_STATE_CONNECTED;
  return GTLS_OK;
}

static GTLS_Result on_finished12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = on_finished12_inner(c, msg, msg_len, now);

  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);
  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);
  return result;
}

/**
 * Count one HelloRequest in @p count, during the handshake (ignored ones) or
 * after it (refused attempts, which gtls_conn_renegotiation_attempts
 * reports): each costs its sender nothing, so only so many of each are taken.
 */
static GTLS_Result count_hello_request(GTLS_Conn * c, unsigned * count) {
  if (++*count > c->limits.max_renegotiations) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  return GTLS_OK;
}

/**
 * A handshake message on a connected 1.2 connection. Only HelloRequest may
 * come; it is answered with a warning no_renegotiation (RFC 5746 section
 * 4.2, RFC 5246 section 7.2.2), so many times and no more.
 */
static GTLS_Result on_post_handshake12(GTLS_Conn * c, unsigned type,
    const unsigned char * msg, size_t msg_len) {
  GTLS_Result result;

  if (type != GTLS_HS_HELLO_REQUEST) {
    return gtls_conn_unexpected(c);
  }
  result = gtls_msg_parse_hello_request(msg + 4, msg_len - 4u);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  result = count_hello_request(c, &c->renegotiations);
  if (result != GTLS_OK) {
    return result;
  }
  return gtls_stream_refuse_renegotiation(c);
}

/** A message in one of the 1.2 states. */
static GTLS_Result on_message12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  unsigned type = msg[0];

  if (type == GTLS_HS_HELLO_REQUEST && c->state != GTLS_STATE_CONNECTED) {
    /* During the handshake, in every 1.2 state (the server's Finished still
     * to come included), it is ignored and is not part of the transcript
     * (RFC 5246 section 7.4.1.1). It asks for nothing that is not already
     * under way, so it is no renegotiation attempt; ignoring it still costs
     * nothing to send, so the ones ignored have a cap of their own, the same
     * number. Before the ServerHello no version is settled and it is a
     * message no 1.3 state takes: unexpected_message. */
    GTLS_Result result = gtls_msg_parse_hello_request(msg + 4, msg_len - 4u);

    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    return count_hello_request(c, &c->hello_requests_ignored);
  }
  switch (c->state) {
    case GTLS_STATE_WAIT_CERT12:
      if (type != GTLS_HS_CERTIFICATE) {
        return gtls_conn_unexpected(c);
      }
      return on_certificate12(c, msg, msg_len, now);
    case GTLS_STATE_WAIT_SKE:
      /* RFC 6066 section 8: a CertificateStatus comes right after the
       * Certificate, at most once, and only from a server that acknowledged
       * status_request; it may be left out. */
      if (type == GTLS_HS_CERTIFICATE_STATUS && c->status_echoed && !c->status_seen) {
        return on_certificate_status12(c, msg, msg_len);
      }
      if (type != GTLS_HS_SERVER_KEY_EXCHANGE) {
        return gtls_conn_unexpected(c);
      }
      return on_server_key_exchange(c, msg, msg_len);
    case GTLS_STATE_WAIT_SHD:
      /* RFC 5246 section 7.3: a CertificateRequest comes after the
       * ServerKeyExchange and before ServerHelloDone, at most once. */
      if (type == GTLS_HS_CERTIFICATE_REQUEST) {
        return gtls_client_on_certificate_request(c, msg, msg_len);
      }
      if (type != GTLS_HS_SERVER_HELLO_DONE) {
        return gtls_conn_unexpected(c);
      }
      return on_server_hello_done(c, msg, msg_len, now);
    case GTLS_STATE_WAIT_NST12:
      if (type != GTLS_HS_NEW_SESSION_TICKET) {
        return gtls_conn_unexpected(c);
      }
      return on_new_session_ticket12(c, msg, msg_len, now);
    case GTLS_STATE_WAIT_FIN12:
      if (type != GTLS_HS_FINISHED) {
        return gtls_conn_unexpected(c);
      }
      return on_finished12(c, msg, msg_len, now);
    case GTLS_STATE_CONNECTED:
      return on_post_handshake12(c, type, msg, msg_len);
    default:
      /* WAIT_CCS12: the server's ChangeCipherSpec comes next, not a message. */
      return gtls_conn_unexpected(c);
  }
}

/** Keep the session a NewSessionTicket makes. */
static GTLS_Result keep_ticket(GTLS_Conn * c, const GTLS_NewSessionTicket * t, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  GTLS_Session * s;
  GTLS_Result result;

  if (!c->sec.schedule.has_res) {
    /* Only a finished handshake gets here, and it kept the secret. */
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (!session_sealable(c)) {
    return GTLS_OK;
  }
  s = gtls_session_alloc(c->allocator, t->ticket_len);
  if (s == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  s->version = 0x0304u;
  s->suite = (uint32_t)c->suite;
  s->psk_len = gtls_hash_len(hash);
  result = gtls_resumption_psk(hash, c->sec.schedule.res, t->nonce, t->nonce_len, s->psk);
  if (result != GTLS_OK) {
    gtls_session_free(s);
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* A client must not keep a ticket longer than seven days (section 4.6.1). */
  s->lifetime = t->lifetime < GTLS_TICKET_LIFETIME_MAX ? t->lifetime : GTLS_TICKET_LIFETIME_MAX;
  s->age_add = t->age_add;
  s->max_early_data = t->early_data ? t->max_early_data : 0u;
  s->received = now;
  memcpy(s->host, c->host, c->host_len);
  s->host_len = c->host_len;
  memcpy(s->alpn, c->alpn_selected, c->alpn_selected_len);
  s->alpn_len = c->alpn_selected_len;
  memcpy(s->ticket, t->ticket, t->ticket_len);
  if (!session_identity(c, s)) {
    gtls_session_free(s);
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  session_revocation(c, s);
  return keep_session(c, s);
}

static GTLS_Result on_post_handshake(GTLS_Conn * c, unsigned type,
    const unsigned char * msg, size_t msg_len, int64_t now) {
  GTLS_NewSessionTicket t;
  GTLS_Result result;

  /* A server waiting on the answer to its post-handshake request: once the
   * client's Certificate is in, the rest of the answer and nothing else
   * (section 4.6.2); before it, the Certificate or what may come anyway. */
  if (c->role == GTLS_ROLE_SERVER &&
      (gtls_conn_pha_answer_open(c) ||
          (c->pha_state == GTLS_PHA_WAIT_CERT && type == GTLS_HS_CERTIFICATE))) {
    return gtls_server_on_pha_message(c, msg, msg_len, now);
  }
  if (type == GTLS_HS_CERTIFICATE_REQUEST && c->role == GTLS_ROLE_CLIENT) {
    return gtls_client_on_pha_request(c, msg, msg_len, now);
  }
  if (type == GTLS_HS_KEY_UPDATE) {
    if (c->mode == GTLS_MODE_STREAM) {
      return gtls_conn_on_key_update(c, msg, msg_len);
    }
    /* A caller that carries the messages itself (QUIC, RFC 9001 section 6)
     * has its own key update, and this one is not allowed. */
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  if (type != GTLS_HS_NEW_SESSION_TICKET || c->role != GTLS_ROLE_CLIENT) {
    return gtls_conn_unexpected(c);
  }
  if (c->tickets >= c->limits.max_tickets) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  result = gtls_msg_parse_new_session_ticket(msg + 4, msg_len - 4u,
      &c->limits, &t);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  c->tickets++;
  if (t.lifetime == 0) {
    return GTLS_OK; /* the server asks that it be discarded (section 4.6.1) */
  }
  if (t.ticket_len > c->limits.max_ticket_bytes) {
    return GTLS_OK; /* more than this connection keeps: counted, and not kept */
  }
  return keep_ticket(c, &t, now);
}

static GTLS_Result on_message(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  unsigned type = msg[0];

  if (c->version == 0x0303u) {
    return c->role == GTLS_ROLE_CLIENT ? on_message12(c, msg, msg_len, now)
                                       : gtls_server_on_message(c, msg, msg_len, now);
  }
  switch (c->state) {
    case GTLS_STATE_WAIT_SH:
    case GTLS_STATE_WAIT_SH2:
      if (type != GTLS_HS_SERVER_HELLO) {
        return gtls_conn_unexpected(c);
      }
      return on_server_hello(c, msg, msg_len, now);
    case GTLS_STATE_WAIT_EE:
      if (type != GTLS_HS_ENCRYPTED_EXTENSIONS) {
        return gtls_conn_unexpected(c);
      }
      return on_encrypted_extensions(c, msg, msg_len);
    case GTLS_STATE_WAIT_CERT:
      if (type == GTLS_HS_CERTIFICATE_REQUEST) {
        return gtls_client_on_certificate_request(c, msg, msg_len);
      }
      if (type != GTLS_HS_CERTIFICATE) {
        return gtls_conn_unexpected(c);
      }
      return on_certificate(c, msg, msg_len, now);
    case GTLS_STATE_WAIT_CV:
      if (type != GTLS_HS_CERTIFICATE_VERIFY) {
        return gtls_conn_unexpected(c);
      }
      return on_certificate_verify(c, msg, msg_len);
    case GTLS_STATE_WAIT_FIN:
      if (type != GTLS_HS_FINISHED) {
        return gtls_conn_unexpected(c);
      }
      return on_finished(c, msg, msg_len, now);
    case GTLS_STATE_CONNECTED:
      return on_post_handshake(c, type, msg, msg_len, now);
    case GTLS_STATE_S_WAIT_CH:
    case GTLS_STATE_S_WAIT_CH2:
    case GTLS_STATE_S_WAIT_FIN:
    case GTLS_STATE_S_WAIT_EOED:
    case GTLS_STATE_S_WAIT_CERT:
    case GTLS_STATE_S_WAIT_CV:
      return gtls_server_on_message(c, msg, msg_len, now);
    case GTLS_STATE_NEW:
    case GTLS_STATE_FAILED:
    case GTLS_STATE_WAIT_CERT12:
    case GTLS_STATE_WAIT_SKE:
    case GTLS_STATE_WAIT_SHD:
    case GTLS_STATE_WAIT_CCS12:
    case GTLS_STATE_WAIT_FIN12:
    case GTLS_STATE_WAIT_NST12:
    case GTLS_STATE_S_WAIT_CKE:
    case GTLS_STATE_S_WAIT_CCS12:
    case GTLS_STATE_S_WAIT_FIN12:
    case GTLS_STATE_S_WAIT_CERT12:
    case GTLS_STATE_S_WAIT_CV12:
    case GTLS_STATE_COUNT:
      break;
  }
  return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
}

GTLS_Epoch gtls_conn_expected_epoch(GTLS_State state) {
  switch (state) {
    case GTLS_STATE_WAIT_EE:
    case GTLS_STATE_WAIT_CERT:
    case GTLS_STATE_WAIT_CV:
    case GTLS_STATE_WAIT_FIN:
    case GTLS_STATE_S_WAIT_FIN:
    case GTLS_STATE_S_WAIT_CERT:
    case GTLS_STATE_S_WAIT_CV:
    case GTLS_STATE_WAIT_FIN12:   /* TLS 1.2: the handshake's end, under the new keys */
    case GTLS_STATE_S_WAIT_FIN12:
      return GTLS_EPOCH_HANDSHAKE;
    case GTLS_STATE_S_WAIT_EOED:
      return GTLS_EPOCH_EARLY;
    case GTLS_STATE_CONNECTED:
      return GTLS_EPOCH_APPLICATION;
    default:
      return GTLS_EPOCH_INITIAL;
  }
}

static GTLS_Result conn_feed(GTLS_Conn * c, GTLS_Epoch epoch, const void * data,
    size_t len, int64_t unix_time) {
  const unsigned char * p = data;

  if (c == NULL || (data == NULL && len != 0) || (unsigned)epoch >= GTLS_EPOCH_COUNT) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state == GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  if (c->context->omit_end_of_early_data && c->sec.schedule.has_e &&
      c->sec.schedule.stage >= 2) {
    /* Nothing under QUIC ends the early secret by message, so this does: the
     * handshake secrets were derived by an earlier call, which the caller has
     * read the early secret after. */
    (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);
    c->sec.schedule.has_e = 0;
  }
  if (len == 0) {
    return GTLS_OK;
  }
  if (gtls_conn_suspended(c)) {
    /* Waiting for revocation evidence: held unread, in order, and judged
     * once the handshake resumes, as if it had come then. */
    return gtls_conn_hold(c, (unsigned)epoch, p, len);
  }
  if (epoch != gtls_conn_expected_epoch(c->state)) {
    return gtls_conn_unexpected(c);
  }
  while (len > 0) {
    size_t body = 0;
    size_t need;
    size_t take;
    GTLS_Result result;
    GTLS_State before;
    int was_key_update;
    int was_cr;

    if (c->in.len >= 4u) {
      body = ((size_t)c->in.data[1] << 16) | ((size_t)c->in.data[2] << 8) |
          c->in.data[3];
    }
    need = c->in.len < 4u ? 4u - c->in.len : 4u + body - c->in.len;
    take = len < need ? len : need;
    result = gtls_buf_append(&c->in, p, take);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    p += take;
    len -= take;
    if (c->in.len < 4u) {
      continue;
    }
    body = ((size_t)c->in.data[1] << 16) | ((size_t)c->in.data[2] << 8) |
        c->in.data[3];
    if (body > c->limits.max_handshake_message ||
        ((c->state == GTLS_STATE_S_WAIT_CH || c->state == GTLS_STATE_S_WAIT_CH2) &&
            body > c->limits.max_client_hello)) {
      return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
    }
    if (c->in.len < 4u + body) {
      continue;
    }
    /* One whole message. */
    if (c->state != GTLS_STATE_CONNECTED) {
      c->hs_total += c->in.len;
      if (c->hs_total > c->limits.max_handshake_total) {
        return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
      }
    }
    before = c->state;
    was_key_update = c->in.data[0] == GTLS_HS_KEY_UPDATE;
    was_cr = c->in.data[0] == GTLS_HS_CERTIFICATE_REQUEST;
    result = on_message(c, c->in.data, c->in.len, unix_time);
    c->in.len = 0;
    if (result != GTLS_OK) {
      return result;
    }
    if (gtls_conn_suspended(c)) {
      /* The message suspended the handshake for revocation evidence. What
       * follows it in this feed is held with everything fed later, and
       * judged in order once the handshake resumes, by the rule below
       * among the rest. */
      return len > 0 ? gtls_conn_hold(c, (unsigned)epoch, p, len) : GTLS_OK;
    }
    /* A message that moves the keys on, or that ends the first flight,
     * must be the last of its epoch (RFC 8446 section 5.1 and RFC 9001
     * section 4.1.4). Under 1.2 the server's first flight is one epoch, from
     * ServerHello to ServerHelloDone, and ends there: what follows comes
     * after the ChangeCipherSpec; or, with session_ticket acknowledged, after
     * a NewSessionTicket the server sends once it has read the client's
     * flight. A CertificateRequest, which may share a record with the
     * ServerHelloDone after it, does not end it. Resuming, the ServerHello
     * and a NewSessionTicket may share a record, and the ChangeCipherSpec
     * ends it. */
    if (len > 0 && (gtls_conn_expected_epoch(c->state) != gtls_conn_expected_epoch(before) ||
        (before == GTLS_STATE_WAIT_SH && c->version != 0x0303u) || before == GTLS_STATE_WAIT_SH2 ||
        (before == GTLS_STATE_WAIT_SHD && !was_cr) ||
        c->state == GTLS_STATE_WAIT_CCS12 || c->state == GTLS_STATE_S_WAIT_CCS12 ||
        before == GTLS_STATE_S_WAIT_CH || before == GTLS_STATE_S_WAIT_CH2 ||
        (was_key_update && c->mode == GTLS_MODE_STREAM))) {
      return gtls_conn_unexpected(c);
    }
  }
  return GTLS_OK;
}

/** A feed that is not part of the stream interface: the one the callers of the message interface make. */
/** 1 when the connection's context enables TLS 1.2, which has the stream interface only. */
static int stream_only(const GTLS_Conn * c) {
  return (c->context->versions & GTLS_VERSION_TLS12) != 0;
}

GTLS_Result gtls_conn_feed(GTLS_Conn * c, GTLS_Epoch epoch, const void * data,
    size_t len, int64_t unix_time) {
  if (c != NULL && (c->mode == GTLS_MODE_STREAM || stream_only(c))) {
    return GTLS_ERR_INVALID;
  }
  if (c != NULL && c->mode == GTLS_MODE_NONE) {
    c->mode = GTLS_MODE_MESSAGE;
  }
  return conn_feed(c, epoch, data, len, unix_time);
}

GTLS_Result gtls_conn_feed_held(GTLS_Conn * c, GTLS_Epoch epoch, const unsigned char * data,
    size_t len, int64_t now) {
  return conn_feed(c, epoch, data, len, now);
}

/** The stream layer's way in: the same state machine, for a connection in stream mode. */
GTLS_Result gtls_conn_feed_stream(GTLS_Conn * c, GTLS_Epoch epoch,
    const void * data, size_t len, int64_t unix_time) {
  return conn_feed(c, epoch, data, len, unix_time);
}

/* ---------------------------------------------------------------- accessors */

GTLS_Result gtls_conn_pending_output(const GTLS_Conn * c, GTLS_Epoch epoch,
    const unsigned char ** data, size_t * len) {
  if (c == NULL || data == NULL || len == NULL || (unsigned)epoch >= GTLS_EPOCH_COUNT ||
      c->mode == GTLS_MODE_STREAM || stream_only(c)) {
    return GTLS_ERR_INVALID;
  }
  *data = c->out[epoch].data;
  *len = c->out[epoch].len;
  return GTLS_OK;
}

GTLS_Result gtls_conn_consume_output(GTLS_Conn * c, GTLS_Epoch epoch,
    size_t n) {
  if (c == NULL || (unsigned)epoch >= GTLS_EPOCH_COUNT ||
      n > c->out[epoch].len || c->mode == GTLS_MODE_STREAM || stream_only(c)) {
    return GTLS_ERR_INVALID;
  }
  if (c->mode == GTLS_MODE_NONE) {
    c->mode = GTLS_MODE_MESSAGE;
  }
  gtls_buf_consume(&c->out[epoch], n);
  return GTLS_OK;
}

int gtls_conn_is_connected(const GTLS_Conn * c) {
  return c != NULL && c->state == GTLS_STATE_CONNECTED;
}

int gtls_conn_is_failed(const GTLS_Conn * c) {
  return c != NULL && c->state == GTLS_STATE_FAILED;
}

GTLS_Result gtls_conn_failure(const GTLS_Conn * c) {
  return c == NULL ? GTLS_ERR_INVALID
                   : (c->state == GTLS_STATE_FAILED ? c->failure : GTLS_OK);
}

unsigned gtls_conn_alert(const GTLS_Conn * c) {
  return c != NULL && c->state == GTLS_STATE_FAILED ? c->alert : GTLS_ALERT_NONE;
}

GTLS_State gtls_conn_state(const GTLS_Conn * c) {
  return c == NULL ? GTLS_STATE_FAILED : c->state;
}

GTLS_Result gtls_conn_secret(const GTLS_Conn * c, GTLS_Epoch epoch,
    GTLS_Direction direction, void * out, size_t cap, size_t * len) {
  const unsigned char * secret;
  size_t hlen;

  if (c == NULL || len == NULL || (out == NULL && cap != 0) ||
      (direction != GTLS_DIR_WRITE && direction != GTLS_DIR_READ) || stream_only(c)) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  /* The direction is the local one: a client writes with the client's
   * secret and a server with the server's. */
  if (epoch == GTLS_EPOCH_EARLY) {
    /* The early secret is the client's, so the client's write and the
     * server's read are the only ones; and it exists only while early data is
     * on offer or accepted. */
    if (!c->sec.schedule.has_e || (direction == GTLS_DIR_WRITE) != (c->role == GTLS_ROLE_CLIENT)) {
      return GTLS_ERR_INVALID;
    }
    secret = c->sec.schedule.c_e;
  } else if (epoch == GTLS_EPOCH_HANDSHAKE && c->sec.schedule.stage >= 2) {
    secret = (direction == GTLS_DIR_WRITE) == (c->role == GTLS_ROLE_CLIENT)
        ? c->sec.schedule.c_hs : c->sec.schedule.s_hs;
  } else if (epoch == GTLS_EPOCH_APPLICATION && c->sec.schedule.stage >= 3) {
    secret = (direction == GTLS_DIR_WRITE) == (c->role == GTLS_ROLE_CLIENT)
        ? c->sec.schedule.c_ap : c->sec.schedule.s_ap;
  } else {
    return GTLS_ERR_INVALID;
  }
  hlen = c->sec.schedule.hlen;
  if (cap < hlen) {
    return GTLS_ERR_LIMIT;
  }
  memcpy(out, secret, hlen);
  *len = hlen;
  return GTLS_OK;
}

/** 1 once the suite and group are settled: ServerHello accepted, or sent. */
static int negotiated(const GTLS_Conn * c) {
  switch (c->state) {
    case GTLS_STATE_WAIT_EE:
    case GTLS_STATE_WAIT_CERT:
    case GTLS_STATE_WAIT_CV:
    case GTLS_STATE_WAIT_FIN:
    case GTLS_STATE_CONNECTED:
    case GTLS_STATE_S_WAIT_FIN:
    case GTLS_STATE_S_WAIT_EOED:
    case GTLS_STATE_S_WAIT_CERT:
    case GTLS_STATE_S_WAIT_CV:
    case GTLS_STATE_WAIT_CERT12:
    case GTLS_STATE_WAIT_SKE:
    case GTLS_STATE_WAIT_SHD:
    case GTLS_STATE_WAIT_CCS12:
    case GTLS_STATE_WAIT_FIN12:
    case GTLS_STATE_WAIT_NST12:
    case GTLS_STATE_S_WAIT_CKE:
    case GTLS_STATE_S_WAIT_CCS12:
    case GTLS_STATE_S_WAIT_FIN12:
    case GTLS_STATE_S_WAIT_CERT12:
    case GTLS_STATE_S_WAIT_CV12:
      return 1;
    default:
      return 0;
  }
}

uint16_t gtls_conn_version(const GTLS_Conn * c) {
  /* Set as a client accepts the ServerHello and as a server begins to build
   * it, never before: so a server's signer (the sign_fn seam), called while
   * the flight is built, reads the version it signs for. */
  return c != NULL && c->state != GTLS_STATE_FAILED ? c->version : 0u;
}

uint16_t gtls_conn_suite(const GTLS_Conn * c) {
  if (c == NULL || !negotiated(c)) {
    return 0;
  }
  return (uint16_t)(c->version == 0x0303u ? (unsigned)c->suite12 : (unsigned)c->suite);
}

GTLS_Group gtls_conn_group(const GTLS_Conn * c) {
  return c != NULL && negotiated(c) ? c->group : GTLS_GROUP_NONE;
}

GTLS_Result gtls_conn_alpn(const GTLS_Conn * c, const unsigned char ** protocol,
    size_t * len) {
  if (c == NULL || protocol == NULL || len == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->alpn_selected_len == 0) {
    *protocol = NULL;
    *len = 0;
  } else {
    *protocol = c->alpn_selected;
    *len = c->alpn_selected_len;
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_server_name_acknowledged(const GTLS_Conn * c, int * out) {
  if (c == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  *out = c->sni_acknowledged;
  return GTLS_OK;
}

int gtls_conn_retried(const GTLS_Conn * c) {
  return c != NULL && c->retried;
}

uint32_t gtls_conn_renegotiation_attempts(const GTLS_Conn * c) {
  return c == NULL ? 0u : (uint32_t)c->renegotiations;
}

int gtls_conn_extended_master_secret(const GTLS_Conn * c) {
  return gtls_conn_is_connected(c) &&
      (c->version == 0x0304u || (c->version == 0x0303u && c->ems12));
}

GTLS_Result gtls_conn_peer_certificate(const GTLS_Conn * c,
    const unsigned char ** der, size_t * len) {
  if (c == NULL || der == NULL || len == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  /* The certificate is trusted only once CertificateVerify and Finished have
   * both passed, or, for a client's identity a TLS 1.3 server resumed, once
   * the binder and the policy callback have (so early data has an owner). */
  if ((c->state != GTLS_STATE_CONNECTED && !gtls_conn_identity_known(c)) ||
      gtls_conn_pha_unreported(c)) {
    /* ... and a chain answering a post-handshake request once its
     * CertificateVerify, Finished, revocation check and the policy have
     * passed. */
    *der = NULL;
    *len = 0;
    return GTLS_OK;
  }
  *der = c->leaf;
  *len = c->leaf_len;
  return GTLS_OK;
}

int gtls_conn_ticket_withheld(const GTLS_Conn * c) {
  return c != NULL && c->ticket_withheld;
}

/* ------------------------------------------------------------------- tests */

GTLS_Result gtls_conn_debug_secret(const GTLS_Conn * c, GTLS_SecretId id,
    void * out, size_t cap, size_t * len) {
  const unsigned char * s;

  if (c == NULL || out == NULL || len == NULL) {
    return GTLS_ERR_INVALID;
  }
  switch (id) {
    case GTLS_SECRET_EARLY: s = c->sec.schedule.early; break;
    case GTLS_SECRET_HANDSHAKE: s = c->sec.schedule.handshake; break;
    case GTLS_SECRET_MASTER: s = c->sec.schedule.master; break;
    case GTLS_SECRET_CLIENT_HS: s = c->sec.schedule.c_hs; break;
    case GTLS_SECRET_SERVER_HS: s = c->sec.schedule.s_hs; break;
    case GTLS_SECRET_CLIENT_AP: s = c->sec.schedule.c_ap; break;
    case GTLS_SECRET_CLIENT_EARLY: s = c->sec.schedule.c_e; break;
    case GTLS_SECRET_SERVER_AP: s = c->sec.schedule.s_ap; break;
    default: return GTLS_ERR_INVALID;
  }
  if (cap < c->sec.schedule.hlen || c->sec.schedule.hlen == 0) {
    return GTLS_ERR_LIMIT;
  }
  memcpy(out, s, c->sec.schedule.hlen);
  *len = c->sec.schedule.hlen;
  return GTLS_OK;
}

static unsigned or_bytes(const void * mem, size_t n) {
  const unsigned char * p = mem;
  unsigned acc = 0;
  size_t i;

  for (i = 0; i < n; i++) {
    acc |= p[i];
  }
  return acc;
}

int gtls_conn_scratch_is_wiped(const GTLS_Conn * c) {
  if (c == NULL) {
    return 1;
  }
  /* The work areas that sit inside the secrets, which a live connection fills
   * with keys: the schedule's "derived" secret and the record keys' nonces. */
  return (or_bytes(&c->scratch, sizeof c->scratch) |
      (c->rec_scratch != NULL ? or_bytes(c->rec_scratch, GTLS_RECORD_CIPHERTEXT_MAX) : 0u) |
      or_bytes(c->sec.schedule.derived, sizeof c->sec.schedule.derived) |
      or_bytes(c->sec.rd.nonce, sizeof c->sec.rd.nonce) |
      or_bytes(c->sec.wr.nonce, sizeof c->sec.wr.nonce)) == 0;
}

int gtls_conn_secrets_are_wiped(const GTLS_Conn * c) {
  if (c == NULL) {
    return 1;
  }
  return or_bytes(&c->sec, sizeof c->sec) == 0 && c->mlkem_dk == NULL &&
      gtls_conn_scratch_is_wiped(c);
}

GTLS_Result gtls_conn_debug_transcript(const GTLS_Conn * c, void * out,
    size_t cap, size_t * len) {
  GTLS_Hash hash;

  if (c == NULL || out == NULL || len == NULL) {
    return GTLS_ERR_INVALID;
  }
  hash = c->sec.transcript.hash;
  if (hash == GTLS_HASH_NONE) {
    hash = GTLS_HASH_SHA256;
  }
  if (cap < gtls_hash_len(hash)) {
    return GTLS_ERR_LIMIT;
  }
  *len = gtls_hash_len(hash);
  return gtls_transcript_snapshot(&c->sec.transcript, hash, out);
}
