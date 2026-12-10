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
 * @file msg.c
 *
 * Handshake message encoding and decoding. RFC 8446 section 4, with
 * RFC 6066 (server_name), RFC 7301 (ALPN) and RFC 7685 (padding).
 */

#include <ghoti.io/tls/macros.h>

#include "msg_internal.h"

#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

/* ------------------------------------------------------------------ buffer */

void gtls_buf_init(GTLS_Buf * b, const GTLS_Allocator * allocator, size_t max) {
  memset(b, 0, sizeof *b);
  b->allocator = allocator != NULL ? allocator : gcu_allocator_default();
  b->max = max;
  b->err = GTLS_OK;
}

/* A buffer may hold handshake plaintext (a protected message, the hello),
 * application data or a key's material, so every block a buffer lets go of
 * is wiped first: when it is freed, and when a growth moves it. */
void gtls_buf_free(GTLS_Buf * b) {
  if (b != NULL && b->data != NULL) {
    (void)gsec_wipe(b->data, b->cap);
    gcu_allocator_free(b->allocator, b->data);
  }
  if (b != NULL) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
  }
}

GTLS_Result gtls_buf_append(GTLS_Buf * b, const void * data, size_t n) {
  if (b->err != GTLS_OK) {
    return b->err;
  }
  if (n == 0) {
    return GTLS_OK;
  }
  if (n > b->max - b->len) {
    b->err = GTLS_ERR_LIMIT;
    return b->err;
  }
  if (b->len + n > b->cap) {
    size_t want = b->cap == 0 ? 256u : b->cap;
    unsigned char * grown;

    while (want < b->len + n) {
      want *= 2u;
    }
    if (want > b->max) {
      want = b->max;
    }
    grown = gcu_allocator_malloc(b->allocator, want);
    if (grown == NULL) {
      b->err = GTLS_ERR_OOM;
      return b->err;
    }
    if (b->data != NULL) {
      memcpy(grown, b->data, b->len);
      (void)gsec_wipe(b->data, b->cap);
      gcu_allocator_free(b->allocator, b->data);
    }
    b->data = grown;
    b->cap = want;
  }
  memcpy(b->data + b->len, data, n);
  b->len += n;
  return GTLS_OK;
}

GTLS_Result gtls_buf_reserve(GTLS_Buf * b, size_t n) {
  unsigned char * room;

  if (b->err != GTLS_OK) {
    return b->err;
  }
  if (n > b->max) {
    b->err = GTLS_ERR_LIMIT;
    return b->err;
  }
  if (n <= b->cap) {
    return GTLS_OK;
  }
  room = gcu_allocator_calloc(b->allocator, 1, n);
  if (room == NULL) {
    b->err = GTLS_ERR_OOM;
    return b->err;
  }
  if (b->len != 0) {
    memcpy(room, b->data, b->len);
  }
  if (b->data != NULL) {
    (void)gsec_wipe(b->data, b->cap);
    gcu_allocator_free(b->allocator, b->data);
  }
  b->data = room;
  b->cap = n;
  return GTLS_OK;
}

void gtls_buf_u8(GTLS_Buf * b, unsigned v) {
  unsigned char c = (unsigned char)v;
  (void)gtls_buf_append(b, &c, 1);
}

void gtls_buf_u16(GTLS_Buf * b, unsigned v) {
  unsigned char c[2];
  c[0] = (unsigned char)(v >> 8);
  c[1] = (unsigned char)v;
  (void)gtls_buf_append(b, c, 2);
}

void gtls_buf_u24(GTLS_Buf * b, unsigned v) {
  unsigned char c[3];
  c[0] = (unsigned char)(v >> 16);
  c[1] = (unsigned char)(v >> 8);
  c[2] = (unsigned char)v;
  (void)gtls_buf_append(b, c, 3);
}

void gtls_buf_consume(GTLS_Buf * b, size_t n) {
  if (n >= b->len) {
    b->len = 0;
    return;
  }
  memmove(b->data, b->data + n, b->len - n);
  b->len -= n;
}

size_t gtls_buf_begin(GTLS_Buf * b, unsigned width) {
  static const unsigned char zeros[3] = {0, 0, 0};
  size_t at = b->len;
  (void)gtls_buf_append(b, zeros, width);
  return at;
}

void gtls_buf_end(GTLS_Buf * b, size_t offset, unsigned width) {
  size_t n;
  size_t limit = width == 1u ? 0xffu : width == 2u ? 0xffffu : 0xffffffu;

  if (b->err != GTLS_OK) {
    return;
  }
  n = b->len - offset - width;
  if (n > limit) {
    b->err = GTLS_ERR_LIMIT;
    return;
  }
  if (width == 3u) {
    b->data[offset] = (unsigned char)(n >> 16);
    b->data[offset + 1] = (unsigned char)(n >> 8);
    b->data[offset + 2] = (unsigned char)n;
  } else if (width == 2u) {
    b->data[offset] = (unsigned char)(n >> 8);
    b->data[offset + 1] = (unsigned char)n;
  } else {
    b->data[offset] = (unsigned char)n;
  }
}

/* ------------------------------------------------------------------ reader */

void gtls_reader_init(GTLS_Reader * r, const void * data, size_t len) {
  r->p = data;
  r->len = len;
  r->pos = 0;
}

size_t gtls_reader_left(const GTLS_Reader * r) {
  return r->len - r->pos;
}

GTLS_Result gtls_reader_bytes(GTLS_Reader * r, size_t n,
    const unsigned char ** out) {
  if (n > r->len - r->pos) {
    return GTLS_ERR_CORRUPT;
  }
  *out = r->p + r->pos;
  r->pos += n;
  return GTLS_OK;
}

GTLS_Result gtls_reader_u8(GTLS_Reader * r, unsigned * v) {
  const unsigned char * p;
  GTLS_Result result = gtls_reader_bytes(r, 1, &p);

  if (result == GTLS_OK) {
    *v = p[0];
  }
  return result;
}

GTLS_Result gtls_reader_u16(GTLS_Reader * r, unsigned * v) {
  const unsigned char * p;
  GTLS_Result result = gtls_reader_bytes(r, 2, &p);

  if (result == GTLS_OK) {
    *v = ((unsigned)p[0] << 8) | p[1];
  }
  return result;
}

GTLS_Result gtls_reader_u24(GTLS_Reader * r, unsigned * v) {
  const unsigned char * p;
  GTLS_Result result = gtls_reader_bytes(r, 3, &p);

  if (result == GTLS_OK) {
    *v = ((unsigned)p[0] << 16) | ((unsigned)p[1] << 8) | p[2];
  }
  return result;
}

GTLS_Result gtls_reader_vector(GTLS_Reader * r, unsigned width, size_t min,
    size_t max, GTLS_Reader * sub) {
  unsigned n = 0;
  const unsigned char * p;
  GTLS_Result result;

  if (width == 1u) {
    result = gtls_reader_u8(r, &n);
  } else if (width == 2u) {
    result = gtls_reader_u16(r, &n);
  } else {
    result = gtls_reader_u24(r, &n);
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (n < min || (max != 0 && n > max)) {
    return GTLS_ERR_CORRUPT;
  }
  result = gtls_reader_bytes(r, n, &p);
  if (result != GTLS_OK) {
    return result;
  }
  gtls_reader_init(sub, p, n);
  return GTLS_OK;
}

GTLS_Result gtls_reader_end(const GTLS_Reader * r) {
  return r->pos == r->len ? GTLS_OK : GTLS_ERR_CORRUPT;
}

/* -------------------------------------------------------------- extensions */

GTLS_Result gtls_msg_extensions(GTLS_Reader * r, uint32_t max_ext,
    GTLS_Ext * out, size_t * count) {
  GTLS_Reader block;
  size_t n = 0;
  size_t i;
  GTLS_Result result = gtls_reader_vector(r, 2, 0, 0, &block);

  if (result != GTLS_OK) {
    return result;
  }
  if (max_ext > GTLS_EXT_MAX) {
    max_ext = GTLS_EXT_MAX;
  }
  while (gtls_reader_left(&block) != 0) {
    unsigned type;
    GTLS_Reader body;

    result = gtls_reader_u16(&block, &type);
    if (result == GTLS_OK) {
      result = gtls_reader_vector(&block, 2, 0, 0, &body);
    }
    if (result != GTLS_OK) {
      return result;
    }
    if (n >= max_ext) {
      return GTLS_ERR_LIMIT;
    }
    for (i = 0; i < n; i++) {
      if (out[i].type == type) {
        return GTLS_ERR_PROTOCOL;
      }
    }
    out[n].type = (uint16_t)type;
    out[n].data = body.p;
    out[n].len = body.len;
    n++;
  }
  *count = n;
  return GTLS_OK;
}

const GTLS_Ext * gtls_msg_find_ext(const GTLS_Ext * exts, size_t count,
    unsigned type) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (exts[i].type == type) {
      return &exts[i];
    }
  }
  return NULL;
}

/* ------------------------------------------------------------- ClientHello */

static void ext_begin(GTLS_Buf * b, unsigned type, size_t * at) {
  gtls_buf_u16(b, type);
  *at = gtls_buf_begin(b, 2);
}

/**
 * RFC 7685: a ClientHello of 256 to 511 bytes upsets some servers. @p extra
 * is what will follow the padding (a pre_shared_key must be the last
 * extension, so the padding goes before it).
 */
static void pad_hello(GTLS_Buf * b, size_t extra) {
  size_t total;
  size_t data;
  size_t at;
  unsigned char zeros[512];

  if (b->err != GTLS_OK) {
    return;
  }
  total = b->len + extra;
  if (total < 256u || total > 511u) {
    return;
  }
  data = total <= 508u ? 512u - total - 4u : 0u;
  memset(zeros, 0, sizeof zeros);
  ext_begin(b, GTLS_EXT_PADDING, &at);
  (void)gtls_buf_append(b, zeros, data);
  gtls_buf_end(b, at, 2);
}

/** The bytes a pre_shared_key extension offering @p p takes, header included. */
static size_t psk_ext_size(const GTLS_PskParams * p) {
  return p == NULL ? 0u : 4u + 2u + (2u + p->identity_len + 4u) + 2u + (1u + p->binder_len);
}

/** psk_key_exchange_modes offering psk_dhe_ke alone (section 4.2.9). */
static void write_psk_modes(GTLS_Buf * b) {
  size_t at;

  ext_begin(b, GTLS_EXT_PSK_KEY_EXCHANGE_MODES, &at);
  gtls_buf_u8(b, 1);
  gtls_buf_u8(b, 1);
  gtls_buf_end(b, at, 2);
}

/** pre_shared_key with one identity and a zero binder, to be filled in place. */
static void write_psk(GTLS_Buf * b, const GTLS_PskParams * p) {
  size_t at;
  size_t ids;
  size_t binders;
  unsigned char zeros[GTLS_HASH_MAX];

  memset(zeros, 0, sizeof zeros);
  ext_begin(b, GTLS_EXT_PRE_SHARED_KEY, &at);
  ids = gtls_buf_begin(b, 2);
  gtls_buf_u16(b, (unsigned)p->identity_len);
  (void)gtls_buf_append(b, p->identity, p->identity_len);
  gtls_buf_u16(b, (unsigned)(p->obfuscated_age >> 16));
  gtls_buf_u16(b, (unsigned)(p->obfuscated_age & 0xffffu));
  gtls_buf_end(b, ids, 2);
  binders = gtls_buf_begin(b, 2);
  gtls_buf_u8(b, (unsigned)p->binder_len);
  (void)gtls_buf_append(b, zeros, p->binder_len);
  gtls_buf_end(b, binders, 2);
  gtls_buf_end(b, at, 2);
}

/**
 * Fix the three header lengths of a ClientHello once its end is known, after
 * the padding and then the pre_shared_key (which has to be last).
 */
static void finish_hello(GTLS_Buf * b, size_t ext_at, const GTLS_PskParams * psk) {
  pad_hello(b, psk_ext_size(psk));
  if (psk != NULL) {
    write_psk(b, psk);
  }
  gtls_buf_end(b, ext_at, 2);
  if (b->err == GTLS_OK) {
    size_t body = b->len - 4u;
    b->data[1] = (unsigned char)(body >> 16);
    b->data[2] = (unsigned char)(body >> 8);
    b->data[3] = (unsigned char)body;
  }
}

/** One KeyShareEntry (RFC 8446 section 4.2.8). */
static void write_share_entry(GTLS_Buf * b, const GTLS_KeyShare * share) {
  gtls_buf_u16(b, share->group);
  gtls_buf_u16(b, (unsigned)share->pub_len);
  (void)gtls_buf_append(b, share->pub, share->pub_len);
}

/** key_share with @p share and, when it is not NULL, @p share2 after it. */
static void write_key_share(GTLS_Buf * b, const GTLS_KeyShare * share,
    const GTLS_KeyShare * share2) {
  size_t at;
  size_t list;

  ext_begin(b, GTLS_EXT_KEY_SHARE, &at);
  list = gtls_buf_begin(b, 2);
  write_share_entry(b, share);
  if (share2 != NULL) {
    write_share_entry(b, share2);
  }
  gtls_buf_end(b, list, 2);
  gtls_buf_end(b, at, 2);
}

/** A signature_algorithms or signature_algorithms_cert extension listing @p count schemes. */
static void write_schemes(GTLS_Buf * b, unsigned type,
    const GCERT_SigScheme * schemes, size_t count) {
  size_t at;
  size_t list;
  size_t i;

  ext_begin(b, type, &at);
  list = gtls_buf_begin(b, 2);
  for (i = 0; i < count; i++) {
    gtls_buf_u16(b, (unsigned)schemes[i]);
  }
  gtls_buf_end(b, list, 2);
  gtls_buf_end(b, at, 2);
}

/**
 * The extensions a client offering TLS 1.2 sends: ec_point_formats
 * with uncompressed alone (RFC 8422 section 5.1.2; RFC 9325 section 4.2.1),
 * an empty extended_master_secret (RFC 7627 section 5.1),
 * renegotiation_info with an empty renegotiated_connection (RFC 5746 section
 * 3.4), which is never anything else because nothing here renegotiates; and
 * when asked, session_ticket (RFC 5077 section 3.2), holding the ticket of a
 * session to resume or empty to ask for one.
 */
static void write_tls12_exts(GTLS_Buf * b, int session_ticket, const unsigned char * ticket,
    size_t ticket_len) {
  size_t at;

  ext_begin(b, GTLS_EXT_EC_POINT_FORMATS, &at);
  gtls_buf_u8(b, 1);
  gtls_buf_u8(b, GTLS_POINT_FORMAT_UNCOMPRESSED);
  gtls_buf_end(b, at, 2);
  ext_begin(b, GTLS_EXT_EXTENDED_MASTER_SECRET, &at);
  gtls_buf_end(b, at, 2);
  ext_begin(b, GTLS_EXT_RENEGOTIATION_INFO, &at);
  gtls_buf_u8(b, 0);
  gtls_buf_end(b, at, 2);
  if (session_ticket) {
    ext_begin(b, GTLS_EXT_SESSION_TICKET, &at);
    (void)gtls_buf_append(b, ticket, ticket_len);
    gtls_buf_end(b, at, 2);
  }
}

GTLS_Result gtls_msg_build_client_hello(const GTLS_HelloParams * p,
    GTLS_Buf * out) {
  size_t at;
  size_t list;
  size_t ext_at;
  size_t i;
  int v13;
  int v12;

  if (p == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  v13 = (p->versions & GTLS_VERSION_TLS13) != 0;
  v12 = (p->versions & GTLS_VERSION_TLS12) != 0;
  if ((p->versions & ~(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12)) != 0 ||
      (!v13 && !v12) ||
      (v13 && (p->suites == NULL || p->suite_count == 0)) ||
      (v12 && (p->tls12_suites == NULL || p->tls12_suite_count == 0)) ||
      (!v13 && (p->psk != NULL || p->early_data)) ||
      p->groups == NULL || p->group_count == 0 || p->sig_algs == NULL ||
      p->sig_alg_count == 0 || p->session_id_len > 32u ||
      (p->ticket == NULL && p->ticket_len != 0) || p->ticket_len > 0xffffu ||
      (p->session_ticket && !v12) || (p->ticket_len != 0 && (!p->session_ticket || p->psk != NULL)) ||
      (p->sig_algs_cert == NULL && p->sig_alg_cert_count != 0) ||
      (p->host == NULL && p->host_len != 0) ||
      (p->early_data && p->psk == NULL) || (p->post_handshake_auth && !v13) ||
      (p->psk != NULL && (p->psk->identity == NULL || p->psk->identity_len == 0 ||
          p->psk->identity_len > 0xffffu || p->psk->binder_len < 32u ||
          p->psk->binder_len > GTLS_HASH_MAX))) {
    return GTLS_ERR_INVALID;
  }
  gtls_buf_u8(out, GTLS_HS_CLIENT_HELLO);
  gtls_buf_u24(out, 0);
  gtls_buf_u16(out, 0x0303);
  (void)gtls_buf_append(out, p->random, 32);
  gtls_buf_u8(out, (unsigned)p->session_id_len);
  (void)gtls_buf_append(out, p->session_id, p->session_id_len);
  gtls_buf_u16(out, (unsigned)(2u * ((v13 ? p->suite_count : 0u) +
      (v12 ? p->tls12_suite_count : 0u))));
  for (i = 0; v13 && i < p->suite_count; i++) {
    gtls_buf_u16(out, (unsigned)p->suites[i]);
  }
  for (i = 0; v12 && i < p->tls12_suite_count; i++) {
    gtls_buf_u16(out, (unsigned)p->tls12_suites[i]);
  }
  gtls_buf_u8(out, 1);
  gtls_buf_u8(out, 0);
  ext_at = gtls_buf_begin(out, 2);

  if (p->host != NULL && p->host_len != 0) {
    ext_begin(out, GTLS_EXT_SERVER_NAME, &at);
    list = gtls_buf_begin(out, 2);
    gtls_buf_u8(out, 0); /* host_name */
    gtls_buf_u16(out, (unsigned)p->host_len);
    (void)gtls_buf_append(out, p->host, p->host_len);
    gtls_buf_end(out, list, 2);
    gtls_buf_end(out, at, 2);
  }
  if (p->status_request) {
    GTLS_Result built;

    ext_begin(out, GTLS_EXT_STATUS_REQUEST, &at);
    built = gtls_msg_build_status_request(NULL, 0, NULL, 0, out);
    if (built != GTLS_OK) {
      return built;
    }
    gtls_buf_end(out, at, 2);
  }
  ext_begin(out, GTLS_EXT_SUPPORTED_GROUPS, &at);
  list = gtls_buf_begin(out, 2);
  for (i = 0; i < p->group_count; i++) {
    gtls_buf_u16(out, (unsigned)p->groups[i]);
  }
  gtls_buf_end(out, list, 2);
  gtls_buf_end(out, at, 2);

  write_schemes(out, GTLS_EXT_SIGNATURE_ALGORITHMS, p->sig_algs, p->sig_alg_count);
  if (p->sig_alg_cert_count != 0) {
    write_schemes(out, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, p->sig_algs_cert,
        p->sig_alg_cert_count);
  }

  if (p->alpn_len != 0) {
    ext_begin(out, GTLS_EXT_ALPN, &at);
    list = gtls_buf_begin(out, 2);
    (void)gtls_buf_append(out, p->alpn, p->alpn_len);
    gtls_buf_end(out, list, 2);
    gtls_buf_end(out, at, 2);
  }
  if (v13) {
    /* A 1.2-only client sends no supported_versions (RFC 8446 section 4.2.1
     * defines it for negotiating 1.3), and so looks like any 1.2 client. */
    ext_begin(out, GTLS_EXT_SUPPORTED_VERSIONS, &at);
    gtls_buf_u8(out, v12 ? 4u : 2u);
    gtls_buf_u16(out, 0x0304);
    if (v12) {
      gtls_buf_u16(out, 0x0303);
    }
    gtls_buf_end(out, at, 2);
    write_key_share(out, &p->share, p->share2);
  }
  if (v12) {
    write_tls12_exts(out, p->session_ticket, p->ticket, p->ticket_len);
  }
  if (v13) {
    /* Every 1.3 hello names its mode, not only one that offers a PSK: a
     * server SHOULD NOT send a ticket for a mode the client did not
     * advertise (RFC 8446 section 4.2.9), so without it the first
     * connection gets no session to resume. */
    write_psk_modes(out);
  }
  if (p->early_data) {
    ext_begin(out, GTLS_EXT_EARLY_DATA, &at);
    gtls_buf_end(out, at, 2);
  }
  if (p->post_handshake_auth) {
    ext_begin(out, GTLS_EXT_POST_HANDSHAKE_AUTH, &at);
    gtls_buf_end(out, at, 2);
  }
  finish_hello(out, ext_at, p->psk);
  return out->err;
}

GTLS_Result gtls_msg_parse_client_hello(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_ClientHello * out) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_ClientHello h;
  unsigned n;
  const unsigned char * p;
  GTLS_Result result;

  memset(&h, 0, sizeof h);
  gtls_reader_init(&r, body, len);
  result = gtls_reader_u16(&r, &h.legacy_version);
  if (result == GTLS_OK) {
    result = gtls_reader_bytes(&r, 32, &h.random);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 1, 0, 32, &v);
    h.session_id = v.p;
    h.session_id_len = v.len;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 2, 0, &v);
    h.suites = v.p;
    h.suites_len = v.len;
    if (result == GTLS_OK && (v.len & 1u) != 0) {
      result = GTLS_ERR_CORRUPT;
    }
  }
  if (result == GTLS_OK) {
    result = gtls_reader_u8(&r, &n);
  }
  if (result == GTLS_OK) {
    result = n == 0 ? GTLS_ERR_CORRUPT : gtls_reader_bytes(&r, n, &p);
    h.compression = p;
    h.compression_len = n;
  }
  if (result != GTLS_OK) {
    return result;
  }
  h.prefix_len = r.pos;
  /* The extensions may be absent below TLS 1.3: "A server MUST accept
   * ClientHello messages both with and without the extensions field" (RFC
   * 5246 section 7.4.1.2). Such a hello has none, so it is judged as one
   * without each extension it needs, not as a truncated one. */
  if (gtls_reader_left(&r) != 0) {
    result = gtls_msg_extensions(&r, limits->max_extensions, h.exts,
        &h.ext_count);
    if (result == GTLS_OK) {
      result = gtls_reader_end(&r);
    }
    if (result != GTLS_OK) {
      return result;
    }
  }
  *out = h;
  return GTLS_OK;
}

GTLS_Result gtls_msg_retry_client_hello(const void * hello1, size_t hello1_len,
    const GTLS_KeyShare * share, const void * cookie, size_t cookie_len,
    const GTLS_Limits * limits, GTLS_Buf * out) {
  return gtls_msg_retry_client_hello_psk(hello1, hello1_len, share, cookie,
      cookie_len, NULL, limits, out);
}

GTLS_Result gtls_msg_retry_client_hello_psk(const void * hello1, size_t hello1_len,
    const GTLS_KeyShare * share, const void * cookie, size_t cookie_len,
    const GTLS_PskParams * psk, const GTLS_Limits * limits, GTLS_Buf * out) {
  const unsigned char * m = hello1;
  GTLS_ClientHello h;
  size_t ext_at;
  size_t i;
  int cookie_done = cookie_len == 0;
  size_t at;
  GTLS_Result result;

  if (m == NULL || hello1_len < 4u || m[0] != GTLS_HS_CLIENT_HELLO ||
      (((size_t)m[1] << 16) | ((size_t)m[2] << 8) | m[3]) != hello1_len - 4u ||
      (cookie == NULL && cookie_len != 0) || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  result = gtls_msg_parse_client_hello(m + 4, hello1_len - 4u, limits, &h);
  if (result != GTLS_OK) {
    return result;
  }
  gtls_buf_u8(out, GTLS_HS_CLIENT_HELLO);
  gtls_buf_u24(out, 0);
  (void)gtls_buf_append(out, m + 4, h.prefix_len);
  ext_at = gtls_buf_begin(out, 2);
  for (i = 0; i < h.ext_count; i++) {
    const GTLS_Ext * e = &h.exts[i];

    if (e->type == GTLS_EXT_PADDING || e->type == GTLS_EXT_PRE_SHARED_KEY) {
      continue; /* the padding is recomputed, the PSK rewritten last */
    }
    if (e->type == GTLS_EXT_EARLY_DATA) {
      continue; /* the second hello offers none (section 4.2.10) */
    }
    if (e->type == GTLS_EXT_COOKIE) {
      continue; /* replaced below, or dropped */
    }
    if (e->type == GTLS_EXT_PSK_KEY_EXCHANGE_MODES && !cookie_done) {
      ext_begin(out, GTLS_EXT_COOKIE, &at);
      gtls_buf_u16(out, (unsigned)cookie_len);
      (void)gtls_buf_append(out, cookie, cookie_len);
      gtls_buf_end(out, at, 2);
      cookie_done = 1;
    }
    if (e->type == GTLS_EXT_KEY_SHARE && share != NULL) {
      write_key_share(out, share, NULL);
      continue;
    }
    ext_begin(out, e->type, &at);
    (void)gtls_buf_append(out, e->data, e->len);
    gtls_buf_end(out, at, 2);
  }
  if (!cookie_done) {
    ext_begin(out, GTLS_EXT_COOKIE, &at);
    gtls_buf_u16(out, (unsigned)cookie_len);
    (void)gtls_buf_append(out, cookie, cookie_len);
    gtls_buf_end(out, at, 2);
  }
  finish_hello(out, ext_at, psk);
  return out->err;
}

/* ------------------------------------------------------------- ServerHello */

static const unsigned char hrr_random[32] = {
  0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
  0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
  0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
};

int gtls_msg_is_hrr_random(const unsigned char * random) {
  return gsec_equal(random, hrr_random, sizeof hrr_random) == GSEC_OK;
}

int gtls_msg_downgrade_sentinel(const unsigned char * random) {
  static const unsigned char tail[7] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44};

  if (gsec_equal(random + 24, tail, sizeof tail) != GSEC_OK) {
    return 0;
  }
  if (random[31] == 1u) {
    return 2;
  }
  if (random[31] == 0u) {
    return 3;
  }
  return 0;
}

GTLS_Result gtls_msg_parse_server_hello(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_ServerHello * out) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_ServerHello s;
  GTLS_Ext exts[GTLS_EXT_MAX];
  size_t count = 0;
  size_t i;
  GTLS_Result result;

  memset(&s, 0, sizeof s);
  memset(exts, 0, sizeof exts);
  gtls_reader_init(&r, body, len);
  result = gtls_reader_u16(&r, &s.legacy_version);
  if (result == GTLS_OK) {
    result = gtls_reader_bytes(&r, 32, &s.random);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 1, 0, 32, &v);
    s.session_id = v.p;
    s.session_id_len = v.len;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_u16(&r, &s.suite);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_u8(&r, &s.compression);
  }
  if (result != GTLS_OK) {
    return result;
  }
  s.is_hrr = gtls_msg_is_hrr_random(s.random);
  if (gtls_reader_left(&r) != 0) {
    result = gtls_msg_extensions(&r, limits->max_extensions, exts, &count);
    if (result == GTLS_OK) {
      result = gtls_reader_end(&r);
    }
    if (result != GTLS_OK) {
      return result;
    }
  }
  for (i = 0; i < count; i++) {
    GTLS_Reader e;

    gtls_reader_init(&e, exts[i].data, exts[i].len);
    switch (exts[i].type) {
      case GTLS_EXT_SUPPORTED_VERSIONS:
        result = gtls_reader_u16(&e, &s.selected_version);
        if (result == GTLS_OK) {
          result = gtls_reader_end(&e);
        }
        s.flags |= GTLS_SH_FLAG_VERSION;
        break;
      case GTLS_EXT_KEY_SHARE:
        result = gtls_reader_u16(&e, &s.group);
        if (result == GTLS_OK && !s.is_hrr) {
          result = gtls_reader_vector(&e, 2, 1, 0, &v);
          s.key_exchange = v.p;
          s.key_exchange_len = v.len;
        }
        if (result == GTLS_OK) {
          result = gtls_reader_end(&e);
        }
        s.flags |= GTLS_SH_FLAG_KEY_SHARE;
        break;
      case GTLS_EXT_COOKIE:
        result = gtls_reader_vector(&e, 2, 1, 0, &v);
        if (result == GTLS_OK) {
          result = gtls_reader_end(&e);
        }
        if (result == GTLS_OK && v.len > limits->max_cookie_bytes) {
          result = GTLS_ERR_LIMIT;
        }
        s.cookie = v.p;
        s.cookie_len = v.len;
        s.flags |= GTLS_SH_FLAG_COOKIE;
        break;
      case GTLS_EXT_PRE_SHARED_KEY:
        result = gtls_reader_u16(&e, &s.psk_identity);
        if (result == GTLS_OK) {
          result = gtls_reader_end(&e);
        }
        s.flags |= GTLS_SH_FLAG_PSK;
        break;
      case GTLS_EXT_EXTENDED_MASTER_SECRET:
        s.ems = exts[i].data;
        s.ems_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_EMS;
        break;
      case GTLS_EXT_RENEGOTIATION_INFO:
        s.renegotiation = exts[i].data;
        s.renegotiation_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_RENEGOTIATION;
        break;
      case GTLS_EXT_EC_POINT_FORMATS:
        s.point_formats = exts[i].data;
        s.point_formats_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_POINT_FORMATS;
        break;
      case GTLS_EXT_ALPN:
        s.alpn = exts[i].data;
        s.alpn_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_ALPN;
        break;
      case GTLS_EXT_SERVER_NAME:
        s.server_name = exts[i].data;
        s.server_name_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_SERVER_NAME;
        break;
      case GTLS_EXT_SESSION_TICKET:
        s.session_ticket = exts[i].data;
        s.session_ticket_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_SESSION_TICKET;
        break;
      case GTLS_EXT_STATUS_REQUEST:
        s.status_request = exts[i].data;
        s.status_request_len = exts[i].len;
        s.flags |= GTLS_SH_FLAG_STATUS_REQUEST;
        break;
      default:
        s.unknown_exts[s.unknown_count++] = exts[i].type; /* count <= GTLS_EXT_MAX */
        s.flags |= GTLS_SH_FLAG_UNKNOWN;
        result = GTLS_OK;
        break;
    }
    if (result != GTLS_OK) {
      return result;
    }
  }
  *out = s;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_sh_status_request(const unsigned char * data, size_t len) {
  (void)data;
  return len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT; /* RFC 6066 section 8: empty */
}

/* -------------------------------------------------- EncryptedExtensions etc. */

GTLS_Result gtls_msg_parse_alpn_answer(const unsigned char * data, size_t len,
    const unsigned char ** name, size_t * name_len) {
  GTLS_Reader list;
  GTLS_Reader one;
  GTLS_Reader whole;
  GTLS_Result result;

  gtls_reader_init(&whole, data, len);
  result = gtls_reader_vector(&whole, 2, 2, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&whole);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&list, 1, 1, 0, &one);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&list); /* exactly one protocol */
  }
  if (result != GTLS_OK) {
    return result;
  }
  *name = one.p;
  *name_len = one.len;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_point_formats(const unsigned char * data,
    size_t len, int * has_uncompressed) {
  GTLS_Reader whole;
  GTLS_Reader list;
  GTLS_Result result;
  int found = 0;

  gtls_reader_init(&whole, data, len);
  result = gtls_reader_vector(&whole, 1, 1, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&whole);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned f = 0;

    (void)gtls_reader_u8(&list, &f);
    if (f == GTLS_POINT_FORMAT_UNCOMPRESSED) {
      found = 1;
    }
  }
  *has_uncompressed = found;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_encrypted_extensions(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_EncryptedExtensions * out) {
  GTLS_Reader r;
  GTLS_EncryptedExtensions ee;
  const GTLS_Ext * e;
  GTLS_Result result;

  memset(&ee, 0, sizeof ee);
  gtls_reader_init(&r, body, len);
  result = gtls_msg_extensions(&r, limits->max_extensions, ee.exts,
      &ee.ext_count);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  e = gtls_msg_find_ext(ee.exts, ee.ext_count, GTLS_EXT_ALPN);
  if (e != NULL) {
    result = gtls_msg_parse_alpn_answer(e->data, e->len, &ee.alpn, &ee.alpn_len);
    if (result != GTLS_OK) {
      return result;
    }
    ee.has_alpn = 1;
  }
  e = gtls_msg_find_ext(ee.exts, ee.ext_count, GTLS_EXT_SERVER_NAME);
  if (e != NULL) {
    if (e->len != 0) {
      return GTLS_ERR_PROTOCOL;
    }
    ee.has_server_name = 1;
  }
  e = gtls_msg_find_ext(ee.exts, ee.ext_count, GTLS_EXT_EARLY_DATA);
  if (e != NULL) {
    if (e->len != 0) {
      return GTLS_ERR_CORRUPT;
    }
    ee.has_early_data = 1;
  }
  *out = ee;
  return GTLS_OK;
}

/* ------------------------------------------------------ certificate status */

GTLS_Result gtls_msg_parse_certificate_status(const void * body, size_t len,
    const GTLS_Limits * limits, const unsigned char ** response,
    size_t * response_len) {
  GTLS_Reader r;
  unsigned type = 0;
  unsigned n = 0;
  const unsigned char * p;
  GTLS_Result result;

  gtls_reader_init(&r, body, len);
  result = gtls_reader_u8(&r, &type);
  if (result == GTLS_OK && type != GTLS_STATUS_TYPE_OCSP) {
    /* The select has no other arm: what follows cannot be decoded. */
    result = GTLS_ERR_CORRUPT;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_u24(&r, &n);
  }
  if (result == GTLS_OK && n == 0) {
    result = GTLS_ERR_CORRUPT; /* OCSPResponse<1..2^24-1> */
  }
  if (result == GTLS_OK && n > limits->max_status_response_bytes) {
    result = GTLS_ERR_LIMIT;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_bytes(&r, n, &p);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  *response = p;
  *response_len = n;
  return GTLS_OK;
}

/** status_type ocsp and the response, as RFC 6066 section 8 lays out a CertificateStatus. */
static void write_certificate_status(GTLS_Buf * b, const void * response,
    size_t response_len) {
  gtls_buf_u8(b, GTLS_STATUS_TYPE_OCSP);
  gtls_buf_u24(b, (unsigned)response_len);
  (void)gtls_buf_append(b, response, response_len);
}

/**
 * Whether @p type is one this library names and RFC 8446 section 4.2 does not
 * allow in a Certificate's entry (only status_request and
 * signed_certificate_timestamp are): illegal_parameter there. A type it does
 * not name, status_request_v2 among them, is left to the caller, which did
 * not offer it (unsupported_extension, section 4.2).
 */
static int cert_entry_forbidden(unsigned type) {
  switch (type) {
    case GTLS_EXT_SERVER_NAME:
    case GTLS_EXT_MAX_FRAGMENT_LENGTH:
    case GTLS_EXT_SUPPORTED_GROUPS:
    case GTLS_EXT_EC_POINT_FORMATS:
    case GTLS_EXT_SIGNATURE_ALGORITHMS:
    case GTLS_EXT_USE_SRTP:
    case GTLS_EXT_HEARTBEAT:
    case GTLS_EXT_ALPN:
    case GTLS_EXT_CLIENT_CERT_TYPE:
    case GTLS_EXT_SERVER_CERT_TYPE:
    case GTLS_EXT_PADDING:
    case GTLS_EXT_EXTENDED_MASTER_SECRET:
    case GTLS_EXT_SESSION_TICKET:
    case GTLS_EXT_RECORD_SIZE_LIMIT:
    case GTLS_EXT_PRE_SHARED_KEY:
    case GTLS_EXT_EARLY_DATA:
    case GTLS_EXT_SUPPORTED_VERSIONS:
    case GTLS_EXT_COOKIE:
    case GTLS_EXT_PSK_KEY_EXCHANGE_MODES:
    case GTLS_EXT_CERTIFICATE_AUTHORITIES:
    case GTLS_EXT_OID_FILTERS:
    case GTLS_EXT_POST_HANDSHAKE_AUTH:
    case GTLS_EXT_SIGNATURE_ALGORITHMS_CERT:
    case GTLS_EXT_KEY_SHARE:
    case GTLS_EXT_RENEGOTIATION_INFO:
      return 1;
    default:
      return 0;
  }
}

/**
 * One CertificateEntry's extensions (RFC 8446 section 4.4.2), read from
 * @p list into entry @p i of @p c. The message's staples so far are counted
 * in @p c, against ::GTLS_Limits::max_status_responses (0, as
 * ::gtls_limits_default leaves it, is ::GTLS_Limits::max_certificates).
 */
static GTLS_Result cert_entry_extensions(GTLS_Reader * list,
    const GTLS_Limits * limits, size_t i, GTLS_CertificateMsg * c) {
  GTLS_Ext exts[GTLS_EXT_MAX];
  size_t count = 0;
  size_t k;
  GTLS_Result result = gtls_msg_extensions(list, limits->max_extensions, exts, &count);

  if (result != GTLS_OK) {
    return result; /* a repeated type is GTLS_ERR_PROTOCOL: illegal_parameter */
  }
  for (k = 0; k < count; k++) {
    c->has_entry_extensions = 1;
    if (cert_entry_forbidden(exts[k].type)) {
      return GTLS_ERR_PROTOCOL;
    }
    switch (exts[k].type) {
      case GTLS_EXT_STATUS_REQUEST:
        result = gtls_msg_parse_certificate_status(exts[k].data, exts[k].len,
            limits, &c->staple[i], &c->staple_len[i]);
        if (result != GTLS_OK) {
          return result;
        }
        /* 0, the unresolved default, is max_certificates (core.h). */
        if (++c->staple_count > (limits->max_status_responses != 0 ? limits->max_status_responses
                                                                     : limits->max_certificates)) {
          return GTLS_ERR_LIMIT;
        }
        break;
      case GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP:
        c->has_sct = 1;
        break;
      default:
        c->has_unknown_entry_ext = 1;
        break;
    }
  }
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_certificate(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateMsg * out) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Reader v;
  GTLS_CertificateMsg c;
  size_t max = limits->max_certificates;
  GTLS_Result result;

  memset(&c, 0, sizeof c);
  if (max > GTLS_CERT_MAX) {
    max = GTLS_CERT_MAX;
  }
  gtls_reader_init(&r, body, len);
  result = gtls_reader_vector(&r, 1, 0, 0, &v);
  if (result != GTLS_OK) {
    return result;
  }
  c.context = v.p;
  c.context_len = v.len;
  result = gtls_reader_vector(&r, 3, 0, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned n;
    const unsigned char * der;

    result = gtls_reader_u24(&list, &n);
    if (result != GTLS_OK) {
      return result;
    }
    if (n == 0) {
      return GTLS_ERR_CORRUPT;
    }
    if (c.count >= max || n > limits->max_certificate_bytes) {
      return GTLS_ERR_LIMIT;
    }
    result = gtls_reader_bytes(&list, n, &der);
    if (result == GTLS_OK) {
      result = cert_entry_extensions(&list, limits, c.count, &c);
    }
    if (result != GTLS_OK) {
      return result;
    }
    c.der[c.count] = der;
    c.der_len[c.count] = n;
    c.count++;
  }
  *out = c;
  return GTLS_OK;
}

/**
 * certificate_list<0..2^24-1> (RFC 5246 section 7.4.2). An empty one is
 * refused unless @p allow_empty: from a server it is a decode_error here,
 * because a 1.2 server that sends a Certificate has to send its own and
 * nothing it could mean is useful; from a client it is the answer that it
 * has no certificate (section 7.4.6).
 */
static GTLS_Result parse_certificate12(const void * body, size_t len,
    const GTLS_Limits * limits, int allow_empty, GTLS_CertificateMsg * out) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_CertificateMsg c;
  size_t max = limits->max_certificates;
  GTLS_Result result;

  memset(&c, 0, sizeof c);
  if (max > GTLS_CERT_MAX) {
    max = GTLS_CERT_MAX;
  }
  gtls_reader_init(&r, body, len);
  result = gtls_reader_vector(&r, 3, allow_empty ? 0u : 1u, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned n;
    const unsigned char * der;

    result = gtls_reader_u24(&list, &n);
    if (result != GTLS_OK) {
      return result;
    }
    if (n == 0) {
      return GTLS_ERR_CORRUPT;
    }
    if (c.count >= max || n > limits->max_certificate_bytes) {
      return GTLS_ERR_LIMIT;
    }
    result = gtls_reader_bytes(&list, n, &der);
    if (result != GTLS_OK) {
      return result;
    }
    c.der[c.count] = der;
    c.der_len[c.count] = n;
    c.count++;
  }
  *out = c;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_certificate12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateMsg * out) {
  return parse_certificate12(body, len, limits, 0, out);
}

GTLS_Result gtls_msg_parse_client_certificate12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateMsg * out) {
  return parse_certificate12(body, len, limits, 1, out);
}

GTLS_Result gtls_msg_parse_server_key_exchange(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_ServerKeyExchange * out) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_ServerKeyExchange k;
  unsigned type = 0;
  GTLS_Result result;

  memset(&k, 0, sizeof k);
  gtls_reader_init(&r, body, len);
  result = gtls_reader_u8(&r, &type);
  if (result == GTLS_OK && type != GTLS_CURVE_TYPE_NAMED) {
    return GTLS_ERR_PROTOCOL;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_u16(&r, &k.group);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 1, 1, 0, &v);
    k.point = v.p;
    k.point_len = v.len;
  }
  if (result == GTLS_OK) {
    k.params = body;
    k.params_len = r.pos;
    result = gtls_reader_u16(&r, &k.scheme);
  }
  /* RFC 5246 section 4.7: `opaque signature<0..2^16-1>`, so an empty
   * signature is well formed; it fails verification (decrypt_error), not
   * decoding. */
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 0, 0, &v);
    k.signature = v.p;
    k.signature_len = v.len;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (k.signature_len > limits->max_signature_bytes) {
    return GTLS_ERR_LIMIT;
  }
  *out = k;
  return GTLS_OK;
}

/** A TLS 1.2 message that has no body has none: anything else is decode_error. */
static GTLS_Result empty12(size_t len) {
  return len != 0 ? GTLS_ERR_CORRUPT : GTLS_OK;
}

GTLS_Result gtls_msg_parse_server_hello_done(const void * body, size_t len) {
  (void)body;
  return empty12(len);
}

GTLS_Result gtls_msg_parse_hello_request(const void * body, size_t len) {
  (void)body;
  return empty12(len);
}

GTLS_Result gtls_msg_parse_client_key_exchange(const void * body, size_t len,
    const unsigned char ** point, size_t * point_len) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_Result result;

  gtls_reader_init(&r, body, len);
  result = gtls_reader_vector(&r, 1, 1, 0, &v);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  *point = v.p;
  *point_len = v.len;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_certificate_verify(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateVerifyMsg * out) {
  GTLS_Reader r;
  GTLS_Reader sig;
  GTLS_CertificateVerifyMsg cv;
  GTLS_Result result;

  gtls_reader_init(&r, body, len);
  result = gtls_reader_u16(&r, &cv.scheme);
  /* RFC 8446 section 4.4.3 and RFC 5246 section 7.4.8: `opaque
   * signature<0..2^16-1>`. An empty signature is well formed, and is refused
   * by its verification with decrypt_error, not by decoding: decode_error is
   * for a field out of its range (RFC 8446 section 6.2). */
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 0, 0, &sig);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (sig.len > limits->max_signature_bytes) {
    return GTLS_ERR_LIMIT;
  }
  cv.signature = sig.p;
  cv.signature_len = sig.len;
  *out = cv;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_new_session_ticket(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_NewSessionTicket * out) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_NewSessionTicket t;
  GTLS_Ext exts[GTLS_EXT_MAX];
  size_t count = 0;
  const unsigned char * p;
  GTLS_Result result;

  memset(&t, 0, sizeof t);
  memset(exts, 0, sizeof exts);
  gtls_reader_init(&r, body, len);
  result = gtls_reader_bytes(&r, 4, &p);
  if (result == GTLS_OK) {
    t.lifetime = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | p[3];
    result = gtls_reader_bytes(&r, 4, &p);
  }
  if (result == GTLS_OK) {
    t.age_add = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | p[3];
    result = gtls_reader_vector(&r, 1, 0, 0, &v);
    t.nonce = v.p;
    t.nonce_len = v.len;
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 1, 0, &v);
    t.ticket = v.p;
    t.ticket_len = v.len;
  }
  if (result != GTLS_OK) {
    return result;
  }
  /* A ticket longer than max_ticket_bytes is not an error here: the message
   * is well formed, and the client discards the ticket (it points into the
   * message, so carrying it costs nothing). */
  result = gtls_msg_extensions(&r, limits->max_extensions, exts, &count);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  {
    const GTLS_Ext * e = gtls_msg_find_ext(exts, count, GTLS_EXT_EARLY_DATA);

    if (e != NULL) {
      GTLS_Reader er;

      gtls_reader_init(&er, e->data, e->len);
      result = gtls_reader_bytes(&er, 4, &p);
      if (result == GTLS_OK) {
        result = gtls_reader_end(&er);
      }
      if (result != GTLS_OK) {
        return result;
      }
      t.early_data = 1;
      t.max_early_data = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
          ((uint32_t)p[2] << 8) | p[3];
    }
  }
  *out = t;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_new_session_ticket12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_NewSessionTicket12 * out) {
  GTLS_Reader r;
  GTLS_Reader v;
  const unsigned char * p;
  GTLS_Result result;

  gtls_reader_init(&r, body, len);
  result = gtls_reader_bytes(&r, 4, &p);
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 0, 0, &v);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (v.len > limits->max_ticket_bytes) {
    return GTLS_ERR_LIMIT;
  }
  out->lifetime_hint = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
      ((uint32_t)p[2] << 8) | p[3];
  out->ticket = v.p;
  out->ticket_len = v.len;
  return GTLS_OK;
}

/* ------------------------------------------- ClientHello, as a server reads it */

GTLS_Result gtls_msg_parse_ch_versions(const GTLS_Ext * e, int * has_tls13,
    int * has_tls12) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;
  int found = 0;
  int found12 = 0;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 1, 2, 254, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result == GTLS_OK && (list.len & 1u) != 0) {
    result = GTLS_ERR_CORRUPT;
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned v = 0;

    (void)gtls_reader_u16(&list, &v);
    if (v == 0x0304u) {
      found = 1;
    }
    if (v == 0x0303u) {
      found12 = 1;
    }
  }
  *has_tls13 = found;
  if (has_tls12 != NULL) {
    *has_tls12 = found12;
  }
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_u16_list(const GTLS_Ext * e, uint16_t * out,
    size_t cap, size_t * count) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;
  size_t n = 0;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 2, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result == GTLS_OK && (list.len & 1u) != 0) {
    result = GTLS_ERR_CORRUPT;
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (list.len / 2u > GTLS_CH_LIST_MAX) {
    return GTLS_ERR_LIMIT;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned v = 0;

    (void)gtls_reader_u16(&list, &v);
    if (n < cap) {
      out[n] = (uint16_t)v;
    }
    n++;
  }
  *count = n < cap ? n : cap;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_key_shares(const GTLS_Ext * e,
    GTLS_ClientShare * out, size_t * count) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;
  size_t n = 0;
  size_t i;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 0, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned group = 0;
    GTLS_Reader kx;

    result = gtls_reader_u16(&list, &group);
    if (result == GTLS_OK) {
      result = gtls_reader_vector(&list, 2, 1, 0, &kx);
    }
    if (result != GTLS_OK) {
      return result;
    }
    if (n >= GTLS_CH_SHARES_MAX) {
      return GTLS_ERR_LIMIT;
    }
    for (i = 0; i < n; i++) {
      if (out[i].group == group) {
        return GTLS_ERR_PROTOCOL;
      }
    }
    out[n].group = group;
    out[n].kx = kx.p;
    out[n].kx_len = kx.len;
    n++;
  }
  *count = n;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_alpn(const GTLS_Ext * e, GTLS_Name * out,
    size_t * count) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;
  size_t n = 0;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 2, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    GTLS_Reader name;

    result = gtls_reader_vector(&list, 1, 1, 0, &name);
    if (result != GTLS_OK) {
      return result;
    }
    if (n >= GTLS_CH_NAMES_MAX) {
      return GTLS_ERR_LIMIT;
    }
    out[n].p = name.p;
    out[n].len = name.len;
    n++;
  }
  *count = n;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_server_name(const GTLS_Ext * e, GTLS_Name * host) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;
  int seen = 0;

  host->p = NULL;
  host->len = 0;
  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 1, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned type = 0;
    GTLS_Reader name;

    result = gtls_reader_u8(&list, &type);
    if (result == GTLS_OK) {
      result = gtls_reader_vector(&list, 2, 1, 0, &name);
    }
    if (result != GTLS_OK) {
      return result;
    }
    if (type == 0) {
      if (seen) {
        return GTLS_ERR_PROTOCOL;
      }
      seen = 1;
      host->p = name.p;
      host->len = name.len;
    }
  }
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_cookie(const GTLS_Ext * e, GTLS_Name * cookie) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_Result result;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 1, 0, &v);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  cookie->p = v.p;
  cookie->len = v.len;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_psk_modes(const GTLS_Ext * e, int * has_dhe_ke) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;
  int found = 0;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 1, 1, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    unsigned m = 0;

    (void)gtls_reader_u8(&list, &m);
    if (m == 1u) {
      found = 1;
    }
  }
  *has_dhe_ke = found;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_psk_offer(const GTLS_Ext * e,
    const GTLS_Limits * limits, GTLS_PskOffer * out) {
  GTLS_Reader r;
  GTLS_Reader ids;
  GTLS_Reader binders;
  GTLS_Result result;
  GTLS_PskOffer o;
  size_t n_ids = 0;
  size_t n_binders = 0;
  size_t ids_len;

  memset(&o, 0, sizeof o);
  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 7, 0, &ids);
  if (result == GTLS_OK) {
    ids_len = ids.len;
    o.binders_off = 2u + ids_len;
    result = gtls_reader_vector(&r, 2, 33, 0, &binders);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&ids) != 0) {
    GTLS_Reader identity;
    const unsigned char * age;

    result = gtls_reader_vector(&ids, 2, 1, 0, &identity);
    if (result == GTLS_OK) {
      result = gtls_reader_bytes(&ids, 4, &age); /* obfuscated_ticket_age */
    }
    if (result != GTLS_OK) {
      return result;
    }
    /* An identity longer than max_ticket_bytes is not a ticket this server
     * sealed (it never seals one that long), so it is not an error: it is
     * only not ours, and the server falls back to a full handshake. It points
     * into the message, so it costs nothing to carry. The count of identities
     * is the cap. */
    if (++n_ids > limits->max_tickets) {
      return GTLS_ERR_LIMIT;
    }
    if (n_ids <= GTLS_PSK_MAX) {
      GTLS_PskEntry * en = &o.entries[n_ids - 1u];

      en->identity = identity.p;
      en->identity_len = identity.len;
      en->age = ((uint32_t)age[0] << 24) | ((uint32_t)age[1] << 16) |
          ((uint32_t)age[2] << 8) | age[3];
    }
  }
  while (gtls_reader_left(&binders) != 0) {
    GTLS_Reader binder;

    result = gtls_reader_vector(&binders, 1, 32, 0, &binder);
    if (result != GTLS_OK) {
      return result;
    }
    if (++n_binders > limits->max_tickets) {
      return GTLS_ERR_LIMIT;
    }
    if (n_binders <= GTLS_PSK_MAX) {
      o.entries[n_binders - 1u].binder = binder.p;
      o.entries[n_binders - 1u].binder_len = binder.len;
    }
  }
  if (n_ids != n_binders) {
    return GTLS_ERR_PROTOCOL;
  }
  o.count = n_ids;
  o.stored = n_ids < GTLS_PSK_MAX ? n_ids : GTLS_PSK_MAX;
  *out = o;
  return GTLS_OK;
}

int gtls_msg_psk_identity_next(const GTLS_Ext * e, size_t * off,
    const unsigned char ** id, size_t * id_len) {
  size_t end = 2u + (((size_t)e->data[0] << 8) | e->data[1]);
  size_t at = 2u + *off;
  size_t len;

  if (at >= end) {
    return 0;
  }
  len = ((size_t)e->data[at] << 8) | e->data[at + 1u];
  *id = e->data + at + 2u;
  *id_len = len;
  *off += 2u + len + 4u; /* the identity, then its obfuscated_ticket_age */
  return 1;
}

GTLS_Result gtls_msg_parse_ch_early_data(const GTLS_Ext * e) {
  return e->len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT;
}

GTLS_Result gtls_msg_parse_ch_post_handshake_auth(const GTLS_Ext * e) {
  if (e->len != 0) {
    return GTLS_ERR_CORRUPT; /* struct {} PostHandshakeAuth: nothing in it */
  }
  return GTLS_OK;
}

/**
 * 1 when @p p is one non-empty DER SEQUENCE, definite and minimal in its
 * length, that ends where @p len does. Its contents are not read; an empty
 * one (30 00) is not a valid Extensions (RFC 6066 section 8: none is said by
 * a zero-length request_extensions instead). At most 65535 bytes come
 * here, so a length of more than two bytes is never needed.
 */
static int der_sequence_whole(const unsigned char * p, size_t len) {
  size_t n;
  size_t head;

  if (len < 2u || p[0] != 0x30u) {
    return 0;
  }
  if (p[1] < 0x80u) {
    n = p[1];
    head = 2u;
    if (n == 0) {
      return 0; /* RFC 6066 section 8: Extensions is SEQUENCE SIZE (1..MAX) */
    }
  } else if (p[1] == 0x81u && len >= 3u) {
    n = p[2];
    head = 3u;
    if (n < 0x80u) {
      return 0; /* the short form was needed */
    }
  } else if (p[1] == 0x82u && len >= 4u) {
    n = ((size_t)p[2] << 8) | p[3];
    head = 4u;
    if (n < 0x100u) {
      return 0; /* a shorter form was needed */
    }
  } else {
    return 0;
  }
  return n == len - head;
}

GTLS_Result gtls_msg_parse_ch_status_request(const GTLS_Ext * e,
    GTLS_StatusRequest * out) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Reader ext;
  GTLS_StatusRequest sr;
  GTLS_Result result;
  int over = 0;

  memset(&sr, 0, sizeof sr);
  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_u8(&r, &sr.status_type);
  if (result != GTLS_OK) {
    return result;
  }
  if (sr.status_type != GTLS_STATUS_TYPE_OCSP) {
    /* A type this library does not know: not an error, and not read. The
     * server answers as though the extension were absent. */
    *out = sr;
    return GTLS_OK;
  }
  result = gtls_reader_vector(&r, 2, 0, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 0, 0, &ext);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    GTLS_Reader id;

    result = gtls_reader_vector(&list, 2, 1, 0, &id); /* ResponderID<1..2^16-1> */
    if (result != GTLS_OK) {
      return result;
    }
    if (sr.responder_count >= GTLS_CH_STATUS_RESPONDERS_MAX) {
      over = 1; /* read on: the rest must still be well formed */
      continue;
    }
    sr.responders[sr.responder_count].p = id.p;
    sr.responders[sr.responder_count].len = id.len;
    sr.responder_count++;
  }
  /* RFC 6066 section 8: a zero-length request_extensions means none; one
   * that is not is DER Extensions, a SEQUENCE. */
  if (ext.len != 0 && !der_sequence_whole(ext.p, ext.len)) {
    return GTLS_ERR_CORRUPT;
  }
  if (over) {
    return GTLS_ERR_LIMIT;
  }
  sr.ocsp = 1;
  sr.request_extensions = ext.p;
  sr.request_extensions_len = ext.len;
  *out = sr;
  return GTLS_OK;
}

GTLS_Result gtls_msg_build_status_request(const GTLS_Name * responders,
    size_t responder_count, const unsigned char * request_extensions,
    size_t request_extensions_len, GTLS_Buf * out) {
  size_t list;
  size_t i;

  if (out == NULL || (responders == NULL && responder_count != 0) ||
      (request_extensions == NULL && request_extensions_len != 0)) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < responder_count; i++) {
    if (responders[i].p == NULL || responders[i].len == 0 || responders[i].len > 0xffffu) {
      return GTLS_ERR_INVALID;
    }
  }
  if (request_extensions_len > 0xffffu) {
    return GTLS_ERR_LIMIT;
  }
  if (request_extensions_len != 0 &&
      !der_sequence_whole(request_extensions, request_extensions_len)) {
    return GTLS_ERR_INVALID;
  }
  if (responder_count > GTLS_CH_STATUS_RESPONDERS_MAX) {
    return GTLS_ERR_LIMIT;
  }
  gtls_buf_u8(out, GTLS_STATUS_TYPE_OCSP);
  list = gtls_buf_begin(out, 2);
  for (i = 0; i < responder_count; i++) {
    gtls_buf_u16(out, (unsigned)responders[i].len);
    (void)gtls_buf_append(out, responders[i].p, responders[i].len);
  }
  gtls_buf_end(out, list, 2); /* past 65535 bytes: GTLS_ERR_LIMIT */
  gtls_buf_u16(out, (unsigned)request_extensions_len);
  (void)gtls_buf_append(out, request_extensions, request_extensions_len);
  return out->err;
}

GTLS_Result gtls_msg_parse_renegotiation_info(const unsigned char * data, size_t len,
    size_t * connection_len) {
  GTLS_Reader whole;
  GTLS_Reader conn;
  GTLS_Result result;

  gtls_reader_init(&whole, data, len);
  result = gtls_reader_vector(&whole, 1, 0, 255, &conn);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&whole);
  }
  if (result != GTLS_OK) {
    return result;
  }
  *connection_len = conn.len;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_ch_tls12(const GTLS_ClientHello * ch, GTLS_ClientHello12 * out) {
  GTLS_ClientHello12 t;
  const GTLS_Ext * e;
  size_t i;
  GTLS_Result result;

  memset(&t, 0, sizeof t);
  for (i = 0; i < ch->compression_len; i++) {
    if (ch->compression[i] == 0) {
      t.null_compression = 1;
    }
  }
  for (i = 0; i + 1u < ch->suites_len; i += 2u) {
    if (((unsigned)ch->suites[i] << 8 | ch->suites[i + 1u]) == GTLS_SCSV_RENEGOTIATION) {
      t.renegotiation_scsv = 1;
    }
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_EXTENDED_MASTER_SECRET);
  if (e != NULL) {
    if (e->len != 0) {
      return GTLS_ERR_CORRUPT; /* RFC 7627 section 5.1: the extension is empty */
    }
    t.ems = 1;
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_RENEGOTIATION_INFO);
  if (e != NULL) {
    result = gtls_msg_parse_renegotiation_info(e->data, e->len, &t.renegotiation_len);
    if (result != GTLS_OK) {
      return result;
    }
    t.renegotiation = 1;
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_EC_POINT_FORMATS);
  if (e != NULL) {
    result = gtls_msg_parse_point_formats(e->data, e->len, &t.point_uncompressed);
    if (result != GTLS_OK) {
      return result;
    }
    t.point_formats = 1;
  }
  /* RFC 5077 section 3.2: the extension's data is the ticket, opaque, of any
   * length the extension can hold; empty asks for one. */
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SESSION_TICKET);
  if (e != NULL) {
    t.session_ticket = 1;
    t.ticket = e->data;
    t.ticket_len = e->len;
  }
  *out = t;
  return GTLS_OK;
}

/* ----------------------------------------------------- what a server sends */

/** Open a handshake message: the type, and a length written by finish_message. */
static void begin_message(GTLS_Buf * b, unsigned type) {
  gtls_buf_u8(b, type);
  gtls_buf_u24(b, 0);
}

static GTLS_Result finish_message(GTLS_Buf * b, size_t start) {
  if (b->err == GTLS_OK) {
    size_t body = b->len - start - 4u;

    if (body > 0xffffffu) {
      b->err = GTLS_ERR_LIMIT;
    } else {
      b->data[start + 1u] = (unsigned char)(body >> 16);
      b->data[start + 2u] = (unsigned char)(body >> 8);
      b->data[start + 3u] = (unsigned char)body;
    }
  }
  return b->err;
}

GTLS_Result gtls_msg_build_server_hello(const GTLS_ServerHelloParams * p,
    GTLS_Buf * out) {
  size_t start;
  size_t ext_at;
  size_t at;

  if (p == NULL || out == NULL || (p->session_id == NULL && p->session_id_len != 0) ||
      p->session_id_len > 32u || (p->cookie == NULL && p->cookie_len != 0) ||
      (!p->is_hrr && (p->key_exchange == NULL || p->key_exchange_len == 0))) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_SERVER_HELLO);
  gtls_buf_u16(out, 0x0303);
  if (p->is_hrr) {
    (void)gtls_buf_append(out, hrr_random, sizeof hrr_random);
  } else {
    (void)gtls_buf_append(out, p->random, 32);
  }
  gtls_buf_u8(out, (unsigned)p->session_id_len);
  (void)gtls_buf_append(out, p->session_id, p->session_id_len);
  gtls_buf_u16(out, p->suite);
  gtls_buf_u8(out, 0);
  ext_at = gtls_buf_begin(out, 2);
  if (p->psk && !p->is_hrr) {
    /* The RFC's own trace puts the selected identity first. */
    ext_begin(out, GTLS_EXT_PRE_SHARED_KEY, &at);
    gtls_buf_u16(out, p->psk_identity);
    gtls_buf_end(out, at, 2);
  }
  if (p->group != 0) {
    ext_begin(out, GTLS_EXT_KEY_SHARE, &at);
    gtls_buf_u16(out, p->group);
    if (!p->is_hrr) {
      gtls_buf_u16(out, (unsigned)p->key_exchange_len);
      (void)gtls_buf_append(out, p->key_exchange, p->key_exchange_len);
    }
    gtls_buf_end(out, at, 2);
  }
  if (p->cookie_len != 0) {
    ext_begin(out, GTLS_EXT_COOKIE, &at);
    gtls_buf_u16(out, (unsigned)p->cookie_len);
    (void)gtls_buf_append(out, p->cookie, p->cookie_len);
    gtls_buf_end(out, at, 2);
  }
  ext_begin(out, GTLS_EXT_SUPPORTED_VERSIONS, &at);
  gtls_buf_u16(out, 0x0304);
  gtls_buf_end(out, at, 2);
  gtls_buf_end(out, ext_at, 2);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_server_hello12(const GTLS_ServerHello12Params * p,
    GTLS_Buf * out) {
  size_t start;
  size_t ext_at;
  size_t at;

  if (p == NULL || out == NULL || (p->session_id == NULL && p->session_id_len != 0) ||
      p->session_id_len > 32u || (p->alpn == NULL && p->alpn_len != 0) || p->alpn_len > 255u) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_SERVER_HELLO);
  gtls_buf_u16(out, 0x0303);
  (void)gtls_buf_append(out, p->random, 32);
  gtls_buf_u8(out, (unsigned)p->session_id_len);
  (void)gtls_buf_append(out, p->session_id, p->session_id_len);
  gtls_buf_u16(out, p->suite);
  gtls_buf_u8(out, 0);
  ext_at = gtls_buf_begin(out, 2);
  /* RFC 5746 section 3.6: an empty renegotiated_connection on a first
   * handshake, whether the client asked with the extension or the SCSV. */
  ext_begin(out, GTLS_EXT_RENEGOTIATION_INFO, &at);
  gtls_buf_u8(out, 0);
  gtls_buf_end(out, at, 2);
  ext_begin(out, GTLS_EXT_EXTENDED_MASTER_SECRET, &at);
  gtls_buf_end(out, at, 2);
  if (p->point_formats) {
    ext_begin(out, GTLS_EXT_EC_POINT_FORMATS, &at);
    gtls_buf_u8(out, 1);
    gtls_buf_u8(out, GTLS_POINT_FORMAT_UNCOMPRESSED);
    gtls_buf_end(out, at, 2);
  }
  if (p->alpn_len != 0) {
    size_t list;

    ext_begin(out, GTLS_EXT_ALPN, &at);
    list = gtls_buf_begin(out, 2);
    gtls_buf_u8(out, (unsigned)p->alpn_len);
    (void)gtls_buf_append(out, p->alpn, p->alpn_len);
    gtls_buf_end(out, list, 2);
    gtls_buf_end(out, at, 2);
  }
  if (p->ack_server_name) {
    ext_begin(out, GTLS_EXT_SERVER_NAME, &at);
    gtls_buf_end(out, at, 2);
  }
  if (p->ack_session_ticket) {
    ext_begin(out, GTLS_EXT_SESSION_TICKET, &at);
    gtls_buf_end(out, at, 2);
  }
  if (p->ack_status_request) {
    ext_begin(out, GTLS_EXT_STATUS_REQUEST, &at);
    gtls_buf_end(out, at, 2);
  }
  gtls_buf_end(out, ext_at, 2);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_encrypted_extensions(const GTLS_EeParams * p,
    GTLS_Buf * out) {
  size_t start;
  size_t ext_at;
  size_t at;
  size_t list;

  if (p == NULL || out == NULL || (p->prefix == NULL && p->prefix_len != 0) ||
      (p->alpn == NULL && p->alpn_len != 0) || p->alpn_len > 255u) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_ENCRYPTED_EXTENSIONS);
  ext_at = gtls_buf_begin(out, 2);
  (void)gtls_buf_append(out, p->prefix, p->prefix_len);
  if (p->ack_server_name) {
    ext_begin(out, GTLS_EXT_SERVER_NAME, &at);
    gtls_buf_end(out, at, 2);
  }
  if (p->alpn_len != 0) {
    ext_begin(out, GTLS_EXT_ALPN, &at);
    list = gtls_buf_begin(out, 2);
    gtls_buf_u8(out, (unsigned)p->alpn_len);
    (void)gtls_buf_append(out, p->alpn, p->alpn_len);
    gtls_buf_end(out, list, 2);
    gtls_buf_end(out, at, 2);
  }
  if (p->early_data) {
    ext_begin(out, GTLS_EXT_EARLY_DATA, &at);
    gtls_buf_end(out, at, 2);
  }
  gtls_buf_end(out, ext_at, 2);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_certificate(const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out) {
  if (count == 0) {
    return GTLS_ERR_INVALID; /* a server's Certificate is never empty */
  }
  return gtls_msg_build_certificate_ctx(NULL, 0, der, der_len, count, out);
}

/** The certificates of a Certificate's list: present, not empty, each fitting a u24 length. */
static int certs_ok(const unsigned char * const * der, const size_t * der_len,
    size_t count) {
  size_t i;

  if (count > GTLS_CERT_MAX || (count != 0 && (der == NULL || der_len == NULL))) {
    return 0;
  }
  for (i = 0; i < count; i++) {
    if (der[i] == NULL || der_len[i] == 0 || der_len[i] > 0xffffffu) {
      return 0;
    }
  }
  return 1;
}

GTLS_Result gtls_msg_build_certificate_ctx(const unsigned char * context,
    size_t context_len, const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out) {
  return gtls_msg_build_certificate_staples(context, context_len, der, der_len,
      NULL, NULL, count, out);
}

/** The most an entry's staple can be: its extension block (16 bits) less the extension's type and length, the status type and the response's length. */
#define GTLS_STAPLE_MAX (0xffffu - 2u - 2u - 1u - 3u)

GTLS_Result gtls_msg_build_certificate_staples(const unsigned char * context,
    size_t context_len, const unsigned char * const * der,
    const size_t * der_len, const unsigned char * const * staples,
    const size_t * staple_lens, size_t count, GTLS_Buf * out) {
  size_t start;
  size_t list;
  size_t i;

  if (out == NULL || !certs_ok(der, der_len, count) ||
      (context == NULL && context_len != 0) || context_len > 255u ||
      (staples != NULL && staple_lens == NULL)) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; staples != NULL && i < count; i++) {
    if ((staples[i] != NULL) != (staple_lens[i] != 0)) {
      /* OCSPResponse<1..2^24-1>; and a length with no bytes is a caller's
       * mistake, not "no staple" */
      return GTLS_ERR_INVALID;
    }
    if (staples[i] != NULL && staple_lens[i] > GTLS_STAPLE_MAX) {
      return GTLS_ERR_LIMIT;
    }
  }
  start = out->len;
  begin_message(out, GTLS_HS_CERTIFICATE);
  gtls_buf_u8(out, (unsigned)context_len); /* certificate_request_context: the request's, or empty */
  (void)gtls_buf_append(out, context, context_len);
  list = gtls_buf_begin(out, 3);
  for (i = 0; i < count; i++) {
    size_t exts;
    size_t at;

    gtls_buf_u24(out, (unsigned)der_len[i]);
    (void)gtls_buf_append(out, der[i], der_len[i]);
    exts = gtls_buf_begin(out, 2);
    if (staples != NULL && staples[i] != NULL) {
      ext_begin(out, GTLS_EXT_STATUS_REQUEST, &at);
      write_certificate_status(out, staples[i], staple_lens[i]);
      gtls_buf_end(out, at, 2);
    }
    gtls_buf_end(out, exts, 2);
  }
  gtls_buf_end(out, list, 3);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_certificate_status(const void * response,
    size_t response_len, GTLS_Buf * out) {
  size_t start;

  if (out == NULL || response == NULL || response_len == 0) {
    return GTLS_ERR_INVALID;
  }
  if (response_len > GTLS_STATUS_RESPONSE_MAX) {
    return GTLS_ERR_LIMIT;
  }
  start = out->len;
  begin_message(out, GTLS_HS_CERTIFICATE_STATUS);
  write_certificate_status(out, response, response_len);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_certificate12(const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out) {
  if (count == 0) {
    return GTLS_ERR_INVALID; /* a server's Certificate is never empty */
  }
  return gtls_msg_build_client_certificate12(der, der_len, count, out);
}

GTLS_Result gtls_msg_build_client_certificate12(const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out) {
  size_t start;
  size_t list;
  size_t i;

  if (out == NULL || !certs_ok(der, der_len, count)) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_CERTIFICATE);
  list = gtls_buf_begin(out, 3);
  for (i = 0; i < count; i++) {
    gtls_buf_u24(out, (unsigned)der_len[i]);
    (void)gtls_buf_append(out, der[i], der_len[i]);
  }
  gtls_buf_end(out, list, 3);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_ecdh_params(unsigned group, const void * point,
    size_t point_len, GTLS_Buf * out) {
  if (point == NULL || point_len == 0 || point_len > 255u || group > 0xffffu ||
      out == NULL) {
    return GTLS_ERR_INVALID;
  }
  gtls_buf_u8(out, GTLS_CURVE_TYPE_NAMED);
  gtls_buf_u16(out, group);
  gtls_buf_u8(out, (unsigned)point_len);
  (void)gtls_buf_append(out, point, point_len);
  return out->err;
}

GTLS_Result gtls_msg_build_server_key_exchange(const void * params,
    size_t params_len, unsigned scheme, const void * signature,
    size_t signature_len, GTLS_Buf * out) {
  size_t start;

  if (params == NULL || params_len == 0 || signature == NULL ||
      signature_len == 0 || signature_len > 0xffffu || scheme > 0xffffu ||
      out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_SERVER_KEY_EXCHANGE);
  (void)gtls_buf_append(out, params, params_len);
  gtls_buf_u16(out, scheme);
  gtls_buf_u16(out, (unsigned)signature_len);
  (void)gtls_buf_append(out, signature, signature_len);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_server_hello_done(GTLS_Buf * out) {
  size_t start;

  if (out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_SERVER_HELLO_DONE);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_hello_request(GTLS_Buf * out) {
  size_t start;

  if (out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_HELLO_REQUEST);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_client_key_exchange(const void * point,
    size_t point_len, GTLS_Buf * out) {
  size_t start;

  if (point == NULL || point_len == 0 || point_len > 255u || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_CLIENT_KEY_EXCHANGE);
  gtls_buf_u8(out, (unsigned)point_len);
  (void)gtls_buf_append(out, point, point_len);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_certificate_verify(unsigned scheme,
    const void * signature, size_t signature_len, GTLS_Buf * out) {
  size_t start;

  if (signature == NULL || signature_len == 0 || signature_len > 0xffffu ||
      out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_CERTIFICATE_VERIFY);
  gtls_buf_u16(out, scheme);
  gtls_buf_u16(out, (unsigned)signature_len);
  (void)gtls_buf_append(out, signature, signature_len);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_new_session_ticket(const GTLS_NewSessionTicket * t,
    GTLS_Buf * out) {
  size_t start;
  size_t ext_at;
  size_t at;

  if (t == NULL || out == NULL || t->nonce_len > 255u || t->ticket == NULL ||
      t->ticket_len == 0 || t->ticket_len > 0xffffu ||
      (t->nonce == NULL && t->nonce_len != 0)) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_NEW_SESSION_TICKET);
  gtls_buf_u16(out, (unsigned)(t->lifetime >> 16));
  gtls_buf_u16(out, (unsigned)(t->lifetime & 0xffffu));
  gtls_buf_u16(out, (unsigned)(t->age_add >> 16));
  gtls_buf_u16(out, (unsigned)(t->age_add & 0xffffu));
  gtls_buf_u8(out, (unsigned)t->nonce_len);
  (void)gtls_buf_append(out, t->nonce, t->nonce_len);
  gtls_buf_u16(out, (unsigned)t->ticket_len);
  (void)gtls_buf_append(out, t->ticket, t->ticket_len);
  ext_at = gtls_buf_begin(out, 2);
  if (t->early_data) {
    ext_begin(out, GTLS_EXT_EARLY_DATA, &at);
    gtls_buf_u16(out, (unsigned)(t->max_early_data >> 16));
    gtls_buf_u16(out, (unsigned)(t->max_early_data & 0xffffu));
    gtls_buf_end(out, at, 2);
  }
  gtls_buf_end(out, ext_at, 2);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_new_session_ticket12(uint32_t lifetime_hint,
    const void * ticket, size_t ticket_len, GTLS_Buf * out) {
  size_t start;

  if (out == NULL || (ticket == NULL && ticket_len != 0) || ticket_len > 0xffffu) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_NEW_SESSION_TICKET);
  gtls_buf_u16(out, (unsigned)(lifetime_hint >> 16));
  gtls_buf_u16(out, (unsigned)(lifetime_hint & 0xffffu));
  gtls_buf_u16(out, (unsigned)ticket_len);
  (void)gtls_buf_append(out, ticket, ticket_len);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_finished(const void * verify_data, size_t len,
    GTLS_Buf * out) {
  size_t start;

  if (verify_data == NULL || len == 0 || len > GTLS_HASH_MAX || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_FINISHED);
  (void)gtls_buf_append(out, verify_data, len);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_end_of_early_data(GTLS_Buf * out) {
  size_t start;

  if (out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_END_OF_EARLY_DATA);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_parse_end_of_early_data(const void * body, size_t len) {
  (void)body;
  return len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT;
}

GTLS_Result gtls_msg_build_key_update(unsigned request, GTLS_Buf * out) {
  size_t start;

  if (request > 1u || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  start = out->len;
  begin_message(out, GTLS_HS_KEY_UPDATE);
  gtls_buf_u8(out, request);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_parse_key_update(const void * body, size_t len,
    unsigned * request) {
  GTLS_Reader r;
  unsigned v = 0;
  GTLS_Result result;

  gtls_reader_init(&r, body, len);
  result = gtls_reader_u8(&r, &v);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (v > 1u) {
    return GTLS_ERR_PROTOCOL;
  }
  *request = v;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_finished(const void * body, size_t len,
    size_t hash_len, const unsigned char ** verify_data) {
  if (hash_len == 0 || len != hash_len || body == NULL) {
    return GTLS_ERR_CORRUPT;
  }
  *verify_data = body;
  return GTLS_OK;
}

/* ------------------------------------------------------ CertificateRequest */

/** Fail a CertificateRequest parse with @p result and the alert RFC 8446 or 5246 names for it. */
static GTLS_Result cr_fail(GTLS_Result result, unsigned alert, unsigned * out) {
  if (out != NULL) {
    *out = alert;
  }
  return result;
}

/** The alert for a shape or a cap: both are decode_error. */
static GTLS_Result cr_decode(GTLS_Result result, unsigned * alert) {
  return cr_fail(result, GTLS_ALERT_DECODE_ERROR, alert);
}

/**
 * A signature list (signature_algorithms, signature_algorithms_cert, or 1.2's
 * supported_signature_algorithms): a u16 length of 2 to 65534, even, and
 * nothing after it in @p r when @p whole is set. More than
 * ::GTLS_CH_LIST_MAX schemes is ::GTLS_ERR_LIMIT.
 */
static GTLS_Result cr_schemes(GTLS_Reader * r, int whole, uint16_t * out,
    size_t * count) {
  GTLS_Reader list;
  GTLS_Result result = gtls_reader_vector(r, 2, 2, 0xfffeu, &list);
  size_t n;

  if (result == GTLS_OK && whole) {
    result = gtls_reader_end(r);
  }
  if (result == GTLS_OK && (list.len & 1u) != 0) {
    result = GTLS_ERR_CORRUPT;
  }
  if (result != GTLS_OK) {
    return result;
  }
  if (list.len > 2u * GTLS_CH_LIST_MAX) {
    return GTLS_ERR_LIMIT;
  }
  for (n = 0; n < list.len / 2u; n++) {
    out[n] = (uint16_t)(((unsigned)list.p[2u * n] << 8) | list.p[2u * n + 1u]);
  }
  *count = n;
  return GTLS_OK;
}

/**
 * The contents of a DistinguishedName list: each a u16 length of 1 to 65535
 * and a well-formed DER Name. gcert_x509_name_equal settles a pair of
 * byte-identical names by checking their shape alone, so a name compared
 * with itself is CORRUPT exactly when it is not a Name; that is also what
 * refuses an empty one (DistinguishedName<1..2^16-1>), which no Name is.
 */
static GTLS_Result cr_names(const unsigned char * p, size_t len,
    const GTLS_Limits * limits, size_t * count) {
  GTLS_Reader list;
  size_t n = 0;

  gtls_reader_init(&list, p, len);
  while (gtls_reader_left(&list) != 0) {
    GTLS_Reader dn;
    GTLS_Result result = gtls_reader_vector(&list, 2, 0, 0, &dn);

    if (result != GTLS_OK) {
      return result;
    }
    if (++n > limits->max_ca_names || dn.len > limits->max_ca_name_bytes) {
      return GTLS_ERR_LIMIT;
    }
    if (gcert_x509_name_equal(dn.p, dn.len, dn.p, dn.len) == GCERT_ERR_CORRUPT) {
      return GTLS_ERR_CORRUPT;
    }
  }
  *count = n;
  return GTLS_OK;
}

/** oid_filters (RFC 8446 section 4.2.5): a u16 list, possibly empty, of OIDFilter. */
static GTLS_Result cr_filters(const GTLS_Ext * e, const GTLS_Limits * limits,
    GTLS_CertRequest * cr) {
  GTLS_Reader r;
  GTLS_Reader list;
  size_t n = 0;
  GTLS_Result result;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 0, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result != GTLS_OK) {
    return result;
  }
  while (gtls_reader_left(&list) != 0) {
    GTLS_Reader oid;
    GTLS_Reader values;

    result = gtls_reader_vector(&list, 1, 1, 0, &oid);
    if (result == GTLS_OK) {
      result = gtls_reader_vector(&list, 2, 0, 0, &values);
    }
    if (result != GTLS_OK) {
      return result;
    }
    if (++n > limits->max_oid_filters) {
      return GTLS_ERR_LIMIT;
    }
  }
  cr->has_filters = 1;
  cr->filters = list.p;
  cr->filters_len = list.len;
  cr->filter_count = n;
  return GTLS_OK;
}

/** certificate_authorities (RFC 8446 section 4.2.4): a u16 list of 3 to 65535 bytes. */
static GTLS_Result cr_authorities13(const GTLS_Ext * e, const GTLS_Limits * limits,
    GTLS_CertRequest * cr) {
  GTLS_Reader r;
  GTLS_Reader list;
  GTLS_Result result;

  gtls_reader_init(&r, e->data, e->len);
  result = gtls_reader_vector(&r, 2, 3, 0, &list);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result == GTLS_OK) {
    result = cr_names(list.p, list.len, limits, &cr->authority_count);
  }
  if (result != GTLS_OK) {
    return result;
  }
  cr->has_authorities = 1;
  cr->authorities = list.p;
  cr->authorities_len = list.len;
  return GTLS_OK;
}

/**
 * Whether @p type is one this library names and RFC 8446 section 4.2 does not
 * allow in a CertificateRequest: illegal_parameter there. A type it does not
 * name is passed over (section 4.3.2: clients MUST ignore unrecognized
 * extensions).
 */
static int cr_forbidden(unsigned type) {
  switch (type) {
    case GTLS_EXT_SERVER_NAME:
    case GTLS_EXT_MAX_FRAGMENT_LENGTH:
    case GTLS_EXT_SUPPORTED_GROUPS:
    case GTLS_EXT_EC_POINT_FORMATS:
    case GTLS_EXT_USE_SRTP:
    case GTLS_EXT_HEARTBEAT:
    case GTLS_EXT_ALPN:
    case GTLS_EXT_CLIENT_CERT_TYPE:
    case GTLS_EXT_SERVER_CERT_TYPE:
    case GTLS_EXT_PADDING:
    case GTLS_EXT_EXTENDED_MASTER_SECRET:
    case GTLS_EXT_RECORD_SIZE_LIMIT:
    case GTLS_EXT_SESSION_TICKET:
    case GTLS_EXT_PRE_SHARED_KEY:
    case GTLS_EXT_EARLY_DATA:
    case GTLS_EXT_SUPPORTED_VERSIONS:
    case GTLS_EXT_COOKIE:
    case GTLS_EXT_PSK_KEY_EXCHANGE_MODES:
    case GTLS_EXT_POST_HANDSHAKE_AUTH:
    case GTLS_EXT_KEY_SHARE:
    case GTLS_EXT_RENEGOTIATION_INFO:
      return 1;
    default:
      return 0;
  }
}

GTLS_Result gtls_msg_parse_certificate_request(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertRequest * out, unsigned * alert) {
  GTLS_Reader r;
  GTLS_Reader v;
  GTLS_Ext exts[GTLS_EXT_MAX];
  size_t ext_count = 0;
  GTLS_CertRequest cr;
  const GTLS_Ext * e;
  int has_sig_algs = 0;
  size_t i;
  GTLS_Result result;

  memset(&cr, 0, sizeof cr);
  gtls_reader_init(&r, body, len);
  result = gtls_reader_vector(&r, 1, 0, 0, &v);
  if (result != GTLS_OK) {
    return cr_decode(result, alert);
  }
  cr.context = v.p;
  cr.context_len = v.len;
  result = gtls_msg_extensions(&r, limits->max_extensions, exts, &ext_count);
  if (result == GTLS_OK) {
    result = gtls_reader_end(&r);
  }
  if (result == GTLS_OK && ext_count == 0) {
    result = GTLS_ERR_CORRUPT; /* Extension extensions<2..2^16-1>: never empty */
  }
  if (result == GTLS_ERR_PROTOCOL) {
    return cr_fail(result, GTLS_ALERT_ILLEGAL_PARAMETER, alert);
  }
  if (result != GTLS_OK) {
    return cr_decode(result, alert);
  }
  for (i = 0; i < ext_count; i++) {
    e = &exts[i];
    if (cr_forbidden(e->type)) {
      return cr_fail(GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, alert);
    }
    switch (e->type) {
      case GTLS_EXT_SIGNATURE_ALGORITHMS:
        gtls_reader_init(&v, e->data, e->len);
        result = cr_schemes(&v, 1, cr.sig_algs, &cr.sig_alg_count);
        has_sig_algs = 1;
        break;
      case GTLS_EXT_SIGNATURE_ALGORITHMS_CERT:
        gtls_reader_init(&v, e->data, e->len);
        result = cr_schemes(&v, 1, cr.sig_algs_cert, &cr.sig_alg_cert_count);
        cr.has_sig_algs_cert = 1;
        break;
      case GTLS_EXT_CERTIFICATE_AUTHORITIES:
        result = cr_authorities13(e, limits, &cr);
        break;
      case GTLS_EXT_OID_FILTERS:
        result = cr_filters(e, limits, &cr);
        break;
      case GTLS_EXT_STATUS_REQUEST:
        /* Section 4.4.2.1: the server sends it empty. */
        result = e->len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT;
        cr.has_status_request = 1;
        break;
      default:
        /* signed_certificate_timestamp, which a server may send here and
         * this client does not answer, and every type not named. */
        break;
    }
    if (result != GTLS_OK) {
      return cr_decode(result, alert);
    }
  }
  if (!has_sig_algs) {
    return cr_fail(GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION, alert);
  }
  *out = cr;
  return GTLS_OK;
}

GTLS_Result gtls_msg_parse_certificate_request12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertRequest * out, unsigned * alert) {
  GTLS_Reader r;
  GTLS_Reader types;
  GTLS_Reader names;
  GTLS_CertRequest cr;
  GTLS_Result result;

  memset(&cr, 0, sizeof cr);
  cr.tls12 = 1;
  gtls_reader_init(&r, body, len);
  result = gtls_reader_vector(&r, 1, 1, 0, &types);
  if (result == GTLS_OK) {
    cr.cert_types = types.p;
    cr.cert_type_count = types.len;
    result = cr_schemes(&r, 0, cr.sig_algs, &cr.sig_alg_count);
  }
  if (result == GTLS_OK) {
    result = gtls_reader_vector(&r, 2, 0, 0, &names); /* may be empty in 1.2 */
  }
  if (result == GTLS_OK && gtls_reader_left(&r) != 0) {
    result = GTLS_ERR_CORRUPT;
  }
  if (result == GTLS_OK) {
    result = cr_names(names.p, names.len, limits, &cr.authority_count);
  }
  if (result != GTLS_OK) {
    return cr_decode(result, alert);
  }
  cr.has_authorities = 1;
  cr.authorities = names.p;
  cr.authorities_len = names.len;
  *out = cr;
  return GTLS_OK;
}

int gtls_msg_cr_authority_next(const GTLS_CertRequest * cr, size_t * off,
    const unsigned char ** dn, size_t * dn_len) {
  size_t n;

  if (*off > cr->authorities_len || cr->authorities_len - *off < 2u) {
    return 0;
  }
  n = ((size_t)cr->authorities[*off] << 8) | cr->authorities[*off + 1u];
  if (n > cr->authorities_len - *off - 2u) {
    return 0; /* a list the parser did not accept: never a view past it */
  }
  *dn = cr->authorities + *off + 2u;
  *dn_len = n;
  *off += 2u + n;
  return 1;
}

int gtls_msg_cr_filter_next(const GTLS_CertRequest * cr, size_t * off,
    const unsigned char ** oid, size_t * oid_len,
    const unsigned char ** values, size_t * values_len) {
  const unsigned char * p = cr->filters;
  const size_t end = cr->filters_len;
  size_t at = *off;
  size_t o;
  size_t v;

  if (at >= end) {
    return 0;
  }
  o = p[at];
  if (end - at - 1u < o + 2u) {
    return 0; /* a list the parser did not accept: never a view past it */
  }
  v = ((size_t)p[at + 1u + o] << 8) | p[at + 2u + o];
  if (end - at - 3u - o < v) {
    return 0;
  }
  *oid_len = o;
  *oid = p + at + 1u;
  *values_len = v;
  *values = p + at + 3u + o;
  *off = at + 3u + o + v;
  return 1;
}

/** Write a DistinguishedName list's length and contents; past 65535 bytes is a limit. */
static void cr_write_names(GTLS_Buf * b, const GTLS_CertRequestParams * p) {
  size_t list = gtls_buf_begin(b, 2);
  size_t i;

  for (i = 0; i < p->authority_count; i++) {
    gtls_buf_u16(b, (unsigned)p->authority_lens[i]);
    (void)gtls_buf_append(b, p->authorities[i], p->authority_lens[i]);
  }
  gtls_buf_end(b, list, 2);
}

/**
 * The arguments both versions check: a signature list, and every name present,
 * not too long for its field and a well-formed DER Name. A list longer than
 * a parser here would read (::GTLS_CH_LIST_MAX schemes) is a limit.
 */
static GTLS_Result cr_params_check(const GTLS_CertRequestParams * p) {
  size_t i;

  if (p->sig_algs == NULL || p->sig_alg_count == 0 ||
      (p->sig_algs_cert == NULL && p->sig_alg_cert_count != 0) ||
      (p->authorities == NULL && p->authority_count != 0) ||
      (p->authority_count != 0 && p->authority_lens == NULL)) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < p->authority_count; i++) {
    if (p->authorities[i] == NULL || p->authority_lens[i] > 0xffffu ||
        gcert_x509_name_equal(p->authorities[i], p->authority_lens[i],
            p->authorities[i], p->authority_lens[i]) != GCERT_OK) {
      return GTLS_ERR_INVALID;
    }
  }
  if (p->sig_alg_count > GTLS_CH_LIST_MAX || p->sig_alg_cert_count > GTLS_CH_LIST_MAX) {
    return GTLS_ERR_LIMIT;
  }
  return GTLS_OK;
}

GTLS_Result gtls_msg_build_certificate_request(const GTLS_CertRequestParams * p,
    GTLS_Buf * out) {
  size_t start;
  size_t ext_at;
  size_t at;
  GTLS_Result result;

  if (p == NULL || out == NULL ||
      (p->context == NULL && p->context_len != 0) || p->context_len > 255u ||
      p->cert_type_count != 0) {
    return GTLS_ERR_INVALID;
  }
  result = cr_params_check(p);
  if (result != GTLS_OK) {
    return result;
  }
  start = out->len;
  begin_message(out, GTLS_HS_CERTIFICATE_REQUEST);
  gtls_buf_u8(out, (unsigned)p->context_len);
  (void)gtls_buf_append(out, p->context, p->context_len);
  ext_at = gtls_buf_begin(out, 2);
  write_schemes(out, GTLS_EXT_SIGNATURE_ALGORITHMS, p->sig_algs, p->sig_alg_count);
  if (p->sig_alg_cert_count != 0) {
    write_schemes(out, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, p->sig_algs_cert,
        p->sig_alg_cert_count);
  }
  if (p->authority_count != 0) {
    ext_begin(out, GTLS_EXT_CERTIFICATE_AUTHORITIES, &at);
    cr_write_names(out, p);
    gtls_buf_end(out, at, 2);
  }
  if (p->status_request) {
    ext_begin(out, GTLS_EXT_STATUS_REQUEST, &at);
    gtls_buf_end(out, at, 2);
  }
  gtls_buf_end(out, ext_at, 2);
  return finish_message(out, start);
}

GTLS_Result gtls_msg_build_certificate_request12(const GTLS_CertRequestParams * p,
    GTLS_Buf * out) {
  size_t start;
  size_t list;
  size_t i;
  GTLS_Result result;

  if (p == NULL || out == NULL || p->cert_types == NULL ||
      p->cert_type_count == 0 || p->cert_type_count > 255u ||
      p->context_len != 0 || p->sig_alg_cert_count != 0 || p->status_request) {
    return GTLS_ERR_INVALID;
  }
  result = cr_params_check(p);
  if (result != GTLS_OK) {
    return result;
  }
  start = out->len;
  begin_message(out, GTLS_HS_CERTIFICATE_REQUEST);
  gtls_buf_u8(out, (unsigned)p->cert_type_count);
  (void)gtls_buf_append(out, p->cert_types, p->cert_type_count);
  list = gtls_buf_begin(out, 2);
  for (i = 0; i < p->sig_alg_count; i++) {
    gtls_buf_u16(out, (unsigned)p->sig_algs[i]);
  }
  gtls_buf_end(out, list, 2);
  cr_write_names(out, p);
  return finish_message(out, start);
}
