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
 * @file record.c
 *
 * Record protection. RFC 8446 section 5: the TLSInnerPlaintext, the AEAD
 * with a nonce built from the sequence number, and the padding rules. And
 * the TLS 1.2 AEAD record of RFC 5246 section 6.2.3.3, which shares the
 * keys structure, the AEAD dispatch and the counter rules.
 */

#include <ghoti.io/tls/macros.h>

#include "record_internal.h"

#include "../core/core_internal.h"

#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/chacha20_poly1305.h>
#include <ghoti.io/security/secret.h>

#include <ghoti.io/tls/schedule.h>

#include <string.h>

void gtls_record_keys_wipe(GTLS_RecordKeys * k) {
  if (k != NULL) {
    (void)gsec_wipe(k, sizeof *k);
  }
}

static uint64_t resolve_limit(uint64_t limit) {
  return limit == 0 || limit > UINT64_MAX - 1u ? UINT64_MAX - 1u : limit;
}

/** Keys installed for the TLS 1.3 reading. */
static int is13(const GTLS_RecordKeys * k) {
  return k->active && k->version == GTLS_RECORD_V13;
}

/** Keys installed for the TLS 1.2 reading. */
static int is12(const GTLS_RecordKeys * k) {
  return k->active && k->version == GTLS_RECORD_V12;
}

/** The TLS 1.3 reading of @p k: the suite names the AEAD and the key length. */
static void reading13(GTLS_RecordKeys * k, uint32_t suite) {
  k->version = GTLS_RECORD_V13;
  k->suite = suite;
  k->aead = suite == GTLS_SUITE_CHACHA20_POLY1305_SHA256 ? GTLS_RECORD_AEAD_CHACHA20
      : GTLS_RECORD_AEAD_AES_GCM;
  k->key_len = gtls_suite_key_len(suite);
}

/* AES expands its key once per key rather than once per record. */
static GTLS_Result prepare(GTLS_RecordKeys * k) {
  GTLS_Result result = GTLS_OK;

  if (k->aead == GTLS_RECORD_AEAD_AES_GCM) {
    result = gtls_from_gsec(gsec_aes_gcm_init(&k->gcm, k->key, k->key_len));
  }
  if (result != GTLS_OK) {
    gtls_record_keys_wipe(k);
    return result;
  }
  k->active = 1;
  return GTLS_OK;
}

GTLS_Result gtls_record_keys_from_raw(GTLS_RecordKeys * k, uint32_t suite,
    const void * key, const void * iv, uint64_t limit) {
  size_t key_len = gtls_suite_key_len(suite);

  if (k == NULL || key == NULL || iv == NULL || key_len == 0) {
    return GTLS_ERR_INVALID;
  }
  memset(k, 0, sizeof *k);
  reading13(k, suite);
  memcpy(k->key, key, key_len);
  memcpy(k->iv, iv, GTLS_IV_LEN);
  k->seq = 0;
  k->limit = resolve_limit(limit);
  return prepare(k);
}

GTLS_Result gtls_record_keys_from_secret(GTLS_RecordKeys * k, uint32_t suite,
    const void * traffic_secret, uint64_t limit) {
  GTLS_Result result;

  if (k == NULL || traffic_secret == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* The key and IV are derived straight into the structure that keeps them:
   * there is no temporary to wipe. */
  memset(k, 0, sizeof *k);
  result = gtls_traffic_keys(suite, traffic_secret, k->key, k->iv);
  if (result != GTLS_OK) {
    return result; /* k is zero, and gtls_traffic_keys wipes what it wrote */
  }
  reading13(k, suite);
  k->seq = 0;
  k->limit = resolve_limit(limit);
  return prepare(k);
}

GTLS_Result gtls_record_next_secret(uint32_t suite, const void * secret,
    void * out, unsigned char * tmp) {
  GTLS_Hash hash = gtls_suite_hash(suite);
  GTLS_Result result;

  if (hash == GTLS_HASH_NONE || secret == NULL || out == NULL || tmp == NULL) {
    return GTLS_ERR_INVALID;
  }
  result = gtls_hkdf_expand_label(hash, secret, gtls_hash_len(hash),
      "traffic upd", NULL, 0, tmp, gtls_hash_len(hash));
  if (result == GTLS_OK) {
    memcpy(out, tmp, gtls_hash_len(hash));
  }
  (void)gsec_wipe(tmp, GTLS_HASH_MAX);
  return result;
}

/**
 * The per-record nonce (RFC 8446 section 5.3): the 64-bit sequence number,
 * big-endian, left-padded with zeros to the IV's length, xor the static IV.
 */
static void build_nonce(const GTLS_RecordKeys * k, unsigned char * nonce) {
  unsigned i;

  memcpy(nonce, k->iv, GTLS_IV_LEN);
  for (i = 0; i < 8u; i++) {
    nonce[GTLS_IV_LEN - 1u - i] ^= (unsigned char)(k->seq >> (8u * i));
  }
}

/**
 * The one AEAD dispatch both readings use: the AEAD resolved at install, a
 * 12-byte nonce, and @p aad_len bytes of additional data (the 5-byte header
 * in TLS 1.3, the 13 bytes of RFC 5246 section 6.2.3.3 in TLS 1.2).
 */
static GTLS_Result aead_seal(const GTLS_RecordKeys * k, const unsigned char * nonce,
    const unsigned char * aad, size_t aad_len, const unsigned char * in, size_t n,
    unsigned char * ct, unsigned char * tag) {
  if (k->aead == GTLS_RECORD_AEAD_CHACHA20) {
    return gtls_from_gsec(gsec_chacha20_poly1305_encrypt(k->key, nonce, aad,
        aad_len, in, n, ct, tag));
  }
  return gtls_from_gsec(gsec_aes_gcm_seal(&k->gcm, nonce, GTLS_IV_LEN, aad,
      aad_len, in, n, ct, tag, GTLS_RECORD_TAG));
}

/** The opening half of ::aead_seal. */
static GTLS_Result aead_open(const GTLS_RecordKeys * k, const unsigned char * nonce,
    const unsigned char * aad, size_t aad_len, const unsigned char * ct, size_t n,
    unsigned char * pt, const unsigned char * tag) {
  if (k->aead == GTLS_RECORD_AEAD_CHACHA20) {
    return gtls_from_gsec(gsec_chacha20_poly1305_decrypt(k->key, nonce, aad,
        aad_len, ct, n, pt, tag));
  }
  return gtls_from_gsec(gsec_aes_gcm_open(&k->gcm, nonce, GTLS_IV_LEN, aad,
      aad_len, ct, n, pt, tag, GTLS_RECORD_TAG));
}

/**
 * Room for one whole record of @p total bytes at the end of @p out, with the
 * growth doubling: a buffer that grew a piece at a time would leave the
 * plaintext in the blocks it left behind. ::GTLS_ERR_LIMIT past the buffer's
 * cap; on any failure the buffer is as it was.
 */
static GTLS_Result record_room(GTLS_Buf * out, size_t total) {
  size_t want;
  GTLS_Result result;

  if (total > out->max - out->len) {
    return GTLS_ERR_LIMIT;
  }
  want = out->len + total;
  if (want > out->cap) {
    size_t doubled = out->cap > out->max / 2u ? out->max : out->cap * 2u;

    if (doubled > want) {
      want = doubled;
    }
    result = gtls_buf_reserve(out, want);
    if (result != GTLS_OK) {
      out->err = GTLS_OK; /* the buffer is as it was */
      return result;
    }
  }
  return GTLS_OK;
}

GTLS_Result gtls_record_plain(unsigned type, unsigned version, const void * pt,
    size_t pt_len, GTLS_Buf * out) {
  size_t mark;

  if (out == NULL || (pt == NULL && pt_len != 0)) {
    return GTLS_ERR_INVALID;
  }
  if (pt_len > GTLS_RECORD_PLAIN_MAX) {
    return GTLS_ERR_LIMIT;
  }
  if (out->err != GTLS_OK) {
    return out->err;
  }
  if (GTLS_RECORD_HEADER + pt_len > out->max - out->len) {
    return GTLS_ERR_LIMIT;
  }
  mark = out->len;
  gtls_buf_u8(out, type);
  gtls_buf_u16(out, version);
  gtls_buf_u16(out, (unsigned)pt_len);
  (void)gtls_buf_append(out, pt, pt_len);
  if (out->err != GTLS_OK) {
    GTLS_Result err = out->err;

    out->len = mark;
    out->err = GTLS_OK;
    return err;
  }
  return GTLS_OK;
}

GTLS_Result gtls_record_seal(GTLS_RecordKeys * k, unsigned inner_type,
    const void * pt, size_t pt_len, size_t padding, GTLS_Buf * out) {
  unsigned char * rec;
  size_t inner_len;
  size_t cipher_len;
  size_t total;
  GTLS_Result result;

  if (k == NULL || out == NULL || !is13(k) || (pt == NULL && pt_len != 0) ||
      inner_type == 0 || inner_type > 255u) {
    return GTLS_ERR_INVALID;
  }
  if (pt_len > GTLS_RECORD_PLAIN_MAX ||
      padding > GTLS_RECORD_PLAIN_MAX + 256u - GTLS_RECORD_TAG - 1u - pt_len) {
    return GTLS_ERR_LIMIT;
  }
  if (k->seq >= k->limit) {
    return GTLS_ERR_LIMIT;
  }
  if (out->err != GTLS_OK) {
    return out->err;
  }
  inner_len = pt_len + 1u + padding;
  cipher_len = inner_len + GTLS_RECORD_TAG;
  total = GTLS_RECORD_HEADER + cipher_len;
  result = record_room(out, total);
  if (result != GTLS_OK) {
    return result;
  }
  rec = out->data + out->len;
  rec[0] = GTLS_CT_APPLICATION_DATA;
  rec[1] = 0x03;
  rec[2] = 0x03;
  rec[3] = (unsigned char)(cipher_len >> 8);
  rec[4] = (unsigned char)cipher_len;
  if (pt_len != 0) {
    memcpy(rec + GTLS_RECORD_HEADER, pt, pt_len);
  }
  rec[GTLS_RECORD_HEADER + pt_len] = (unsigned char)inner_type;
  memset(rec + GTLS_RECORD_HEADER + pt_len + 1u, 0, padding);
  build_nonce(k, k->nonce);
  result = aead_seal(k, k->nonce, rec, GTLS_RECORD_HEADER, rec + GTLS_RECORD_HEADER, inner_len,
      rec + GTLS_RECORD_HEADER, rec + GTLS_RECORD_HEADER + inner_len);
  (void)gsec_wipe(k->nonce, sizeof k->nonce);
  if (result == GTLS_OK) {
    out->len += total;
    k->seq++;
  }
  /* A sealing that failed (the cipher refuses only a key or nonce this code
   * did not make) leaves its input in out's spare room, which is wiped with
   * the buffer. */
  return result;
}

GTLS_Result gtls_record_open(GTLS_RecordKeys * k, const unsigned char * header,
    const unsigned char * ct, size_t ct_len, size_t max_padding,
    unsigned char * pt, size_t * pt_len, unsigned * inner_type) {
  size_t body;
  size_t i;
  size_t pad;
  GTLS_Result result;

  if (k == NULL || header == NULL || ct == NULL || pt == NULL || pt_len == NULL ||
      inner_type == NULL || !is13(k)) {
    return GTLS_ERR_INVALID;
  }
  if (ct_len > GTLS_RECORD_CIPHER_MAX) {
    return GTLS_ERR_LIMIT;
  }
  if (ct_len < GTLS_RECORD_TAG) {
    /* No room for the tag: it cannot have been sealed. (A record of just a
     * tag opens, if it is genuine, to nothing, which has no content type.) */
    return GTLS_ERR_MISMATCH;
  }
  if (k->seq >= k->limit) {
    return GTLS_ERR_LIMIT;
  }
  body = ct_len - GTLS_RECORD_TAG;
  build_nonce(k, k->nonce);
  result = aead_open(k, k->nonce, header, GTLS_RECORD_HEADER, ct, body, pt, ct + body);
  (void)gsec_wipe(k->nonce, sizeof k->nonce);
  if (result != GTLS_OK) {
    (void)gsec_wipe(pt, body);
    return result;
  }
  /* The record is authentic from here, so scanning it for the content type
   * reveals nothing an attacker chose: the last nonzero byte is the type
   * and the zeros after it are the padding (section 5.4). */
  for (i = body; i > 0 && pt[i - 1u] == 0; i--) {
  }
  if (i == 0) {
    (void)gsec_wipe(pt, body);
    return GTLS_ERR_PROTOCOL;
  }
  pad = body - i;
  if (pad > max_padding || i - 1u > GTLS_RECORD_PLAIN_MAX) {
    (void)gsec_wipe(pt, body);
    return GTLS_ERR_LIMIT;
  }
  *inner_type = pt[i - 1u];
  *pt_len = i - 1u;
  (void)gsec_wipe(pt + i - 1u, body - (i - 1u));
  k->seq++;
  return GTLS_OK;
}

/* ------------------------------------------------------------------ TLS 1.2 */

/** The AEAD and key length of a TLS 1.2 suite (RFC 5289, RFC 7905); 0 for any other. */
static int suite12(uint32_t suite, GTLS_RecordAead * aead, size_t * key_len) {
  switch (suite) {
    case GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
    case GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
      *aead = GTLS_RECORD_AEAD_AES_GCM;
      *key_len = 16u;
      return 1;
    case GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
    case GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
      *aead = GTLS_RECORD_AEAD_AES_GCM;
      *key_len = 32u;
      return 1;
    case GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
    case GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
      *aead = GTLS_RECORD_AEAD_CHACHA20;
      *key_len = 32u;
      return 1;
    default:
      return 0;
  }
}

GTLS_Result gtls_record12_keys_install(GTLS_RecordKeys * k, uint32_t suite,
    const GTLS_Tls12Keys * keys, int client_write, uint64_t limit) {
  GTLS_RecordAead aead = GTLS_RECORD_AEAD_NONE;
  size_t key_len = 0;
  size_t iv_len;

  if (k == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* The keys k held go first, whatever follows: a switch that fails must not
   * leave the old state in use. */
  gtls_record_keys_wipe(k);
  if (keys == NULL || !suite12(suite, &aead, &key_len)) {
    return GTLS_ERR_INVALID;
  }
  iv_len = aead == GTLS_RECORD_AEAD_AES_GCM ? GTLS_RECORD12_SALT : GTLS_IV_LEN;
  if (keys->key_len != key_len || keys->iv_len != iv_len) {
    return GTLS_ERR_INVALID;
  }
  k->version = GTLS_RECORD_V12;
  k->suite = suite;
  k->aead = aead;
  k->key_len = key_len;
  memcpy(k->key, client_write ? keys->client_key : keys->server_key, key_len);
  memcpy(k->iv, client_write ? keys->client_iv : keys->server_iv, iv_len);
  k->seq = 0; /* a new read or write state starts at 0 (RFC 5246 section 6.1) */
  k->limit = resolve_limit(limit);
  return prepare(k);
}

/**
 * The TLS 1.2 additional data (RFC 5246 section 6.2.3.3): seq_num, 8 bytes
 * big-endian; the type and the two version bytes, from @p type_version, a
 * record header; and @p len, the plaintext's length.
 */
static void aad12(uint64_t seq, const unsigned char * type_version, size_t len,
    unsigned char * aad) {
  unsigned i;

  for (i = 0; i < 8u; i++) {
    aad[i] = (unsigned char)(seq >> (56u - 8u * i));
  }
  aad[8] = type_version[0];
  aad[9] = type_version[1];
  aad[10] = type_version[2];
  aad[11] = (unsigned char)(len >> 8);
  aad[12] = (unsigned char)len;
}

/**
 * The TLS 1.2 per-record nonce, into the work area. ChaCha20-Poly1305: the IV
 * xor the sequence number, as in TLS 1.3 (RFC 7905 section 2). AES-GCM: the
 * 4-byte salt, then the 8-byte @p explicit_part (RFC 5288 section 3).
 */
static void nonce12(GTLS_RecordKeys * k, const unsigned char * explicit_part) {
  if (k->aead == GTLS_RECORD_AEAD_CHACHA20) {
    build_nonce(k, k->nonce); /* RFC 7905 section 2 */
    return;
  }
  memcpy(k->nonce, k->iv, GTLS_RECORD12_SALT);
  memcpy(k->nonce + GTLS_RECORD12_SALT, explicit_part, GTLS_RECORD12_EXPLICIT);
}

GTLS_Result gtls_record12_seal(GTLS_RecordKeys * k, unsigned type,
    const void * pt, size_t pt_len, GTLS_Buf * out) {
  unsigned char aad[GTLS_RECORD12_AAD];
  unsigned char * rec;
  unsigned char * ct;
  size_t explicit_len;
  size_t body;
  size_t total;
  unsigned i;
  GTLS_Result result;

  if (k == NULL || out == NULL || !is12(k) || (pt == NULL && pt_len != 0)) {
    return GTLS_ERR_INVALID;
  }
  /* No ChangeCipherSpec is ever protected: nothing renegotiates. */
  if (type != GTLS_CT_ALERT && type != GTLS_CT_HANDSHAKE &&
      type != GTLS_CT_APPLICATION_DATA) {
    return GTLS_ERR_INVALID;
  }
  if (pt_len > GTLS_RECORD_PLAIN_MAX) {
    return GTLS_ERR_LIMIT;
  }
  if (out->err != GTLS_OK) {
    return out->err;
  }
  if (k->seq >= k->limit) {
    return GTLS_ERR_LIMIT; /* refused, never wrapped */
  }
  explicit_len = k->aead == GTLS_RECORD_AEAD_AES_GCM ? GTLS_RECORD12_EXPLICIT : 0u;
  body = explicit_len + pt_len + GTLS_RECORD_TAG;
  total = GTLS_RECORD_HEADER + body;
  result = record_room(out, total);
  if (result != GTLS_OK) {
    return result;
  }
  rec = out->data + out->len;
  rec[0] = (unsigned char)type;
  rec[1] = 0x03;
  rec[2] = 0x03;
  rec[3] = (unsigned char)(body >> 8);
  rec[4] = (unsigned char)body;
  /* The explicit part is the sequence number (RFC 9325 section 7.2.1): no
   * two records under one key share a nonce, and the caller cannot pick one. */
  for (i = 0; i < explicit_len; i++) {
    rec[GTLS_RECORD_HEADER + i] = (unsigned char)(k->seq >> (56u - 8u * i));
  }
  ct = rec + GTLS_RECORD_HEADER + explicit_len;
  if (pt_len != 0) {
    memcpy(ct, pt, pt_len);
  }
  aad12(k->seq, rec, pt_len, aad);
  nonce12(k, rec + GTLS_RECORD_HEADER);
  result = aead_seal(k, k->nonce, aad, GTLS_RECORD12_AAD, ct, pt_len, ct, ct + pt_len);
  (void)gsec_wipe(k->nonce, sizeof k->nonce);
  if (result != GTLS_OK) {
    (void)gsec_wipe(rec, total); /* the plaintext copied in */
    return result;
  }
  out->len += total;
  k->seq++;
  return GTLS_OK;
}

GTLS_Result gtls_record12_open(GTLS_RecordKeys * k, const unsigned char * header,
    const unsigned char * body, size_t body_len, unsigned char * pt,
    size_t * pt_len) {
  unsigned char aad[GTLS_RECORD12_AAD];
  size_t explicit_len;
  size_t n;
  GTLS_Result result;

  if (k == NULL || header == NULL || body == NULL || pt == NULL || pt_len == NULL ||
      !is12(k) || (((size_t)header[3] << 8) | header[4]) != body_len) {
    return GTLS_ERR_INVALID;
  }
  explicit_len = k->aead == GTLS_RECORD_AEAD_AES_GCM ? GTLS_RECORD12_EXPLICIT : 0u;
  if (body_len > GTLS_RECORD_PLAIN_MAX + explicit_len + GTLS_RECORD_TAG) {
    return GTLS_ERR_LIMIT; /* the plaintext would pass 2^14: record_overflow */
  }
  if (body_len < explicit_len + GTLS_RECORD_TAG) {
    return GTLS_ERR_MISMATCH; /* no room for the nonce and the tag */
  }
  if (k->seq >= k->limit) {
    return GTLS_ERR_LIMIT; /* refused, never wrapped */
  }
  n = body_len - explicit_len - GTLS_RECORD_TAG;
  /* The type and version as received: a record that says another is
   * another record. The explicit part is the peer's choice, read as sent. */
  aad12(k->seq, header, n, aad);
  nonce12(k, body);
  result = aead_open(k, k->nonce, aad, GTLS_RECORD12_AAD, body + explicit_len, n, pt,
      body + explicit_len + n);
  (void)gsec_wipe(k->nonce, sizeof k->nonce);
  if (result != GTLS_OK) {
    (void)gsec_wipe(pt, n); /* nothing of a forged record stays */
    return result;
  }
  *pt_len = n;
  k->seq++;
  return GTLS_OK;
}
