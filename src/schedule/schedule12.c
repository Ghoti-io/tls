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
 * @file schedule12.c
 *
 * The TLS 1.2 key schedule: the PRF (RFC 5246 section 5), the extended master
 * secret (RFC 7627 section 4), the key block and its split for the AEAD suites
 * (RFC 5246 section 6.3, RFC 5288 section 3, RFC 7905 section 2), and Finished
 * (RFC 5246 section 7.4.9).
 *
 * Only the extended master secret is derived. Every secret temporary is in
 * the caller's GTLS_Prf12Scratch (a public function passes one of its own)
 * and wiped on every path, and every output on failure.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/schedule.h>

#include "../core/core_internal.h"
#include "schedule_internal.h"

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

#ifdef GTLS_CT_TEST
#include <valgrind/memcheck.h>
#endif

static const char kExtendedMaster[] = "extended master secret";
static const char kKeyExpansion[] = "key expansion";
static const char kClientFinished[] = "client finished";
static const char kServerFinished[] = "server finished";

/**
 * One HMAC under @p secret over @p a + @p label + @p seed (any of them
 * empty), its state in @p h. The context is made afresh for each MAC, from
 * the secret, and is zero on every path out: gsec_hmac_final wipes it (as
 * hmac.h promises), and so does a failed init. The wipe here is for an update
 * that fails, which no argument these callers pass can cause, so no test sees
 * it; the test sees @p h zero after every call. @p out may be @p a: every
 * input is absorbed before the MAC is written.
 */
static GTLS_Result mac(uint32_t id, const void * secret, size_t secret_len,
    const unsigned char * a, size_t a_len, const char * label,
    size_t label_len, const void * seed, size_t seed_len, unsigned char * out,
    GSEC_Hmac * h) {
  GSEC_Result r = gsec_hmac_init(h, id, secret, secret_len);

  if (r == GSEC_OK) {
    r = gsec_hmac_update(h, a, a_len);
  }
  if (r == GSEC_OK) {
    r = gsec_hmac_update(h, label, label_len);
  }
  if (r == GSEC_OK) {
    r = gsec_hmac_update(h, seed, seed_len);
  }
  if (r == GSEC_OK) {
    r = gsec_hmac_final(h, out);
  }
  (void)gsec_wipe(h, sizeof *h);
  return gtls_from_gsec(r);
}

GTLS_Result gtls_tls12_prf(GTLS_Hash hash, const void * secret,
    size_t secret_len, const char * label, size_t label_len, const void * seed,
    size_t seed_len, void * out, size_t out_len) {
  GTLS_Prf12Scratch w; /* the call wipes what it writes here; a refusal writes nothing */

  return gtls_tls12_prf_in(hash, secret, secret_len, label, label_len, seed,
      seed_len, out, out_len, &w);
}

GTLS_Result gtls_tls12_prf_in(GTLS_Hash hash, const void * secret,
    size_t secret_len, const char * label, size_t label_len, const void * seed,
    size_t seed_len, void * out, size_t out_len, GTLS_Prf12Scratch * w) {
  size_t hlen = gtls_hash_len(hash);
  unsigned char * dst = (unsigned char *)out;
  uint32_t id = gtls_hash_mac_id(hash);
  size_t done = 0;
  GTLS_Result result;

  if (out == NULL || out_len == 0) {
    return GTLS_ERR_INVALID;
  }
  if (w == NULL || hlen == 0 || (secret == NULL && secret_len != 0) ||
      (label == NULL && label_len != 0) || (seed == NULL && seed_len != 0)) {
    (void)gsec_wipe(out, out_len);
    return GTLS_ERR_INVALID;
  }
  /* P_hash: A(0) = label + seed, A(i) = HMAC(secret, A(i-1)), and the
   * output is HMAC(secret, A(1) + label + seed) + HMAC(secret, A(2) + ...). */
  result = mac(id, secret, secret_len, NULL, 0, label, label_len, seed,
      seed_len, w->a, &w->hmac);
  while (result == GTLS_OK && done < out_len) {
    size_t take = out_len - done < hlen ? out_len - done : hlen;

    result = mac(id, secret, secret_len, w->a, hlen, label, label_len, seed,
        seed_len, w->block, &w->hmac);
    if (result == GTLS_OK) {
      memcpy(dst + done, w->block, take);
      done += take;
      if (done < out_len) {
        result = mac(id, secret, secret_len, w->a, hlen, NULL, 0, NULL, 0, w->a,
            &w->hmac);
      }
    }
  }
  (void)gsec_wipe(w->a, sizeof w->a);
  (void)gsec_wipe(w->block, sizeof w->block);
  if (result != GTLS_OK) {
    (void)gsec_wipe(out, out_len);
  }
  return result;
}

GTLS_Result gtls_tls12_master_secret(GTLS_Hash hash, const void * pms,
    size_t pms_len, const void * session_hash, void * out48) {
  GTLS_Prf12Scratch w; /* the call wipes what it writes here; a refusal writes nothing */

  return gtls_tls12_master_secret_in(hash, pms, pms_len, session_hash, out48, &w);
}

GTLS_Result gtls_tls12_master_secret_in(GTLS_Hash hash, const void * pms,
    size_t pms_len, const void * session_hash, void * out48, GTLS_Prf12Scratch * w) {
  size_t hlen = gtls_hash_len(hash);

  if (out48 == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (w == NULL || hlen == 0 || pms == NULL || pms_len == 0 || session_hash == NULL) {
    (void)gsec_wipe(out48, GTLS_TLS12_MASTER_LEN);
    return GTLS_ERR_INVALID;
  }
  return gtls_tls12_prf_in(hash, pms, pms_len, kExtendedMaster,
      sizeof kExtendedMaster - 1u, session_hash, hlen, out48,
      GTLS_TLS12_MASTER_LEN, w);
}

/** The key block (see ::gtls_tls12_key_block), the PRF's temporaries in @p w. */
static GTLS_Result key_block(GTLS_Hash hash, const void * master48,
    const void * client_random, const void * server_random, void * out,
    size_t len, GTLS_Prf12Scratch * w) {
  unsigned char seed[2u * GTLS_TLS12_RANDOM_LEN]; /* public: both randoms */

  if (out == NULL || len == 0) {
    return GTLS_ERR_INVALID;
  }
  if (gtls_hash_len(hash) == 0 || master48 == NULL || client_random == NULL ||
      server_random == NULL) {
    (void)gsec_wipe(out, len);
    return GTLS_ERR_INVALID;
  }
  /* The server's random first (RFC 5246 section 6.3). */
  memcpy(seed, server_random, GTLS_TLS12_RANDOM_LEN);
  memcpy(seed + GTLS_TLS12_RANDOM_LEN, client_random, GTLS_TLS12_RANDOM_LEN);
  return gtls_tls12_prf_in(hash, master48, GTLS_TLS12_MASTER_LEN, kKeyExpansion,
      sizeof kKeyExpansion - 1u, seed, sizeof seed, out, len, w);
}

GTLS_Result gtls_tls12_key_block(GTLS_Hash hash, const void * master48,
    const void * client_random, const void * server_random, void * out,
    size_t len) {
  GTLS_Prf12Scratch w; /* the call wipes what it writes here; a refusal writes nothing */

  return key_block(hash, master48, client_random, server_random, out, len, &w);
}

int gtls_tls12_suite_params(uint32_t suite, GTLS_Hash * hash, GTLS_Aead * aead,
    size_t * key_len, size_t * iv_len) {
  GTLS_Hash h;
  GTLS_Aead a;
  size_t k;
  size_t v;

  switch (suite) {
    case GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
    case GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
      h = GTLS_HASH_SHA256;
      a = GTLS_AEAD_AES_GCM;
      k = 16u;
      v = 4u; /* the implicit salt, RFC 5288 section 3 */
      break;
    case GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
    case GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
      h = GTLS_HASH_SHA384;
      a = GTLS_AEAD_AES_GCM;
      k = 32u;
      v = 4u;
      break;
    case GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
    case GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
      h = GTLS_HASH_SHA256;
      a = GTLS_AEAD_CHACHA20;
      k = 32u;
      v = 12u; /* RFC 7905 section 2 */
      break;
    default:
      return 0;
  }
  if (hash != NULL) {
    *hash = h;
  }
  if (aead != NULL) {
    *aead = a;
  }
  if (key_len != NULL) {
    *key_len = k;
  }
  if (iv_len != NULL) {
    *iv_len = v;
  }
  return 1;
}

GTLS_Result gtls_tls12_traffic_keys(uint32_t suite, const void * master48,
    const void * client_random, const void * server_random,
    GTLS_Tls12Keys * out) {
  GTLS_Prf12Scratch w; /* the call wipes what it writes here; a refusal writes nothing */

  return gtls_tls12_traffic_keys_in(suite, master48, client_random, server_random,
      out, &w);
}

GTLS_Result gtls_tls12_traffic_keys_in(uint32_t suite, const void * master48,
    const void * client_random, const void * server_random,
    GTLS_Tls12Keys * out, GTLS_Prf12Scratch * w) {
  unsigned char * block;
  GTLS_Hash hash = GTLS_HASH_NONE;
  size_t klen = 0;
  size_t ivlen = 0;
  size_t n;
  GTLS_Result result;

  if (out == NULL) {
    return GTLS_ERR_INVALID;
  }
  (void)gsec_wipe(out, sizeof *out);
  if (w == NULL) {
    return GTLS_ERR_INVALID;
  }
  block = w->key_block;
  if (!gtls_tls12_suite_params(suite, &hash, NULL, &klen, &ivlen) || master48 == NULL ||
      client_random == NULL || server_random == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* client_write_key, server_write_key, client_write_IV, server_write_IV:
   * an AEAD suite has no MAC keys (RFC 5246 section 6.3). */
  n = 2u * klen + 2u * ivlen;
  result = key_block(hash, master48, client_random, server_random, block, n, w);
  if (result == GTLS_OK) {
    out->key_len = klen;
    out->iv_len = ivlen;
    memcpy(out->client_key, block, klen);
    memcpy(out->server_key, block + klen, klen);
    memcpy(out->client_iv, block + 2u * klen, ivlen);
    memcpy(out->server_iv, block + 2u * klen + ivlen, ivlen);
  }
  (void)gsec_wipe(w->key_block, sizeof w->key_block);
  if (result != GTLS_OK) {
    (void)gsec_wipe(out, sizeof *out);
  }
  return result;
}

GTLS_Result gtls_tls12_finished_verify_data(GTLS_Hash hash, const void * master,
    int is_client, const void * th, void * out12, GTLS_Prf12Scratch * w) {
  size_t hlen = gtls_hash_len(hash);
  const char * label = is_client ? kClientFinished : kServerFinished;

  if (out12 == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (w == NULL || hlen == 0 || master == NULL || th == NULL) {
    (void)gsec_wipe(out12, GTLS_TLS12_VERIFY_LEN);
    return GTLS_ERR_INVALID;
  }
  /* Both labels are 15 characters. */
  return gtls_tls12_prf_in(hash, master, GTLS_TLS12_MASTER_LEN, label,
      sizeof kClientFinished - 1u, th, hlen, out12, GTLS_TLS12_VERIFY_LEN, w);
}

GTLS_Result gtls_tls12_finished_check(GTLS_Hash hash, const void * master,
    int is_client, const void * th, const void * got, size_t got_len,
    GTLS_Prf12Scratch * w) {
  GSEC_Result same;
  GTLS_Result result;

  if (gtls_hash_len(hash) == 0 || master == NULL || th == NULL || got == NULL ||
      w == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* The length is public. The bytes are compared without branching on them. */
  if (got_len != GTLS_TLS12_VERIFY_LEN) {
    return GTLS_ERR_FINISHED;
  }
  result = gtls_tls12_finished_verify_data(hash, master, is_client, th, w->want, w);
  if (result == GTLS_OK) {
#ifdef GTLS_CT_TEST
    /* As for the TLS 1.3 Finished: tracking stops at the door of gsec_equal,
     * whose own verdict branch is the answer and is public. */
    VALGRIND_MAKE_MEM_DEFINED(w->want, sizeof w->want);
#endif
    same = gsec_equal(w->want, got, sizeof w->want);
    result = same == GSEC_OK ? GTLS_OK
        : (same == GSEC_ERR_MISMATCH ? GTLS_ERR_FINISHED : gtls_from_gsec(same));
  }
  (void)gsec_wipe(w->want, sizeof w->want);
  return result;
}
