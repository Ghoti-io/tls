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
 * @file schedule.h
 *
 * The TLS 1.3 key schedule's public pieces: cipher suites, HKDF-Expand-Label,
 * Derive-Secret, and the key and IV a traffic secret yields.
 *
 * RFC 8446 section 7. A QUIC caller derives its packet protection keys from
 * a traffic secret with HKDF-Expand-Label and its own labels (RFC 9001
 * section 5.1), so that function is exported rather than hidden behind the
 * connection. Nothing here prints or returns a secret except into a buffer
 * the caller supplied, and every function wipes its intermediate keys.
 *
 * The three TLS 1.3 suites differ here only in hash and key length; the AEAD
 * itself belongs to the record layer, which is a later piece.
 *
 * The TLS 1.2 schedule is here too: the PRF (RFC 5246 section 5), the
 * extended master secret (RFC 7627), and the key block and its split into
 * write keys and IVs for the six AEAD suites.
 */

#ifndef GHOTI_IO_GTLS_SCHEDULE_H
#define GHOTI_IO_GTLS_SCHEDULE_H

#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A hash a suite uses, which is also the HKDF hash and the transcript hash. */
typedef enum GTLS_Hash {
  GTLS_HASH_NONE = 0,   ///< Not selected.
  GTLS_HASH_SHA256 = 1, ///< SHA-256, 32 bytes.
  GTLS_HASH_SHA384 = 2  ///< SHA-384, 48 bytes.
} GTLS_Hash;

/** Longest digest any suite here uses, in bytes. */
#define GTLS_HASH_MAX 48u

/** Longest AEAD key any suite here uses, in bytes. */
#define GTLS_KEY_MAX 32u

/** Every TLS 1.3 AEAD uses a 12-byte IV. */
#define GTLS_IV_LEN 12u

/** @brief A TLS 1.3 cipher suite, by its IANA code point. */
typedef enum GTLS_Suite {
  GTLS_SUITE_NONE = 0,                          ///< Not selected.
  GTLS_SUITE_AES_128_GCM_SHA256 = 0x1301,       ///< TLS_AES_128_GCM_SHA256.
  GTLS_SUITE_AES_256_GCM_SHA384 = 0x1302,       ///< TLS_AES_256_GCM_SHA384.
  GTLS_SUITE_CHACHA20_POLY1305_SHA256 = 0x1303  ///< TLS_CHACHA20_POLY1305_SHA256.
} GTLS_Suite;

/** @brief 1 if @p suite is one of the three TLS 1.3 suites, else 0. */
GTLS_API int gtls_suite_valid(uint32_t suite);

/** @brief The hash of @p suite, or ::GTLS_HASH_NONE for an unknown suite. */
GTLS_API GTLS_Hash gtls_suite_hash(uint32_t suite);

/** @brief The AEAD key length of @p suite, or 0 for an unknown suite. */
GTLS_API size_t gtls_suite_key_len(uint32_t suite);

/** @brief The digest length of @p hash, or 0 for ::GTLS_HASH_NONE. */
GTLS_API size_t gtls_hash_len(GTLS_Hash hash);

/**
 * @brief HKDF-Expand-Label (RFC 8446 section 7.1).
 *
 * @param hash The suite's hash.
 * @param secret The PRK, @p secret_len bytes.
 * @param label The label without the "tls13 " prefix, which is added here.
 *   At most 249 characters.
 * @param context The context, or NULL when @p context_len is 0.
 * @param out Receives @p out_len bytes. Wiped on failure.
 * @param out_len At most 65535.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID, or ::GTLS_ERR_LIMIT.
 */
GTLS_API GTLS_Result gtls_hkdf_expand_label(GTLS_Hash hash, const void * secret,
    size_t secret_len, const char * label, const void * context,
    size_t context_len, void * out, size_t out_len);

/**
 * @brief Derive-Secret: HKDF-Expand-Label with the transcript hash as context.
 *
 * @param transcript_hash The hash of the messages so far, one digest of @p hash.
 * @param out One digest of @p hash.
 * @return As ::gtls_hkdf_expand_label.
 */
GTLS_API GTLS_Result gtls_derive_secret(GTLS_Hash hash, const void * secret,
    size_t secret_len, const char * label, const void * transcript_hash,
    void * out);

/**
 * @brief The AEAD key and IV a traffic secret yields (RFC 8446 section 7.3).
 *
 * @param suite One of ::GTLS_Suite.
 * @param secret A traffic secret, one digest long.
 * @param key Receives ::gtls_suite_key_len bytes. At most ::GTLS_KEY_MAX.
 * @param iv Receives ::GTLS_IV_LEN bytes.
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_traffic_keys(uint32_t suite, const void * secret,
    void * key, void * iv);

/* ------------------------------------------------------------------ TLS 1.2 */

/** A TLS 1.2 master secret is 48 bytes (RFC 5246 section 8.1). */
#define GTLS_TLS12_MASTER_LEN 48u

/** ClientHello.random and ServerHello.random are 32 bytes each. */
#define GTLS_TLS12_RANDOM_LEN 32u

/** A TLS 1.2 Finished carries 12 bytes of verify_data (RFC 5246 section 7.4.9). */
#define GTLS_TLS12_VERIFY_LEN 12u

/**
 * @brief The TLS 1.2 cipher suites whose keys ::gtls_tls12_traffic_keys
 * derives, by their IANA code point.
 *
 * Each is ECDHE with an AEAD: AES-GCM (RFC 5289) or ChaCha20-Poly1305
 * (RFC 7905). No other TLS 1.2 suite is built; ::gtls_suite_valid is about
 * TLS 1.3 only and is 0 for every one of these.
 */
typedef enum GTLS_Tls12Suite {
  GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B,       ///< P_SHA256, AES-128-GCM.
  GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C,       ///< P_SHA384, AES-256-GCM.
  GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F,         ///< P_SHA256, AES-128-GCM.
  GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030,         ///< P_SHA384, AES-256-GCM.
  GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA8,   ///< P_SHA256, ChaCha20-Poly1305.
  GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA9  ///< P_SHA256, ChaCha20-Poly1305.
} GTLS_Tls12Suite;

/**
 * @brief The write keys and IVs of both directions of a TLS 1.2 connection,
 * as the key block is split for an AEAD suite (RFC 5246 section 6.3).
 *
 * An AEAD suite has no MAC keys, so the block is client_write_key,
 * server_write_key, client_write_IV, server_write_IV, in that order.
 *
 * The IV is the suite's fixed part of the nonce:
 * - AES-GCM: a 4-byte implicit salt, to which each record adds an 8-byte
 *   explicit part (RFC 5288 section 3);
 * - ChaCha20-Poly1305: a 12-byte IV, XORed with the sequence number
 *   (RFC 7905 section 2).
 *
 * Key material: wipe it when done with it.
 */
typedef struct GTLS_Tls12Keys {
  size_t key_len;                           ///< 16 or 32. Public.
  size_t iv_len;                            ///< 4 (AES-GCM) or 12 (ChaCha20-Poly1305). Public.
  unsigned char client_key[GTLS_KEY_MAX];   ///< client_write_key, @c key_len bytes.
  unsigned char server_key[GTLS_KEY_MAX];   ///< server_write_key, @c key_len bytes.
  unsigned char client_iv[GTLS_IV_LEN];     ///< client_write_IV, @c iv_len bytes.
  unsigned char server_iv[GTLS_IV_LEN];     ///< server_write_IV, @c iv_len bytes.
} GTLS_Tls12Keys;

/**
 * @brief The TLS 1.2 PRF: P_hash(secret, label + seed), truncated to
 * @p out_len bytes (RFC 5246 section 5).
 *
 * A TLS 1.2 suite names the PRF's hash; every suite here uses SHA-256 or
 * SHA-384. The label is ASCII without a terminating NUL, as the RFC writes it
 * ("master secret", "key expansion", "client finished", ...).
 *
 * @param hash ::GTLS_HASH_SHA256 or ::GTLS_HASH_SHA384.
 * @param secret The secret, @p secret_len bytes. NULL only when
 *   @p secret_len is 0 (HMAC allows an empty key).
 * @param label The label, @p label_len bytes. NULL only when @p label_len
 *   is 0.
 * @param seed The seed, @p seed_len bytes. NULL only when @p seed_len is 0.
 * @param out Receives @p out_len bytes. Wiped on failure. Must not overlap
 *   @p secret, @p label or @p seed: the secret is read again for every
 *   HMAC, after output has been written.
 * @param out_len At least 1.
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_tls12_prf(GTLS_Hash hash, const void * secret,
    size_t secret_len, const char * label, size_t label_len, const void * seed,
    size_t seed_len, void * out, size_t out_len);

/**
 * @brief The extended master secret (RFC 7627 section 4):
 * PRF(pre_master_secret, "extended master secret", session_hash)[0..47].
 *
 * The only master secret this library derives. The RFC 5246 one, seeded with
 * the two randoms, is not built: without the session hash it does not bind the
 * master secret to the handshake that made it, which is the triple-handshake
 * attack RFC 7627 closes.
 *
 * @param hash The suite's PRF hash.
 * @param pms The pre-master secret. For ECDHE over P-256 or P-384 it is the
 *   x-coordinate of the shared point (RFC 8422 section 5.10); over X25519 it
 *   is the X25519 output, 32 bytes (RFC 8422 section 5.11, RFC 7748). Not
 *   empty.
 * @param session_hash The transcript hash through ClientKeyExchange
 *   (RFC 7627 section 3), ::gtls_hash_len of @p hash bytes.
 * @param out48 Receives ::GTLS_TLS12_MASTER_LEN bytes. Wiped on failure.
 *   Must not overlap @p pms or @p session_hash (as ::gtls_tls12_prf).
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_tls12_master_secret(GTLS_Hash hash, const void * pms,
    size_t pms_len, const void * session_hash, void * out48);

/**
 * @brief The key block (RFC 5246 section 6.3):
 * PRF(master_secret, "key expansion", server_random + client_random).
 *
 * Note the order of the seed: the server's random first, the reverse of the
 * master secret's RFC 5246 seed.
 *
 * @param hash The suite's PRF hash.
 * @param master48 The master secret, ::GTLS_TLS12_MASTER_LEN bytes.
 * @param client_random ClientHello.random, ::GTLS_TLS12_RANDOM_LEN bytes.
 * @param server_random ServerHello.random, ::GTLS_TLS12_RANDOM_LEN bytes.
 * @param out Receives @p len bytes. Wiped on failure. Must not overlap
 *   @p master48 (as ::gtls_tls12_prf).
 * @param len At least 1.
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_tls12_key_block(GTLS_Hash hash, const void * master48,
    const void * client_random, const void * server_random, void * out,
    size_t len);

/**
 * @brief The key block of @p suite, split into both directions' write keys
 * and IVs (RFC 5246 section 6.3; RFC 5288 section 3; RFC 7905 section 2).
 *
 * @param suite One of ::GTLS_Tls12Suite. Any other value is
 *   ::GTLS_ERR_INVALID, a TLS 1.3 suite included.
 * @param master48 The master secret, ::GTLS_TLS12_MASTER_LEN bytes.
 * @param client_random ClientHello.random, ::GTLS_TLS12_RANDOM_LEN bytes.
 * @param server_random ServerHello.random, ::GTLS_TLS12_RANDOM_LEN bytes.
 * @param out Filled on success. Wiped whole on failure. Must not overlap
 *   the inputs (as ::gtls_tls12_prf).
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_tls12_traffic_keys(uint32_t suite,
    const void * master48, const void * client_random,
    const void * server_random, GTLS_Tls12Keys * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_SCHEDULE_H */
