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
 * @file schedule_internal.h
 *
 * The key schedule's private half: the transcript hash and the chain of
 * secrets a handshake walks (RFC 8446 section 7.1).
 *
 * Tests reach these through the static archive; the shared library does not
 * export them.
 */

#ifndef GHOTI_IO_GTLS_SRC_SCHEDULE_SCHEDULE_INTERNAL_H
#define GHOTI_IO_GTLS_SRC_SCHEDULE_SCHEDULE_INTERNAL_H

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/schedule.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/hmac.h>

#include <stddef.h>
#include <stdint.h>

/**
 * The hash of every handshake message so far.
 *
 * Before ServerHello the suite, and so the hash, is not known, and the
 * ClientHello has to be hashed already. Both are run until the suite is
 * chosen, and the one that was not chosen is wiped. After a HelloRetryRequest
 * the transcript restarts as a synthetic message_hash message (RFC 8446
 * section 4.4.1).
 */
typedef struct GTLS_Transcript {
  GTLS_Hash hash;     /* GTLS_HASH_NONE while both run */
  int live256;
  int live384;
  GSEC_Sha256 s256;
  GSEC_Sha384 s384;
} GTLS_Transcript;

/** Begin a transcript with both hashes running. */
GTLS_Result gtls_transcript_init(GTLS_Transcript * t);

/** Absorb one whole handshake message, header included. */
GTLS_Result gtls_transcript_update(GTLS_Transcript * t, const void * data,
    size_t len);

/** Choose the suite's hash and wipe the other. Only valid while both run. */
GTLS_Result gtls_transcript_select(GTLS_Transcript * t, GTLS_Hash hash);

/**
 * The hash of what has been absorbed, without disturbing the running state.
 * @p hash must be one of the running hashes. @p out is one digest of it.
 */
GTLS_Result gtls_transcript_snapshot(const GTLS_Transcript * t, GTLS_Hash hash,
    void * out);

/**
 * Replace the transcript, for a HelloRetryRequest, with
 * `message_hash || 00 00 Hash.length || Hash(ClientHello1)`, under @p hash
 * (the HelloRetryRequest's suite). The caller then absorbs the
 * HelloRetryRequest and the second ClientHello.
 */
GTLS_Result gtls_transcript_restart(GTLS_Transcript * t, GTLS_Hash hash);

/** Wipe every byte. Safe on a zeroed or already wiped transcript. */
void gtls_transcript_wipe(GTLS_Transcript * t);

/** The secrets of one handshake, and the hash they are under. */
typedef struct GTLS_Schedule {
  GTLS_Hash hash;
  size_t hlen;
  int stage; /* 0 empty, 1 early, 2 handshake, 3 master */
  unsigned char early[GTLS_HASH_MAX];
  unsigned char handshake[GTLS_HASH_MAX];
  unsigned char master[GTLS_HASH_MAX];
  unsigned char c_hs[GTLS_HASH_MAX];
  unsigned char s_hs[GTLS_HASH_MAX];
  unsigned char c_ap[GTLS_HASH_MAX];
  unsigned char s_ap[GTLS_HASH_MAX];
  unsigned char res[GTLS_HASH_MAX];   /* resumption_master_secret, once the client's Finished is in the transcript */
  int has_res;
  unsigned char c_e[GTLS_HASH_MAX];   /* client_early_traffic_secret, once the ClientHello is in the transcript */
  int has_e;
  /**
   * Work area: the "derived" secret that salts the next Extract. It is in the
   * schedule, not on the stack, so a test can see it is zero when a stage
   * function returns (and it is wiped with the rest).
   */
  unsigned char derived[GTLS_HASH_MAX];
} GTLS_Schedule;

/**
 * The temporaries of the MAC computations (a Finished, a binder), kept by the
 * caller instead of on the stack so a test can look at them when the call
 * returns. Every function that takes one leaves it zero, on every path.
 */
typedef struct GTLS_MacScratch {
  unsigned char fkey[GTLS_HASH_MAX];  /* the finished key */
  unsigned char bkey[GTLS_HASH_MAX];  /* a binder's key, from which the finished key is made */
  unsigned char want[GTLS_HASH_MAX];  /* the MAC a received one is compared with */
  GTLS_Schedule schedule;             /* a binder's early stage, built from the PSK */
} GTLS_MacScratch;

/** Begin: Early Secret = HKDF-Extract(0, 0^Hash.length), no PSK. */
GTLS_Result gtls_schedule_early(GTLS_Schedule * s, GTLS_Hash hash);

/**
 * Begin a resumed handshake: Early Secret = HKDF-Extract(0, @p psk), where
 * the PSK is one digest of @p hash (RFC 8446 section 7.1; a resumption PSK
 * is Hash.length long). A PSK of any other length is ::GTLS_ERR_INVALID.
 */
GTLS_Result gtls_schedule_early_psk(GTLS_Schedule * s, GTLS_Hash hash,
    const void * psk, size_t psk_len);

/**
 * client_early_traffic_secret (RFC 8446 section 7.1): Derive-Secret(Early
 * Secret, "c e traffic", ClientHello), kept in the schedule. @p th_client_hello
 * is the transcript hash through the whole ClientHello, binders included. The
 * schedule must hold an early stage (::gtls_schedule_early_psk); the key and
 * IV of the early records come from it with ::gtls_traffic_keys.
 */
GTLS_Result gtls_schedule_early_traffic(GTLS_Schedule * s,
    const void * th_client_hello);

/**
 * Handshake Secret from the (EC)DHE shared secret, and the two handshake
 * traffic secrets from @p th_server_hello, the transcript hash through
 * ServerHello.
 */
GTLS_Result gtls_schedule_handshake(GTLS_Schedule * s, const void * ecdhe,
    size_t ecdhe_len, const void * th_server_hello);

/**
 * Master Secret, and the two application traffic secrets from
 * @p th_server_finished, the transcript hash through the server's Finished.
 */
GTLS_Result gtls_schedule_master(GTLS_Schedule * s,
    const void * th_server_finished);

/** exporter_master_secret, from the same hash as the application secrets. */
GTLS_Result gtls_schedule_exporter(const GTLS_Schedule * s,
    const void * th_server_finished, void * out);

/** resumption_master_secret, from the hash through the client's Finished. */
GTLS_Result gtls_schedule_resumption(const GTLS_Schedule * s,
    const void * th_client_finished, void * out);

/**
 * Compute and keep resumption_master_secret in the schedule (it is wiped with
 * it), from the transcript hash through the client's Finished.
 */
GTLS_Result gtls_schedule_keep_resumption(GTLS_Schedule * s,
    const void * th_client_finished);

/**
 * The PSK one ticket stands for (RFC 8446 section 4.6.1):
 * HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce,
 * Hash.length). @p out is one digest of @p hash.
 */
GTLS_Result gtls_resumption_psk(GTLS_Hash hash, const void * res_master,
    const void * nonce, size_t nonce_len, void * out);

/**
 * The binder key of a PSK (section 7.1): Derive-Secret(Early Secret,
 * "res binder", ""), with the Early Secret taken from @p s, which must hold
 * a PSK's early stage. @p out is one digest.
 */
GTLS_Result gtls_schedule_binder_key(const GTLS_Schedule * s, void * out);

/**
 * The binder for @p psk over @p th, the transcript hash of everything the
 * binder covers (section 4.2.11.2): HMAC(finished_key(binder_key), th).
 * Self-contained: the Early Secret is derived in @p m and wiped there. @p out
 * is one digest.
 */
GTLS_Result gtls_binder_compute(GTLS_Hash hash, const void * psk, size_t psk_len,
    const void * th, void * out, GTLS_MacScratch * m);

/**
 * Check a received binder without branching on it. A binder of the wrong
 * length is ::GTLS_ERR_MISMATCH (the length is public); one that differs is
 * ::GTLS_ERR_MISMATCH too.
 */
GTLS_Result gtls_binder_check(GTLS_Hash hash, const void * psk, size_t psk_len,
    const void * th, const void * got, size_t got_len, GTLS_MacScratch * m);

/**
 * The transcript hash a binder covers: @p t as it stands with the truncated
 * ClientHello (@p trunc, @p trunc_len, the message cut before the binders
 * list) absorbed, which leaves @p t itself untouched. @p t must have its
 * hash chosen; @p out is one digest of it.
 */
GTLS_Result gtls_binder_transcript(const GTLS_Transcript * t, const void * trunc,
    size_t trunc_len, void * out);

/** Wipe every secret. */
void gtls_schedule_wipe(GTLS_Schedule * s);

/**
 * `verify_data` for a Finished message: HMAC(finished_key, @p th), where the
 * finished key is expanded from @p base_key, a handshake traffic secret.
 * @p out is one digest.
 */
GTLS_Result gtls_finished_verify_data(GTLS_Hash hash, const void * base_key,
    const void * th, void * out, GTLS_MacScratch * m);

/**
 * Check a received verify_data without branching on it.
 *
 * @return ::GTLS_OK, ::GTLS_ERR_FINISHED when it differs or has the wrong
 *   length, or another failure of the primitives.
 */
GTLS_Result gtls_finished_check(GTLS_Hash hash, const void * base_key,
    const void * th, const void * got, size_t got_len, GTLS_MacScratch * m);

/**
 * The security library's HMAC (and HKDF) id for @p hash. Only for a hash
 * ::gtls_hash_len accepts; the callers check that first.
 */
uint32_t gtls_hash_mac_id(GTLS_Hash hash);

/** The AEAD a suite seals records with. */
typedef enum GTLS_Aead {
  GTLS_AEAD_NONE = 0,              /* not a suite, or no keys */
  GTLS_AEAD_AES_GCM = 1,
  GTLS_AEAD_CHACHA20 = 2
} GTLS_Aead;

/**
 * What a TLS 1.2 suite built here is made of: the one table of them, which
 * the key block's split and the record layer both read.
 *
 * @param suite One of ::GTLS_Tls12Suite.
 * @param hash Receives the PRF hash. NULL is allowed.
 * @param aead Receives the record AEAD. NULL is allowed.
 * @param key_len Receives the write key's length, 16 or 32. NULL is allowed.
 * @param iv_len Receives the write IV's length: 4 for AES-GCM, the implicit
 *   salt (RFC 5288 section 3); 12 for ChaCha20-Poly1305 (RFC 7905 section 2).
 *   NULL is allowed.
 * @return 1 for a suite of ::GTLS_Tls12Suite, 0 for any other value, the
 *   outputs then untouched.
 */
int gtls_tls12_suite_params(uint32_t suite, GTLS_Hash * hash, GTLS_Aead * aead,
    size_t * key_len, size_t * iv_len);

/**
 * The temporaries of the TLS 1.2 PRF and of what is built on it, kept by the
 * caller instead of on the stack so a test can look at them when the call
 * returns (the TLS 1.3 functions have ::GTLS_MacScratch for the same reason).
 * Every function that takes one wipes each member it wrote before it
 * returns, on every path; one refused for its arguments writes none. The
 * public functions of `schedule.h` pass one of their own.
 */
typedef struct GTLS_Prf12Scratch {
  GSEC_Hmac hmac;                       /* one HMAC's state, keyed with the secret */
  unsigned char a[GTLS_HASH_MAX];       /* A(i): a function of the secret */
  unsigned char block[GTLS_HASH_MAX];   /* one HMAC's worth of output */
  unsigned char key_block[2u * GTLS_KEY_MAX + 2u * GTLS_IV_LEN]; /* the key block, before its split */
  unsigned char want[GTLS_TLS12_VERIFY_LEN]; /* the verify_data a received one is compared with */
} GTLS_Prf12Scratch;

/** ::gtls_tls12_prf, its temporaries in @p w (`hmac`, `a`, `block`). */
GTLS_Result gtls_tls12_prf_in(GTLS_Hash hash, const void * secret,
    size_t secret_len, const char * label, size_t label_len, const void * seed,
    size_t seed_len, void * out, size_t out_len, GTLS_Prf12Scratch * w);

/** ::gtls_tls12_master_secret, the PRF's temporaries in @p w. */
GTLS_Result gtls_tls12_master_secret_in(GTLS_Hash hash, const void * pms,
    size_t pms_len, const void * session_hash, void * out48, GTLS_Prf12Scratch * w);

/** ::gtls_tls12_traffic_keys, the key block and the PRF's temporaries in @p w. */
GTLS_Result gtls_tls12_traffic_keys_in(uint32_t suite, const void * master48,
    const void * client_random, const void * server_random,
    GTLS_Tls12Keys * out, GTLS_Prf12Scratch * w);

/**
 * TLS 1.2 `verify_data` for a Finished message (RFC 5246 section 7.4.9):
 * PRF(@p master, "client finished" or "server finished", @p th)[0..11].
 *
 * @param hash The suite's PRF hash.
 * @param master The master secret, ::GTLS_TLS12_MASTER_LEN bytes.
 * @param is_client Nonzero for the client's Finished, zero for the server's.
 * @param th The transcript hash of every handshake message before this
 *   Finished, one digest of @p hash.
 * @param out12 Receives ::GTLS_TLS12_VERIFY_LEN bytes. Wiped on failure.
 *   Must not overlap @p master or @p th (as ::gtls_tls12_prf).
 * @param w The PRF's temporaries. Not NULL.
 */
GTLS_Result gtls_tls12_finished_verify_data(GTLS_Hash hash, const void * master,
    int is_client, const void * th, void * out12, GTLS_Prf12Scratch * w);

/**
 * Check a received TLS 1.2 verify_data without branching on its bytes. The
 * expected value is made in @p w->want, the PRF's temporaries in @p w.
 *
 * @return ::GTLS_OK, ::GTLS_ERR_FINISHED when it differs or is not
 *   ::GTLS_TLS12_VERIFY_LEN bytes long, ::GTLS_ERR_INVALID for a bad
 *   argument, or another failure of the primitives.
 */
GTLS_Result gtls_tls12_finished_check(GTLS_Hash hash, const void * master,
    int is_client, const void * th, const void * got, size_t got_len,
    GTLS_Prf12Scratch * w);

#endif /* GHOTI_IO_GTLS_SRC_SCHEDULE_SCHEDULE_INTERNAL_H */
