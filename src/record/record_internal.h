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
 * @file record_internal.h
 *
 * One direction of the record protection: the AEAD key, the static IV, the
 * sequence number, and the functions that seal and open a record with them.
 * One structure has two readings, chosen when its keys are installed and
 * kept in ::GTLS_RecordKeys::version:
 * - TLS 1.3 (RFC 8446 section 5), installed by ::gtls_record_keys_from_secret
 *   or ::gtls_record_keys_from_raw and used by ::gtls_record_seal and
 *   ::gtls_record_open;
 * - TLS 1.2 (RFC 5246 section 6.2.3.3, the AEAD record), installed by
 *   ::gtls_record12_keys_install and used by ::gtls_record12_seal and
 *   ::gtls_record12_open.
 * The readings do not cross: a function of one given keys of the other is
 * ::GTLS_ERR_INVALID. Both share the AEAD dispatch, the counter and its
 * limit, and the wiping rules.
 *
 * **The caller cannot supply a nonce.** In TLS 1.3 the nonce is the static
 * IV xor the sequence number (section 5.3). In TLS 1.2 it is the same for
 * ChaCha20-Poly1305 (RFC 7905 section 2); for AES-GCM it is the 4-byte salt
 * and an 8-byte explicit part, which this library sets to the sequence
 * number when it seals (RFC 9325 section 7.2.1) and reads from the record
 * when it opens. Either way the nonce is built inside the seal and open
 * functions from the counter this structure holds, which only they advance.
 * A counter at its limit refuses the record rather than wrap or repeat.
 *
 * Plain records, which carry the first handshake messages before any key
 * exists, and the helpers for the five-byte header are here too.
 */

#ifndef GHOTI_IO_GTLS_SRC_RECORD_RECORD_INTERNAL_H
#define GHOTI_IO_GTLS_SRC_RECORD_RECORD_INTERNAL_H

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/schedule.h>

#include "../msg/msg_internal.h"
#include "../schedule/schedule_internal.h"

#include <ghoti.io/security/aes_gcm.h>

#include <stddef.h>
#include <stdint.h>

/** Bytes in a record header: type, legacy version, length. */
#define GTLS_RECORD_HEADER 5u
/** Most plaintext one record carries (RFC 8446 section 5.1). */
#define GTLS_RECORD_PLAIN_MAX 16384u
/** Most ciphertext a record may carry (section 5.2): plaintext, type, padding, tag. */
#define GTLS_RECORD_CIPHER_MAX (16384u + 256u)
/** Both AEADs here write a 16-byte tag. */
#define GTLS_RECORD_TAG 16u

/* Content types, RFC 8446 section 5.1. */
#define GTLS_CT_CHANGE_CIPHER_SPEC 20u
#define GTLS_CT_ALERT 21u
#define GTLS_CT_HANDSHAKE 22u
#define GTLS_CT_APPLICATION_DATA 23u

/** ::GTLS_RecordKeys::version of keys installed for TLS 1.3. */
#define GTLS_RECORD_V13 0x0304u
/** ::GTLS_RecordKeys::version of keys installed for TLS 1.2. */
#define GTLS_RECORD_V12 0x0303u

/** Bytes of the explicit nonce in front of a TLS 1.2 AES-GCM record's ciphertext (RFC 5288 section 3). */
#define GTLS_RECORD12_EXPLICIT 8u
/** Bytes of the implicit salt that begins a TLS 1.2 AES-GCM nonce (RFC 5288 section 3). */
#define GTLS_RECORD12_SALT 4u
/** Bytes of TLS 1.2 additional data: seq_num, type, version, length (RFC 5246 section 6.2.3.3). */
#define GTLS_RECORD12_AAD 13u

/** One direction's record protection. Holds a key: wipe it with ::gtls_record_keys_wipe. */
typedef struct GTLS_RecordKeys {
  int active;                      /* 0 until keys are installed */
  /** ::GTLS_RECORD_V13 or ::GTLS_RECORD_V12: which reading the keys are for. */
  unsigned version;
  /** A TLS 1.3 ::GTLS_Suite or a TLS 1.2 ::GTLS_Tls12Suite, as ::GTLS_RecordKeys::version says. */
  uint32_t suite;
  GTLS_Aead aead;                  /* resolved from the suite at install */
  size_t key_len;                  /* bytes of key used: 16 or 32 */
  unsigned char key[GTLS_KEY_MAX];
  /** The static IV; for a TLS 1.2 AES-GCM suite, the 4-byte salt and zeros. */
  unsigned char iv[GTLS_IV_LEN];
  /** The AES key expanded once, for an AES-GCM suite; unused for ChaCha20. */
  GSEC_Aes_Gcm gcm;
  uint64_t seq;                    /* records protected under this key so far */
  uint64_t limit;                  /* a record with seq at or past this is refused */
  /** Work area: the per-record nonce. Zero between calls, which a test checks. */
  unsigned char nonce[GTLS_IV_LEN];
} GTLS_RecordKeys;

/**
 * Install the key and IV a traffic secret yields (section 7.3), the
 * sequence number at 0. @p limit is the record count after which the key
 * must not be used again; 0 means the largest the counter allows.
 */
GTLS_Result gtls_record_keys_from_secret(GTLS_RecordKeys * k, uint32_t suite,
    const void * traffic_secret, uint64_t limit);

/** Install a key and IV directly. For the known-answer tests, which have the RFC's. */
GTLS_Result gtls_record_keys_from_raw(GTLS_RecordKeys * k, uint32_t suite,
    const void * key, const void * iv, uint64_t limit);

/** Wipe every byte. Safe on a zeroed structure. */
void gtls_record_keys_wipe(GTLS_RecordKeys * k);

/**
 * The traffic secret that follows @p secret (section 7.2):
 * HKDF-Expand-Label(secret, "traffic upd", "", Hash.length). @p out is one
 * digest of the suite's hash and may be @p secret. @p tmp is
 * ::GTLS_HASH_MAX bytes of work area the caller owns, left zero.
 */
GTLS_Result gtls_record_next_secret(uint32_t suite, const void * secret,
    void * out, unsigned char * tmp);

/**
 * Append one protected record to @p out: the header, then the AEAD sealing
 * of `pt || inner_type || padding zeros`, with the header as additional data.
 *
 * The plaintext is copied into @p out and sealed there, in place: it is never
 * anywhere else, so there is no second copy to wipe, and a failure wipes the
 * space it used.
 *
 * @param padding Zero bytes to add inside the record. The connection always
 *   passes 0 (nothing here sends padding); the tests pass more.
 * @return ::GTLS_OK; ::GTLS_ERR_LIMIT when the plaintext, its type and the
 *   padding come to more than 2^14 + 1 bytes (RFC 8446 section 5.4), when
 *   the counter has reached its limit, or when @p out is full;
 *   ::GTLS_ERR_INVALID without TLS 1.3 keys; ::GTLS_ERR_OOM. On any failure
 *   the counter is not advanced and @p out is as it was.
 */
GTLS_Result gtls_record_seal(GTLS_RecordKeys * k, unsigned inner_type,
    const void * pt, size_t pt_len, size_t padding, GTLS_Buf * out);

/** Append one unprotected record: the header, then @p pt. */
GTLS_Result gtls_record_plain(unsigned type, unsigned version, const void * pt,
    size_t pt_len, GTLS_Buf * out);

/**
 * Open a protected record.
 *
 * @param header The five header bytes as received (they are the additional data).
 * @param ct The ciphertext, tag included, as many bytes as the header says.
 * @param max_padding The most zero padding accepted.
 * @param pt Receives the content, at most ::GTLS_RECORD_PLAIN_MAX bytes; at
 *   least ::GTLS_RECORD_CIPHER_MAX bytes of room. Must not overlap @p header
 *   or @p ct.
 * @param inner_type Receives the content type found inside.
 * @return ::GTLS_OK; ::GTLS_ERR_LIMIT for a ciphertext past the cap, padding
 *   past @p max_padding, content, type and padding past 2^14 + 1 bytes
 *   together (RFC 8446 section 5.4), or a counter at its limit;
 *   ::GTLS_ERR_MISMATCH when the tag does not verify (or the record
 *   is too short to hold one); ::GTLS_ERR_PROTOCOL when the plaintext has no
 *   nonzero byte, so no content type; ::GTLS_ERR_INVALID for a NULL
 *   pointer or keys that are not TLS 1.3 ones. The counter advances only on
 *   success.
 */
GTLS_Result gtls_record_open(GTLS_RecordKeys * k, const unsigned char * header,
    const unsigned char * ct, size_t ct_len, size_t max_padding,
    unsigned char * pt, size_t * pt_len, unsigned * inner_type);

/**
 * Install one direction's TLS 1.2 write key and IV, the sequence number at
 * 0 (RFC 5246 section 6.1).
 *
 * This is the whole of a ChangeCipherSpec at the record level: the
 * connection state that follows it is the next keys with a counter of 0.
 * Whether a ChangeCipherSpec may arrive where it does is the handshake's to
 * decide, not this function's. Whatever @p k held before is replaced, and on
 * any failure @p k is wiped, so the keys it held are never left in use.
 *
 * @param suite One of ::GTLS_Tls12Suite.
 * @param keys The key block's split, as ::gtls_tls12_traffic_keys made it for
 *   @p suite: its key and IV lengths must be the suite's.
 * @param client_write Nonzero for the client's write key and IV (what the
 *   client seals and the server opens), zero for the server's.
 * @param limit The record count after which the key must not be used again.
 *   0 means the counter's own bound (2^64 - 2 records), not any AEAD's
 *   key-usage limit: nothing here applies one by itself, so a caller sealing
 *   with AES-GCM passes its `max_records_per_key` (RFC 9325 section 4.4 puts
 *   the AES-GCM limit at 2^24.5 records).
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID for a NULL pointer, a suite that is
 *   not a TLS 1.2 one built here, or lengths that are not the suite's.
 */
GTLS_Result gtls_record12_keys_install(GTLS_RecordKeys * k, uint32_t suite,
    const GTLS_Tls12Keys * keys, int client_write, uint64_t limit);

/**
 * Append one protected TLS 1.2 record to @p out (RFC 5246 section 6.2.3.3):
 * the header `type, 0x03 0x03, length`; for AES-GCM the 8-byte explicit
 * nonce, which is the sequence number; then the AEAD sealing of @p pt with
 * `seq_num || type || version || length` as additional data.
 *
 * There is no inner content type and no padding: the type is the header's.
 * The plaintext is copied into @p out and sealed there, in place, and a
 * failure wipes the space it used.
 *
 * @param type ::GTLS_CT_ALERT, ::GTLS_CT_HANDSHAKE or
 *   ::GTLS_CT_APPLICATION_DATA. A ChangeCipherSpec is never protected here:
 *   nothing renegotiates.
 * @param pt The plaintext, at most ::GTLS_RECORD_PLAIN_MAX bytes; NULL only
 *   when @p pt_len is 0, which seals an empty record.
 * @return ::GTLS_OK; ::GTLS_ERR_LIMIT when the plaintext does not fit one
 *   record, when the counter has reached its limit, or when @p out is full;
 *   ::GTLS_ERR_INVALID without TLS 1.2 keys or for another type;
 *   ::GTLS_ERR_OOM; or the error @p out already holds. On any failure the
 *   counter is not advanced and @p out is as it was.
 */
GTLS_Result gtls_record12_seal(GTLS_RecordKeys * k, unsigned type,
    const void * pt, size_t pt_len, GTLS_Buf * out);

/**
 * Open a protected TLS 1.2 record.
 *
 * It authenticates whatever type byte the header carries, ChangeCipherSpec
 * (20) and types that mean nothing included: a record whose tag verifies
 * opens. Refusing a protected ChangeCipherSpec, an unknown type, and an empty
 * handshake or alert fragment is the caller's job, which knows the state the
 * connection is in.
 *
 * The additional data is built from the header's type and version bytes as
 * received and the length of the plaintext the body holds. For AES-GCM the
 * explicit nonce is read from the body and need not be the sequence number:
 * a peer chooses its own.
 *
 * @param header The five header bytes as received. Its length field must be
 *   @p body_len.
 * @param body The record's body: for AES-GCM the explicit nonce, then the
 *   ciphertext and its 16-byte tag; for ChaCha20-Poly1305 the ciphertext and
 *   its tag.
 * @param pt Receives the plaintext; at least ::GTLS_RECORD_PLAIN_MAX bytes of
 *   room. Must not overlap @p header or @p body. On failure every byte this
 *   function wrote is wiped.
 * @param pt_len Receives the plaintext's length, which may be 0: refusing an
 *   empty handshake or alert fragment is the caller's job.
 * @return ::GTLS_OK; ::GTLS_ERR_LIMIT for a body whose plaintext would pass
 *   2^14 bytes (`record_overflow`) or a counter at its limit;
 *   ::GTLS_ERR_MISMATCH for a body too short to hold the nonce and tag or a
 *   tag that does not verify; ::GTLS_ERR_INVALID for a NULL pointer, keys
 *   that are not TLS 1.2 ones, or a header whose length is not @p body_len.
 *   The counter advances only on success.
 */
GTLS_Result gtls_record12_open(GTLS_RecordKeys * k, const unsigned char * header,
    const unsigned char * body, size_t body_len, unsigned char * pt,
    size_t * pt_len);

#endif /* GHOTI_IO_GTLS_SRC_RECORD_RECORD_INTERNAL_H */
