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
 * @file status.h
 *
 * OCSP stapling from this end: the status store, which holds an OCSP
 * response (RFC 6960) for each certificate of this end's identities, and
 * what a handshake stapled from it.
 *
 * **The store.** A caller fetches a response for each certificate of its
 * identities (this library never fetches), hands it to
 * ::gtls_status_store_set, which checks it against the certificate and its
 * issuer the way a peer will and keeps it only if it is usable, and points
 * ::GTLS_ContextConfig::status_store at the store. A handshake then only
 * compares times: it staples a response while it is fresh, and withholds it
 * otherwise. The set report says when to fetch the next one (the refresh
 * time) and when this one stops being sent, so that a scheduler replaces it
 * in between; ::gtls_status_store_get_report says the same later. The store
 * is separate from the context, which is immutable, so that a refresh needs
 * no new context; it is safe to use from any number of threads at once, and
 * a response a handshake is sending is never freed under it by a
 * concurrent replacement or removal.
 *
 * **When a response is sent.** Only while fresh at the handshake's time:
 * from its thisUpdate less the clock skew, and strictly before its
 * nextUpdate less the skew (without a nextUpdate, before its thisUpdate plus
 * the age limit, less the skew), the skew and the limit being those of the
 * policy it was set under. Withholding it a skew before nextUpdate means a peer whose
 * clock runs ahead of this end's is never sent one it must refuse as stale
 * (RFC 6066 section 8). A response that says the certificate is revoked is
 * kept and sent like a good one: withholding it would let a peer that
 * accepts a missing status connect to a revoked certificate.
 *
 * - **A server** staples for the identity it chose, when the ClientHello
 *   offered `status_request` of type ocsp. Under TLS 1.2 it sends the
 *   leaf's response in a CertificateStatus message after its Certificate,
 *   and echoes an empty `status_request` in its ServerHello only when it
 *   will (RFC 6066 section 8); under TLS 1.3 each certificate of the chain
 *   carries its own response in its CertificateEntry (RFC 8446 section
 *   4.4.2.1). Nothing is stapled on a resumed handshake, which sends no
 *   certificate. An identity whose leaf lists `status_request` in its TLS
 *   feature extension (RFC 7633 must-staple) still handshakes without a
 *   fresh response, because refusing to serve would leave the operator to
 *   learn of the outage from its clients; the handshake reports it
 *   (::GTLS_StapleReport::must_staple_missed) and the store counts it
 *   (::GTLS_StatusSetReport::must_staple_missed), as RFC 7633 section 4.3.2
 *   asks ("inform the administrator").
 * - **A client** staples its own identity's certificates, under TLS 1.3
 *   only, when the server's CertificateRequest carried `status_request`,
 *   in the handshake or after it (post-handshake authentication), by the
 *   same rule (TLS 1.2 has no way for a client to staple). A
 *   must-staple client leaf without a fresh response is reported and
 *   counted the same way; a server reports it and does not enforce it.
 *
 * What the last chain this end sent stapled is reported by
 * ::gtls_conn_staple_report.
 */

#ifndef GHOTI_IO_GTLS_STATUS_H
#define GHOTI_IO_GTLS_STATUS_H

#include <ghoti.io/tls/allocator.h>
#include <ghoti.io/tls/context.h>
#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/macros.h>

#include <ghoti.io/certificate/certificate.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The most certificates one store holds a response for. Setting a response
 * for one more is ::GTLS_ERR_LIMIT: remove one first. Replacing a response
 * already held never counts against it.
 */
#define GTLS_STATUS_STORE_ENTRIES_MAX 4096u

/**
 * @brief What ::gtls_status_store_set is told besides the response. A
 * zeroed struct, or NULL, is the defaults.
 */
typedef struct GTLS_StatusPolicy {
  /**
   * The freshness rules, copied into the entry: GCERT_RevocationPolicy::clock_skew,
   * ::max_age and ::require_next_update, which decide both whether the
   * response is usable now and when it stops being sent. Its ::soft_fail,
   * ::require_nonce and ::use_deltas have no effect here. NULL:
   * `certificate`'s defaults (five minutes of skew, seven days for a
   * response without nextUpdate). A negative skew or age is
   * ::GTLS_ERR_INVALID.
   */
  const GCERT_RevocationPolicy * revocation;
  /**
   * OCSP responders this end trusts locally for a CA (RFC 6960 section
   * 4.2.2.2), which may have signed the response. Borrowed for the call.
   * At most ::GTLS_REVOCATION_RESPONDERS_MAX, each with a responder
   * (::GTLS_ERR_INVALID otherwise). A peer must trust the same responder, or
   * it will refuse the staple.
   */
  const GCERT_OcspLocalResponder * local_responders;
  size_t local_count;           ///< Length of @p local_responders; NULL with 0 for none.
  /**
   * ::GTLS_Limits::max_status_response_bytes is the largest response
   * accepted (::GTLS_ERR_LIMIT past it). NULL: the default limits. Keep it
   * at or below what the peers accept, or they will refuse the handshake.
   */
  const GTLS_Limits * limits;
} GTLS_StatusPolicy;

/**
 * @brief What the store holds for one certificate, or what a set found:
 * ::gtls_status_store_set and ::gtls_status_store_get_report.
 *
 * Every time is in seconds since 1970-01-01 UTC.
 */
typedef struct GTLS_StatusSetReport {
  int held;                       ///< 1 when the store holds a response for the certificate (after a set: it was stored).
  /**
   * What the response says: ::GCERT_REVOCATION_GOOD, ::GCERT_REVOCATION_REVOKED,
   * or (a set that refused it) ::GCERT_REVOCATION_UNUSABLE. A revoked one is
   * held and sent.
   */
  GCERT_RevocationStatus status;
  GCERT_RevocationReason reason;  ///< ::GCERT_REVOCATION_UNUSABLE: why (as ::gcert_ocsp_check says); ::GCERT_REVOCATION_NONE otherwise.
  int64_t revoked_at;             ///< REVOKED: its revocationTime; 0 otherwise.
  int reason_code;                ///< REVOKED: its CRLReason, or ::GCERT_REVOCATION_NO_REASON.
  int64_t this_update;            ///< Its thisUpdate; 0 when it was not read.
  int64_t next_update;            ///< Its nextUpdate; 0 when absent or not read.
  int64_t send_from;              ///< The first second it is sent: thisUpdate less the skew.
  /**
   * The first second it is no longer sent: nextUpdate less the skew, or,
   * without nextUpdate, thisUpdate plus the age limit less the skew.
   */
  int64_t send_until;
  /**
   * When to have the next response in place: the middle of
   * [@p send_from, @p send_until), which is the midpoint of thisUpdate and
   * nextUpdate (or, without nextUpdate, thisUpdate plus half the age
   * limit), less the skew. Taken from the window it is sent in, it falls
   * inside it however short the validity is against the skew. The store
   * never fetches; a caller's scheduler does, by this time.
   */
  int64_t refresh_at;
  int must_staple;                ///< 1 when the certificate's TLS feature extension lists `status_request` (RFC 7633).
  int fresh;                      ///< ::gtls_status_store_get_report: 1 when it would be sent at the time asked about; after a set, at the set's time.
  int due;                        ///< 1 when it is past @p refresh_at (or no longer fresh) at that time: fetch the next one.
  int older;                      ///< ::gtls_status_store_set: 1 when it was refused for a thisUpdate earlier than the one held.
  /**
   * The store's count, over its life, of handshakes in which this end
   * presented an identity whose leaf is must-staple from a context that
   * uses this store, the peer asked for a staple, and no fresh response for
   * the leaf was sent. Both roles count: a server for its identity, a
   * client for the identity it answered a TLS 1.3 CertificateRequest with.
   */
  uint64_t must_staple_missed;
} GTLS_StatusSetReport;

/** @brief A store's totals (::gtls_status_store_stats). */
typedef struct GTLS_StatusStoreStats {
  size_t entries;                 ///< Responses held, at most ::GTLS_STATUS_STORE_ENTRIES_MAX.
  size_t bytes;                   ///< Their bytes, in all.
  uint64_t must_staple_missed;    ///< As ::GTLS_StatusSetReport::must_staple_missed.
} GTLS_StatusStoreStats;

/**
 * @brief Make an empty status store.
 *
 * @param allocator NULL for cutil's default. Kept; it must outlive the store.
 * @param out Receives the store. Not NULL; written only on success.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID (a NULL @p out), ::GTLS_ERR_OOM, or
 *   ::GTLS_ERR_INTERNAL when the store's mutex cannot be made.
 */
GTLS_API GTLS_Result gtls_status_store_new(const GTLS_Allocator * allocator,
    GTLS_StatusStore ** out);

/**
 * @brief Free a store and every response in it, each wiped first. NULL is
 * allowed. No context may still use it.
 */
GTLS_API void gtls_status_store_free(GTLS_StatusStore * store);

/**
 * @brief Check an OCSP response for a certificate and, if it is usable,
 * keep it as that certificate's staple, in place of any held before.
 *
 * The response is checked as a peer will check it (::gcert_ocsp_check, at
 * @p now): signed by @p issuer, by a responder @p issuer delegated to with
 * id-kp-OCSPSigning (its certificate in the response), or by a local
 * responder of @p policy; about @p cert; fresh. A response that says good or
 * revoked replaces what the store held for @p cert, and a revoked one is
 * stored and will be sent. One that cannot be used (unparseable, a bad
 * signature, the wrong issuer, about another certificate, unknown, stale
 * whatever it says, not yet valid, or signed by a delegated responder whose own revocation
 * the response does not settle) is refused, and the store keeps what it
 * held. The store keys the response by @p cert's bytes, so any identity in
 * any context whose chain holds @p cert staples it.
 *
 * @param store Not NULL.
 * @param cert The certificate, DER, as an identity's chain holds it.
 * @param issuer Its issuer, DER: the next certificate of the identity's
 *   chain, or, when the chain ends at @p cert, the CA that issued it.
 * @param response The OCSPResponse, DER, 1 to
 *   ::GTLS_Limits::max_status_response_bytes of @p policy bytes. Copied.
 * @param policy NULL for the defaults; see ::GTLS_StatusPolicy.
 * @param now The caller's clock, in seconds since 1970-01-01 UTC.
 * @param out Receives what the response says and its times, whether it was
 *   stored or refused. May be NULL.
 * @return ::GTLS_OK, stored; ::GTLS_ERR_MISMATCH, refused: unusable
 *   (@p out says why); usable but never sendable (its send_until not after
 *   its send_from) or no longer sendable at @p now (GTLS_StatusSetReport::reason
 *   ::GCERT_REVOCATION_STALE beside a GOOD or REVOKED status); or older than
 *   the response held for @p cert (GTLS_StatusSetReport::older), so that a
 *   set never puts one that cannot be sent, or says less, in the place of
 *   one held. ::GTLS_ERR_LIMIT for a response past the bound or past what
 *   `certificate` parses, a response with more entries or certificates than
 *   `certificate`'s limits allow, or a new certificate past
 *   ::GTLS_STATUS_STORE_ENTRIES_MAX; ::GTLS_ERR_INVALID for a NULL or empty
 *   argument, a certificate or issuer that does not parse, or a policy
 *   ::GTLS_StatusPolicy refuses; ::GTLS_ERR_OOM; ::GTLS_ERR_INTERNAL when
 *   hashing the certificate fails or `certificate` answers outside its
 *   documented results. Nothing is stored on any result but ::GTLS_OK.
 */
GTLS_API GTLS_Result gtls_status_store_set(GTLS_StatusStore * store, const void * cert,
    size_t cert_len, const void * issuer, size_t issuer_len, const void * response,
    size_t response_len, const GTLS_StatusPolicy * policy, int64_t now,
    GTLS_StatusSetReport * out);

/**
 * @brief Stop stapling for a certificate: the response held for it is
 * dropped (wiped once no handshake is sending it).
 *
 * @return ::GTLS_OK, whether or not one was held; ::GTLS_ERR_INVALID for a
 *   NULL or empty argument; ::GTLS_ERR_INTERNAL when hashing the
 *   certificate fails (nothing is removed).
 */
GTLS_API GTLS_Result gtls_status_store_remove(GTLS_StatusStore * store, const void * cert,
    size_t cert_len);

/**
 * @brief What the store holds for a certificate, judged at @p now: whether
 * it would be sent, and whether its refresh is due.
 *
 * @param out Receives the report; GTLS_StatusSetReport::held is 0 (and the
 *   rest zero but the counter) when nothing is held. Not NULL.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID for a NULL or empty argument, or
 *   ::GTLS_ERR_INTERNAL when hashing the certificate fails.
 */
GTLS_API GTLS_Result gtls_status_store_get_report(GTLS_StatusStore * store, const void * cert,
    size_t cert_len, int64_t now, GTLS_StatusSetReport * out);

/**
 * @brief The store's totals.
 *
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID for a NULL argument.
 */
GTLS_API GTLS_Result gtls_status_store_stats(GTLS_StatusStore * store, GTLS_StatusStoreStats * out);

/**
 * @brief What became of the staple for one certificate of a chain this end
 * sent (::GTLS_StapleReport).
 *
 * One outcome is given, the first that applies in this order: no store,
 * none held, not asked, the version, then freshness (not yet valid,
 * stale), then the room. So NOT_ASKED and VERSION say nothing of whether
 * the response held was fresh; GTLS_StapleEntry::send_from and
 * GTLS_StapleEntry::send_until say when it would have been.
 */
typedef enum GTLS_StapleOutcome {
  GTLS_STAPLE_NONE_HELD = 0,       ///< The status store holds no response for it.
  GTLS_STAPLE_SENT,                ///< Sent: in its CertificateEntry (TLS 1.3), or as the CertificateStatus (TLS 1.2, the leaf).
  GTLS_STAPLE_WITHHELD_STALE,      ///< Held, and not sent: at or past GTLS_StatusSetReport::send_until.
  GTLS_STAPLE_WITHHELD_NOT_YET_VALID, ///< Held, and not sent: before GTLS_StatusSetReport::send_from.
  GTLS_STAPLE_WITHHELD_NOT_ASKED,  ///< Held, and not sent: the peer did not ask for a staple (a ClientHello without an ocsp `status_request`, a CertificateRequest without `status_request`).
  GTLS_STAPLE_WITHHELD_NO_STORE,   ///< Not looked for: the context has no ::GTLS_ContextConfig::status_store.
  GTLS_STAPLE_WITHHELD_VERSION,    ///< Held, and not sent: TLS 1.2 staples the leaf only (`status_request_v2`, RFC 6961, is left out by decision; documentation/design.md says why).
  GTLS_STAPLE_WITHHELD_LIMIT       ///< Held, and not sent: with it the flight would not fit ::GTLS_Limits::max_output_bytes, or, under TLS 1.3, its CertificateEntry's extensions (65527 bytes of response at most).
} GTLS_StapleOutcome;

/** @brief One certificate of the chain this end sent, and its staple. */
typedef struct GTLS_StapleEntry {
  GTLS_StapleOutcome outcome;     ///< What became of its staple.
  GCERT_RevocationStatus status;  ///< When a response was held: what it says (GOOD or REVOKED); ::GCERT_REVOCATION_UNUSABLE (0) when none was.
  int64_t this_update;            ///< When a response was held: GTLS_StatusSetReport::this_update.
  int64_t send_from;              ///< When a response was held: GTLS_StatusSetReport::send_from, from when a response withheld as not yet valid is sent.
  int64_t send_until;             ///< When a response was held: GTLS_StatusSetReport::send_until.
  int64_t refresh_at;             ///< When a response was held: GTLS_StatusSetReport::refresh_at.
} GTLS_StapleEntry;

/** @brief What this end stapled to the chain it sent (::gtls_conn_staple_report). */
typedef struct GTLS_StapleReport {
  /**
   * Entries in @p entry: the chain this end sent, leaf first. 0 when it sent
   * none (yet): a resumed handshake, a client that sent no certificate, or
   * one that has not sent its flight. A client's answer to a request after
   * the handshake replaces the report with its own once it is queued whole
   * (an empty answer leaves 0). The report, and the store's count of
   * a missed must-staple, are written only once the whole flight that
   * carries the chain is built and queued (a server's through its
   * Finished, or under TLS 1.2 its ServerHelloDone; a client's through its
   * Finished), so a flight that fails reports nothing sent.
   */
  size_t count;
  GTLS_StapleEntry entry[GTLS_PEER_CHAIN_MAX]; ///< One per certificate sent.
  int asked;                      ///< 1 when the peer asked for a staple.
  int must_staple;                ///< 1 when the leaf's TLS feature extension lists `status_request` (RFC 7633).
  /**
   * 1 when the leaf is must-staple, the peer asked, and no fresh response
   * for the leaf went with it. The handshake went on; the store's count
   * went up (when there is a store).
   */
  int must_staple_missed;
} GTLS_StapleReport;

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_STATUS_H */
