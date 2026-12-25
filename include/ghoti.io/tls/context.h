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
 * @file context.h
 *
 * The configuration shared by connections.
 *
 * A ::GTLS_Context is built once from a ::GTLS_ContextConfig, copies what it
 * needs, and is never changed afterwards, so any number of connections may
 * read it at once. The lifetime rule is one line: **the context, and the
 * trust store, the allocator and the private keys it was given, outlive every
 * connection made from it.**
 *
 * A context is a client's or a server's, by ::GTLS_ContextConfig::role. A
 * server's carries one or more identities (a chain, the key that signs for
 * it, and the names it serves); the connection picks one by the client's
 * server_name, and the first is the default.
 *
 * The configuration already has room for what a later piece adds: an
 * external pre-shared key. It is refused with ::GTLS_ERR_UNSUPPORTED while it
 * is not built, rather than ignored, so a caller who sets one finds out.
 *
 * **Client authentication.** A server asks for a client
 * certificate when ::GTLS_ContextConfig::client_auth says so, checks the
 * chain against its ::GTLS_ContextConfig::trust for the purpose clientAuth
 * (there is no host-name check: the library reports the client's identity and
 * the caller decides what it may do), and checks the client's
 * CertificateVerify and Finished. A client answers every
 * CertificateRequest: with the first of its identities that fits the
 * request, or with an empty Certificate when none does, and it never fails a
 * handshake for want of a certificate. Both versions are built, with the
 * same configuration, checks and results, and the same alerts but one: an
 * empty Certificate under ::GTLS_CLIENT_AUTH_REQUIRE is `certificate_required`
 * under TLS 1.3 (RFC 8446 section 4.4.2.4) and `handshake_failure` under TLS
 * 1.2, which has no such alert (RFC 5246 section 7.4.6), both with
 * ::GTLS_ERR_CERT_REQUIRED. ::gtls_conn_client_auth reports the outcome on
 * either side and ::gtls_conn_peer_chain the chain and the path that
 * validated it.
 *
 * A TLS 1.3 client is connected once it has sent its Finished, and the
 * server's verdict on its certificate comes after that: a refusal arrives as
 * an alert on the client's next read (::gtls_conn_peer_alert), not as a
 * result of the handshake. A client that needs to know it was accepted learns
 * it from the server's first application data, or from the absence of an
 * alert. A server writes nothing before the client's Finished has
 * verified, so it never sends data to a client whose certificate it has not
 * checked.
 *
 * **Post-handshake client authentication** (TLS 1.3, RFC 8446 section
 * 4.6.2), with ::GTLS_ContextConfig::post_handshake_auth set on both ends: a
 * server may ask for a certificate on a connected connection
 * (::gtls_conn_request_client_auth), for example once it knows which
 * resource the client wants. The client answers on the same terms as in the
 * handshake, and the server checks the answer as it checks a handshake's:
 * the chain, the CertificateVerify over the handshake through the client's
 * Finished and the request, the Finished under the client's current
 * application traffic secret, then the policy callback. One connection has
 * at most one client identity: a server whose client is authenticated asks
 * for none, and a client that declined may be asked again. It is never used
 * under TLS 1.2 (whose renegotiation stays refused), over the message
 * interface (QUIC forbids it, RFC 9001 section 4.4), or once ALPN has
 * selected `h2` (RFC 8740 section 3).
 *
 * **Resumption with a client identity** (RFC 8446 sections 4.2.11 and
 * 4.6.1, RFC 5077 section 4). A ticket issued to a client this server
 * authenticated carries the client's certificate (the leaf alone), the
 * earliest notAfter of the path that validated it (leaf, intermediates and
 * anchor), the policies the path was valid for, and a digest of what judged
 * the chain: the trust store's anchors, ::GTLS_ContextConfig::sig_algs,
 * ::GTLS_ContextConfig::sig_algs_cert and the required policies. Such a
 * ticket resumes only on a server with a ::client_auth mode (or
 * ::GTLS_ContextConfig::post_handshake_auth, which asks for clients too)
 * whose digest is the same, up to and including that notAfter (RFC 5280
 * section 4.1.2.5); otherwise it is passed over quietly and the handshake is
 * a full one. The mode itself is not in the digest: request, require and
 * post-handshake authentication all resume it. A ticket issued after a
 * post-handshake answer carries the identity the same way.
 * Under ::GTLS_CLIENT_AUTH_REQUIRE a ticket without an identity (from a
 * client that declined under request) is passed over the same way, so no
 * resumption admits a client the full handshake would have refused. A
 * resumed handshake sends no CertificateRequest (section 4.3.2). The resumed
 * identity is the connection's: ::gtls_conn_client_auth reports
 * ::GTLS_CLIENT_AUTH_AUTHENTICATED (with ::gtls_conn_resumed, "authenticated,
 * resumed"), ::gtls_conn_peer_certificate the leaf and ::gtls_conn_peer_chain
 * the leaf alone with no path, the sealed policy set and the resumed flag, and
 * ::GTLS_ContextConfig::peer_policy runs again with that chain; its refusal is
 * ::GTLS_ERR_POLICY and `access_denied`. Under TLS 1.3 this happens as soon
 * as the PSK binder has verified, before any early data is taken, so early
 * data is attributed to the identity and the accessors report it from that
 * moment; under TLS 1.2, which has no early data, at the client's Finished.
 * A ticket longer than the connection's ::GTLS_Limits::max_ticket_bytes,
 * which only a client's certificate makes, is withheld for that connection
 * (TLS 1.3 sends none, TLS 1.2 the empty NewSessionTicket RFC 5077 section
 * 3.3 allows) and ::gtls_conn_ticket_withheld says so. A client offers a
 * session whose handshake authenticated it only from a context that still
 * holds an identity with the same certificate (::gtls_conn_set_session), and
 * reports that identity when it resumes.
 *
 * Under TLS 1.2 (RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8) the request
 * carries `certificate_types` (rsa_sign when ::GTLS_ContextConfig::sig_algs
 * has a scheme for an RSA key, ecdsa_sign when it has one for an ECDSA or
 * Ed25519 key, RFC 8422 section 5.5) and ::GTLS_ContextConfig::sig_algs,
 * without its ML-DSA schemes, as its one signature list (a server with client
 * authentication and TLS 1.2 whose list holds nothing else is
 * ::GTLS_ERR_INVALID); the client's chain is still held to
 * ::GTLS_ContextConfig::sig_algs_cert, as under TLS 1.3. The client's
 * CertificateVerify signs every handshake message from the ClientHello to
 * its ClientKeyExchange, so both ends keep those bytes until it is made or
 * checked (a full TLS 1.2 handshake with a request only; they are wiped when
 * dropped), and the extended master secret's session hash covers the
 * client's Certificate (RFC 7627 section 3). A CertificateVerify under MD5 or
 * SHA-1, or under any scheme the server did not list, is
 * `illegal_parameter` (RFC 9155 section 5). A TLS 1.2 server runs
 * ::GTLS_ContextConfig::peer_policy once the client's Finished has verified,
 * before its own Finished; a TLS 1.2 client runs it at the ServerHelloDone,
 * before its flight, so its certificate never reaches a server its policy
 * refuses.
 *
 * **TLS 1.2.** A context of either role may enable TLS 1.2 beside TLS 1.3
 * or on its own (::GTLS_ContextConfig::versions). A client that enables both
 * prefers 1.3: it offers both, and the server chooses. A server that enables
 * both answers 1.3 to a client that offers it and 1.2 to one that offers only
 * 1.2, and then says in its random that it could have done 1.3 (RFC 8446
 * section 4.1.3). A server chooses its identity, its TLS 1.2 suite and its
 * signature scheme together, so that the suite names the kind of key the
 * identity has. On a TLS 1.2 connection it resumes by ticket alone (RFC
 * 5077): the session id of a full handshake is empty, a client that asks for a
 * ticket gets one in the handshake whatever ::GTLS_ContextConfig::ticket_count
 * says above 0, and a ticket it sealed gives the abbreviated handshake (RFC
 * 5246 section 7.3) when it still qualifies (session.h). TLS 1.2 is ECDHE with
 * an AEAD (::GTLS_ContextConfig::tls12_suites), extended master secret
 * required (RFC 7627), secure renegotiation signalled and renegotiation never
 * done (RFC 5746), under RFC 9325's profile; MD5 and SHA-1 signatures are
 * never offered or accepted (RFC 9155). A context with TLS 1.2 enabled is
 * the stream interface's only (record.h): the message interface
 * (::gtls_conn_feed, ::gtls_conn_pending_output, ::gtls_conn_consume_output,
 * ::gtls_conn_secret) answers ::GTLS_ERR_INVALID, because QUIC is TLS 1.3
 * only (RFC 9001 section 4.2) and TLS 1.2 has no epochs to hand out.
 */

#ifndef GHOTI_IO_GTLS_CONTEXT_H
#define GHOTI_IO_GTLS_CONTEXT_H

#include <ghoti.io/tls/allocator.h>
#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/macros.h>
#include <ghoti.io/tls/schedule.h>
#include <ghoti.io/tls/session.h>

#include <ghoti.io/certificate/certificate.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The OCSP responses this end staples (status.h). */
typedef struct GTLS_StatusStore GTLS_StatusStore;

/** @brief Which end of the connection this endpoint is. */
typedef enum GTLS_Role {
  GTLS_ROLE_CLIENT = 1, ///< Dials; authenticates the server.
  GTLS_ROLE_SERVER = 2  ///< Accepts; presents an identity, and may ask for the client's.
} GTLS_Role;

/** @name Protocol versions, as a mask
 * Both are built for both roles. */
/** @{ */
#define GTLS_VERSION_TLS13 0x01u
#define GTLS_VERSION_TLS12 0x02u
/** @} */

/**
 * @brief A key-exchange group, by its IANA NamedGroup code point.
 *
 * The three hybrid groups of RFC 10024 combine ML-KEM (FIPS 203) with an
 * ECDH group, so that the key exchange stays secret as long as either part
 * does. They are TLS 1.3 groups: TLS 1.2 never negotiates them.
 * SecP384r1MLKEM1024 is in no default list: a context that wants it names it
 * in ::GTLS_ContextConfig::groups.
 */
typedef enum GTLS_Group {
  GTLS_GROUP_NONE = 0,         ///< Not selected.
  GTLS_GROUP_SECP256R1 = 0x0017, ///< P-256.
  GTLS_GROUP_SECP384R1 = 0x0018, ///< P-384.
  GTLS_GROUP_X25519 = 0x001d,  ///< X25519.
  GTLS_GROUP_SECP256R1MLKEM768 = 0x11eb, ///< P-256 with ML-KEM-768 (TLS 1.3 only).
  GTLS_GROUP_X25519MLKEM768 = 0x11ec,    ///< ML-KEM-768 with X25519 (TLS 1.3 only).
  GTLS_GROUP_SECP384R1MLKEM1024 = 0x11ed ///< P-384 with ML-KEM-1024 (TLS 1.3 only).
} GTLS_Group;

/**
 * @brief One certificate chain an endpoint presents, and what it is for.
 *
 * The chain is copied. The key is not: it is borrowed and must outlive the
 * context. The leaf must match the key (::gcert_key_matches). A server's
 * name check is the client's. A client's identity has no names (NULL with a
 * count of 0): it is chosen by the server's CertificateRequest.
 *
 * A leaf whose key is SLH-DSA (FIPS 205) is taken only when the context's
 * ::GTLS_ContextConfig::sig_algs name the scheme of that key, which the
 * default never does: see the note on SLH-DSA there. Without it, and for a
 * HashSLH-DSA key, which no scheme names, it is ::GTLS_ERR_UNSUPPORTED.
 *
 * A chain whose CAs signed with SLH-DSA is a matter of what the peer listed.
 * A server sends such a chain whether or not (RFC 8446 section 4.4.2.2), and
 * a client verifies it, under both versions, unless the client set
 * ::GTLS_ContextConfig::sig_algs_cert. A client's chain authenticates only
 * when every signature of it is one the server listed (section 4.4.2.3), so
 * a server has to name the SLH-DSA schemes of the client CAs, under TLS 1.3;
 * TLS 1.2 has none, and such a client chain cannot authenticate there. Such
 * certificates are large (about 8 to 50 KB each): see
 * ::GTLS_Limits::max_certificate_bytes.
 */
typedef struct GTLS_Identity {
  const void * const * chain;     ///< The chain in DER, leaf first. Not NULL.
  const size_t * chain_lens;      ///< Length of each entry of @p chain.
  size_t chain_count;             ///< Length of @p chain: 1 to 32.
  const GCERT_Key * key;          ///< The private key for the leaf. Not NULL.
  const char * const * names;     ///< The server names this identity is chosen for, NUL-terminated, 1 to 255 bytes each, ASCII. A leading "*." stands for one label. A name that ends in a dot, or is an IP literal (in brackets or not), is ::GTLS_ERR_INVALID: a received name is compared with its trailing dot dropped, and an address is never a name (::GTLS_ContextConfig::strict_server_name). NULL with a count of 0: chosen only as the default.
  size_t name_count;              ///< Length of @p names.
} GTLS_Identity;

/**
 * @brief What a server's replay decision is asked about (::GTLS_AntiReplayFn).
 *
 * Filled by the library, read-only, and valid only during the call, as is
 * everything it points at. @c size is the size of the structure as the library
 * built it: a member added later goes at the end, and a callback reads one only
 * where @c size covers it.
 */
typedef struct GTLS_EarlyOffer {
  size_t size;                  ///< The size of this structure, in bytes.
  unsigned char ticket_id[32];  ///< SHA-256 of the identity the client offered: stable for a ticket, and the same each time it is presented. The key of a store; not secret.
  int64_t issued;               ///< The Unix second the ticket was sealed.
  uint32_t age_ms;              ///< The age the client reports for the ticket, in milliseconds.
  int64_t now;                  ///< The Unix second the connection was fed the ClientHello, the clock a store ages its entries on.
  const unsigned char * alpn;   ///< The ALPN protocol selected for this connection, which is the ticket's; NULL when none was. Not NUL-terminated.
  size_t alpn_len;              ///< Length of @c alpn: 0 to 255.
} GTLS_EarlyOffer;

/**
 * @brief A server's replay decision for early data (RFC 8446 section 8).
 *
 * Called once for a ClientHello that offers early data with a ticket this
 * server sealed, after every check that can be made locally has passed and the
 * binder has verified, and so only for a ticket whose holder proved it has
 * the PSK. The library keeps no state across connections, so it cannot know
 * whether this ticket was shown before; the caller can.
 *
 * @param user ::GTLS_ContextConfig::anti_replay_user.
 * @param offer The ticket, the time and the protocol; not NULL.
 * @return 1 to accept the early data. 0 rejects it, and so does any other
 *   value: the handshake continues without early data and the client resends.
 *   The callback must not block for long and must not call back into the
 *   connection.
 */
typedef int (*GTLS_AntiReplayFn)(void * user, const GTLS_EarlyOffer * offer);

/** @brief Whether a server asks for a client certificate (TLS 1.3, RFC 8446 section 4.3.2). */
typedef enum GTLS_ClientAuthMode {
  GTLS_CLIENT_AUTH_NONE = 0,    ///< Never asks (the default).
  GTLS_CLIENT_AUTH_REQUEST = 1, ///< Asks. An empty Certificate continues unauthenticated; a chain that fails a check is refused with that check's alert, as is a CertificateVerify that does not verify.
  GTLS_CLIENT_AUTH_REQUIRE = 2  ///< Asks, and refuses an empty Certificate with ::GTLS_ERR_CERT_REQUIRED (`certificate_required`).
} GTLS_ClientAuthMode;

/**
 * @brief What a server's CertificateRequest names in `certificate_authorities`
 * (RFC 8446 section 4.2.4), the hints a client with several identities
 * chooses by. A hints list is not a trust store: the client's chain is
 * checked against ::GTLS_ContextConfig::trust whatever it names.
 */
typedef enum GTLS_CaHints {
  GTLS_CA_HINTS_ANCHORS = 0, ///< The subject names of the trust store's anchors (the default).
  GTLS_CA_HINTS_LIST = 1,    ///< The names in ::GTLS_ContextConfig::ca_hint_names, for a PKI cross-certified with others (NIST SP 800-52r2 section 3.5.4).
  GTLS_CA_HINTS_NONE = 2     ///< No `certificate_authorities` extension.
} GTLS_CaHints;

/** The most identities a client context holds. */
#define GTLS_CLIENT_IDENTITIES_MAX 16u
/** The most certificates a peer's Certificate can hold, and so a ::GTLS_PeerChain. */
#define GTLS_PEER_CHAIN_MAX 32u
/** The most OIDs in ::GTLS_ContextConfig::required_policies. */
#define GTLS_REQUIRED_POLICIES_MAX 16u

/**
 * @brief What a client does when a certificate on the server's path has no
 * usable revocation evidence (::GTLS_ContextConfig::revocation_mode).
 *
 * There is no mode that skips the check: a revoked certificate, an
 * unsatisfactory staple, and a certificate that evidence too costly to read
 * says is revoked (GTLS_RevocationOutcome::unread) refuse the handshake in
 * both. The zero value is
 * soft. That is the opposite of `certificate`'s default, where a zeroed
 * ::GCERT_RevocationPolicy is hard fail: a caller of both should not assume
 * one's default from the other's.
 */
typedef enum GTLS_RevocationMode {
  /**
   * The default: a certificate with no usable evidence is accepted and
   * reported unchecked (::gtls_conn_revocation), and a ::GTLS_PeerPolicyFn
   * can still refuse it for one peer. With no evidence store and no staple,
   * every certificate is unchecked, so a context that sets nothing connects
   * as it did before revocation was checked.
   */
  GTLS_REVOCATION_SOFT = 0,
  /**
   * A certificate in scope with no usable evidence refuses the handshake:
   * ::GTLS_ERR_CERT_UNCHECKED, `certificate_unknown`. This library does not
   * fetch by itself, so in this mode every certificate in scope needs a
   * staple, an answer in ::GTLS_ContextConfig::revocation_store, or an
   * answer the caller fetches when ::GTLS_ContextConfig::revocation_fetch
   * suspends the handshake for one.
   */
  GTLS_REVOCATION_HARD
} GTLS_RevocationMode;

/** @brief Which certificates of the peer's path are checked (::GTLS_ContextConfig::revocation_scope). */
typedef enum GTLS_RevocationScope {
  /**
   * The default: every certificate on the validated path but the anchor,
   * each against its issuer, as NIST SP 800-52r2 sections 3.5.1 and 4.5.1
   * require. The anchor is trusted input and never checked.
   */
  GTLS_REVOCATION_SCOPE_PATH = 0,
  /**
   * The leaf alone; the intermediates are reported
   * ::GCERT_OUTCOME_NOT_CHECKED. This does **not** meet NIST SP 800-52r2
   * 3.5.1 or 4.5.1. It is for a client whose CAs publish no status for
   * their intermediates.
   *
   * **A revoked CA on the peer's path is not noticed**, under
   * ::GTLS_REVOCATION_HARD too, and it can vouch for any leaf below it, one
   * that its own CA revoked included. Use ::GTLS_REVOCATION_SCOPE_PATH where
   * that matters.
   */
  GTLS_REVOCATION_SCOPE_LEAF
} GTLS_RevocationScope;

/**
 * @brief Whether a handshake waits for the caller to fetch revocation
 * evidence (::GTLS_ContextConfig::revocation_fetch).
 *
 * The library never fetches, never blocks and keeps no clock. With fetching
 * on, a handshake whose local evidence (staples, the store, local
 * responders) leaves a certificate in scope without a usable answer stops
 * at the point the peer has proven possession of its key, and says what to
 * fetch (::gtls_conn_revocation_wanted); the caller fetches it, hands in
 * each answer or "unavailable", and resumes with a time
 * (::gtls_conn_revocation_resume). conn.h describes the suspension and
 * documentation/design.md the contract an HTTP fetcher follows.
 */
typedef enum GTLS_RevocationFetch {
  /** The default: nothing is fetched and a handshake is never suspended. */
  GTLS_REVOCATION_FETCH_OFF = 0,
  /**
   * Suspend for what the local evidence leaves undecided. An OCSP request
   * carries a nonce only when GCERT_RevocationPolicy::require_nonce is set or
   * a locally trusted responder may answer for the certificate's issuer: RFC
   * 5019 section 2.1 says a client "SHOULD NOT" send one, and a nonce
   * defeats HTTP caching.
   */
  GTLS_REVOCATION_FETCH_ON,
  /**
   * As ::GTLS_REVOCATION_FETCH_ON, and every OCSP request carries a fresh
   * 32-octet nonce (RFC 8954), which an answer that carries a nonce must
   * echo. For responders known to honor nonces.
   */
  GTLS_REVOCATION_FETCH_NONCE
} GTLS_RevocationFetch;

/** @brief What became of what a suspended handshake asked the caller to fetch (::GTLS_RevocationOutcome::fetched). */
typedef enum GTLS_FetchOutcome {
  GTLS_FETCH_NONE = 0,     ///< Nothing was asked for: fetching is off, the local evidence decided, or the handshake did not suspend.
  GTLS_FETCH_ANSWERED,     ///< The caller handed in an answer (::gtls_conn_revocation_answer), which the check then judged; the outcome says whether it was usable.
  GTLS_FETCH_UNAVAILABLE   ///< The caller marked it unavailable (::gtls_conn_revocation_unavailable), or handed in an answer over its bound, which counts as unavailable.
} GTLS_FetchOutcome;

/** The interval ::GTLS_ContextConfig::revocation_recheck of 0 stands for: an hour. */
#define GTLS_REVOCATION_RECHECK_DEFAULT 3600u

/** The most locally trusted OCSP responders a context takes (::GTLS_ContextConfig::revocation_responders). */
#define GTLS_REVOCATION_RESPONDERS_MAX 16u
/** Room in ::GTLS_RevocationReport for a whole path: every certificate a chain can hold, and the anchor. */
#define GTLS_REVOCATION_OUTCOMES_MAX (GTLS_PEER_CHAIN_MAX + 1u)

/** @brief What a connection's revocation check found, as a whole (::GTLS_RevocationReport::summary). */
typedef enum GTLS_RevocationSummary {
  /**
   * Nothing to report: no check ran (the handshake failed before it, the
   * peer sent no chain, or a test's verdict stood in for the chain check), or
   * ::gtls_conn_revocation was asked before the handshake completed, which
   * it answers this way even when the check has already run (a
   * ::GTLS_PeerPolicyFn sees that outcome through
   * ::GTLS_PeerChain::revocation instead).
   */
  GTLS_REVOCATION_NOT_RUN = 0,
  /** Every certificate in scope was decided, good or revoked, and no staple was unsatisfactory. */
  GTLS_REVOCATION_CHECKED,
  /**
   * At least one certificate in scope was left unchecked
   * (::GCERT_OUTCOME_UNCHECKED; or a must-staple leaf whose staple waits
   * on its delegated responder's status, whose outcome then says so though
   * another source decided it good), and no staple was unsatisfactory. Under ::GTLS_REVOCATION_SOFT such a
   * handshake goes on unless must-staple refused it; under
   * ::GTLS_REVOCATION_HARD it is refused.
   */
  GTLS_REVOCATION_PARTLY,
  /** A resumed connection: it received no chain, so nothing was checked. */
  GTLS_REVOCATION_RESUMED,
  /**
   * A staple was unsatisfactory (GTLS_RevocationOutcome::bad_staple), which
   * refuses the handshake in every mode, whatever else vouched for the
   * certificate.
   */
  GTLS_REVOCATION_BAD_STAPLE
} GTLS_RevocationSummary;

/** @brief What the revocation check found for one certificate of the peer's path. */
typedef struct GTLS_RevocationOutcome {
  GCERT_OutcomeStatus status;     ///< GOOD, REVOKED, UNCHECKED, BAD_STAPLE, or NOT_CHECKED (the anchor, or an intermediate under ::GTLS_REVOCATION_SCOPE_LEAF).
  GCERT_RevocationReason reason;  ///< With no usable evidence, why; ::GCERT_REVOCATION_NONE otherwise, and when there was no evidence at all. On a must-staple leaf whose staple waits on its signer's status, the status it waits on (::GCERT_REVOCATION_RESPONDER_UNCHECKED or ::GCERT_REVOCATION_SIGNER_UNCHECKED, as @p staple_reason says) even when another source decided it good.
  GCERT_EvidenceSource source;    ///< Where the deciding evidence came from (staple, store, local responder); ::GCERT_SOURCE_NONE when none decided.
  int64_t revoked_at;             ///< REVOKED: the revocation time, seconds since 1970; 0 otherwise or when unknown.
  int reason_code;                ///< REVOKED: the CRLReason, or ::GCERT_REVOCATION_NO_REASON.
  int64_t invalidity_date;        ///< REVOKED by a CRL entry with an invalidityDate: that date; 0 otherwise.
  int64_t expires;                ///< When the deciding evidence stops being fresh; 0 when none decided. Never after the check's time when @p stale.
  int stale;                      ///< 1 when a REVOKED status rests on evidence that had expired: a CRL past its nextUpdate, or an OCSP answer past its own, that revokes the certificate for good (GCERT_RevocationOutcome::stale); 0 otherwise.
  int delta_only;                 ///< 1 when a REVOKED status rests on a delta CRL that revokes the certificate for good, with no complete CRL in force beside it (GCERT_RevocationOutcome::delta_only); 0 otherwise. The store lacks a list it should have.
  /**
   * What ::GTLS_Limits::max_revocation_checks left unread about this
   * certificate (GCERT_RevocationOutcome::unread). GCERT_UNREAD_REVOCATION
   * refuses the handshake in every mode with ::GTLS_ERR_CERT_UNCHECKED, unless
   * something more severe did: evidence at hand says the certificate is
   * revoked, and nothing has shown that evidence to be false.
   */
  GCERT_Unread unread;
  int stapled;                    ///< 1 when the peer stapled an OCSP response for this certificate.
  int bad_staple;                 ///< 1 when that staple is unsatisfactory (which refuses the handshake), whatever the status.
  GCERT_RevocationReason staple_reason; ///< Why, when @p bad_staple; for a staple waiting on its signer's status, which status (::GCERT_REVOCATION_RESPONDER_UNCHECKED or ::GCERT_REVOCATION_SIGNER_UNCHECKED); ::GCERT_REVOCATION_NONE otherwise.
  /**
   * What became of the fetch the handshake asked for about this certificate
   * (a depth-0 ::GTLS_RevocationWant), when it suspended: answered, or
   * unavailable; after a second suspension about it, the second want's. An answer that was usable shows as @p source
   * ::GCERT_SOURCE_FETCHED; one marked unavailable leaves the certificate as
   * the rest of its evidence left it, unchecked when there was none.
   */
  GTLS_FetchOutcome fetched;
  /** The same for the fetch about the delegated OCSP responder or CRL issuer an answer for this certificate depends on (a depth-1 ::GTLS_RevocationWant). */
  GTLS_FetchOutcome fetched_signer;
} GTLS_RevocationOutcome;

/**
 * @brief The revocation check of the peer's path: a client's of the
 * server's, a server's of the client's (::gtls_conn_revocation,
 * ::GTLS_PeerChain::revocation).
 */
typedef struct GTLS_RevocationReport {
  GTLS_RevocationSummary summary; ///< The connection's summary.
  /**
   * What the check decided: ::GTLS_OK to go on, or the result it refused
   * the handshake with (::GTLS_ERR_CERT_REVOKED, ::GTLS_ERR_CERT_STATUS,
   * ::GTLS_ERR_CERT_UNCHECKED). ::GTLS_OK when no check ran.
   */
  GTLS_Result result;
  /**
   * 1 when the leaf's TLS feature extension lists `status_request`
   * (RFC 7633 must-staple). On a client, the handshake needed a
   * satisfactory staple for the server's leaf, whatever the store held. On
   * a server it is reported only: RFC 7633 section 4.2.3 defines the
   * requirement for a server's certificate, so a client's leaf that lists it
   * is judged like any other.
   */
  int must_staple;
  /**
   * Entries in @p outcome: the validated path, in the order of
   * ::GTLS_PeerChain::path (leaf first), then the anchor last. 0 when no
   * check ran.
   */
  size_t count;
  GTLS_RevocationOutcome outcome[GTLS_REVOCATION_OUTCOMES_MAX]; ///< One per path certificate.
  uint32_t checks;                ///< Signature verifications the check spent, of ::GTLS_Limits::max_revocation_checks: both runs, when the handshake suspended for a fetch.
  /**
   * Fetched answers that passed and counted in this check, and that the store
   * (::GTLS_ContextConfig::revocation_store) did not take, for want of room or
   * of memory: the next handshake will not have them. Nonzero says that the
   * store's bounds are too small (GCERT_RevocationStoreStats::lost).
   */
  size_t not_stored;
} GTLS_RevocationReport;

/**
 * @brief The chain a peer sent, and what validated it.
 *
 * Filled by ::gtls_conn_peer_chain, and handed to a ::GTLS_PeerPolicyFn.
 * Every pointer is into the connection (or its context), valid until the
 * connection is freed.
 */
typedef struct GTLS_PeerChain {
  size_t count;                                   ///< Certificates received, leaf first.
  const unsigned char * der[GTLS_PEER_CHAIN_MAX]; ///< Each certificate as received, DER.
  size_t der_len[GTLS_PEER_CHAIN_MAX];            ///< Length of each.
  /**
   * The validated path, as indices into @p der: the leaf (0), then each
   * issuer in turn up to the certificate the anchor signed. 0 entries when
   * there is no path to report: no chain was received (a resumed
   * connection, whose @p der is empty, or holds only the leaf of a client
   * identity a ticket carried), or a test's verdict stood in for the check.
   */
  size_t path[GTLS_PEER_CHAIN_MAX];
  size_t path_count;                              ///< Entries in @p path.
  size_t anchor;                                  ///< Index of the anchor in the trust store, when @p path_count is not 0.
  /**
   * The policies the path is valid for (RFC 5280 section 6.1's
   * user-constrained-policy-set, under ::GTLS_ContextConfig::required_policies),
   * read with ::gcert_policy_set_next. On a server's resumed connection
   * whose ticket carried the client's identity, the set the ticket sealed.
   * Otherwise all zero when @p path_count is 0.
   */
  GCERT_PolicySet policies;
  int resumed;                                    ///< 1 on a resumed connection, which received no chain (a server's may report the leaf a ticket carried). 0 for a chain the client sent after the handshake, on a resumed connection too.
  int post_handshake;                             ///< 1 for a chain a client sent in answer to a post-handshake CertificateRequest (::gtls_conn_request_client_auth).
  /**
   * The revocation check of the peer's path (a client's of the server's, a
   * server's of the client's chain, in the handshake or after it), which has run by the
   * time a ::GTLS_PeerPolicyFn is called. It points at the connection's own
   * report, the one ::gtls_conn_revocation copies out once the handshake has
   * completed (and before it, while ::gtls_conn_revocation still says
   * ::GTLS_REVOCATION_NOT_RUN, this is the only way to see it): valid, like
   * @p der, until ::gtls_conn_free, and never changed after the check.
   * ::gtls_conn_peer_chain copies this pointer, not the report. NULL when no
   * check has decided: a resumed connection (bounded instead by what its full
   * handshake's check sealed), a failure before the check, a test's verdict
   * in place of the chain check, a check waiting for evidence the caller
   * fetches (::gtls_conn_revocation_wanted), and one that stopped before it
   * decided (its path or its run failed, or the connection failed while it
   * waited). A report is never shown with no outcomes: when it is not NULL,
   * it has one for every certificate of ::GTLS_PeerChain::path and the
   * anchor.
   */
  const GTLS_RevocationReport * revocation;
} GTLS_PeerChain;

struct GTLS_Conn;

/**
 * @brief A caller's refusal of a peer's chain, after the library's own checks
 * passed: it can narrow the verdict, never widen it.
 *
 * Called once per handshake that received a chain: by a client for the
 * server's, before the client's own flight goes out (under TLS 1.3 once the
 * server's Finished has verified; under TLS 1.2, whose client sends its
 * flight first, at the ServerHelloDone, once the ServerKeyExchange's
 * signature has verified); by a server for the client's, once the client's
 * Finished has verified; and by a server for the chain a client sends in
 * answer to a post-handshake request, once that answer's Finished has
 * verified, with @p peer's post_handshake flag set. A server calls it again on a resumption whose
 * ticket carries the client's identity, with @p peer's resumed flag set, the
 * leaf as the only certificate, no path, and the policy set sealed in the
 * ticket: under TLS 1.3 once the PSK binder has verified, before any early
 * data is taken; under TLS 1.2 once the client's Finished has verified. It
 * is not called for a connection whose peer sent no certificate and resumed
 * none. @p peer has the received chain, the validated path, the policy set
 * and the resumed flag, and on a client the revocation check's outcome for
 * each certificate of the path (::GTLS_PeerChain::revocation): the library
 * has already refused a revoked certificate, an unsatisfactory staple and,
 * under ::GTLS_REVOCATION_HARD, one with no evidence, so the callback is
 * where a soft-mode client narrows that to hard for one peer, by refusing
 * an unchecked leaf. The caller can run its own pinning checks here.
 *
 * @param user ::GTLS_ContextConfig::peer_policy_user.
 * @param conn The connection; the callback must not feed, write or free it.
 *   Its handshake has not completed when the callback runs, so
 *   ::gtls_conn_peer_chain and ::gtls_conn_peer_certificate report nothing
 *   yet: the chain is @p peer.
 * @return 1 to accept. 0 refuses, and so does any other value: the
 *   connection fails with ::GTLS_ERR_POLICY and `access_denied`.
 */
typedef int (*GTLS_PeerPolicyFn)(void * user, const struct GTLS_Conn * conn,
    const GTLS_PeerChain * peer);

/** @name How an identity fits a CertificateRequest (::GTLS_CertRequestInfo::fit)
 * @{ */
#define GTLS_FIT_KEY 0x01u      ///< Its key can sign a CertificateVerify under a scheme the request lists and this client's ::GTLS_ContextConfig::sig_algs allow (under TLS 1.2 the scheme's rules for that version, and the key's type listed in `certificate_types`). Without it the identity cannot be sent.
#define GTLS_FIT_CHAIN 0x02u    ///< Every signature on its chain is listed in the request's `signature_algorithms_cert` (else `signature_algorithms`; under TLS 1.2, `supported_signature_algorithms`).
#define GTLS_FIT_FILTERS 0x04u  ///< Its leaf matches the request's `oid_filters` for keyUsage and extendedKeyUsage (RFC 8446 section 4.2.5). Always set under TLS 1.2, which has no filters.
#define GTLS_FIT_HINTED 0x08u   ///< A certificate on its chain was issued by a CA the request names in `certificate_authorities`.
/** @} */

/** No identity: what ::GTLS_CertRequestInfo::suggested holds when none fits. */
#define GTLS_NO_IDENTITY ((size_t)-1)

/**
 * @brief A server's CertificateRequest, as a client's selection callback sees
 * it. Every pointer is into the message, valid during the call only.
 */
typedef struct GTLS_CertRequestInfo {
  const uint16_t * sig_algs;              ///< `signature_algorithms`, as sent.
  size_t sig_alg_count;                   ///< At least 1.
  const uint16_t * sig_algs_cert;         ///< `signature_algorithms_cert`, or NULL when not sent.
  size_t sig_alg_cert_count;              ///< 0 when not sent.
  const unsigned char * authorities;      ///< `certificate_authorities`: each entry a 2-byte length and a DER Name, back to back; NULL when not sent, or (TLS 1.2, which always sends the list) when empty.
  size_t authorities_len;                 ///< Bytes of @p authorities.
  const unsigned char * oid_filters;      ///< `oid_filters`: each entry a 1-byte length and an OID, then a 2-byte length and its values; NULL when not sent.
  size_t oid_filters_len;                 ///< Bytes of @p oid_filters.
  const unsigned * fit;                   ///< For each identity, in the order configured, its `GTLS_FIT_*` bits.
  size_t identity_count;                  ///< Entries in @p fit.
  size_t suggested;                       ///< The identity the library would send (the first with every bit but GTLS_FIT_HINTED, preferring one with it as well), or ::GTLS_NO_IDENTITY.
  const unsigned char * certificate_types; ///< TLS 1.2's `certificate_types` (RFC 5246 section 7.4.4), one byte each (1 rsa_sign, 64 ecdsa_sign); NULL under TLS 1.3, which has none.
  size_t certificate_type_count;          ///< Entries in @p certificate_types; 0 under TLS 1.3.
} GTLS_CertRequestInfo;

/**
 * @brief A client's choice of identity for a CertificateRequest, made when
 * the request arrives. Synchronous: an asynchronous choice (a prompt, a
 * token) is not supported.
 *
 * @param user ::GTLS_ContextConfig::select_identity_user.
 * @param conn The connection, for its accessors; the callback must not feed,
 *   write or free it.
 * @param request The request and how each identity fits it.
 * @param choice Receives the index of the identity to send, when the return
 *   is 1. The identity must have ::GTLS_FIT_KEY; one without it, or an index
 *   out of range, fails the connection with ::GTLS_ERR_INVALID
 *   (`internal_error`). The other bits are the library's advice: a choice
 *   without them may be refused by the server.
 * @return 1 to send *@p choice; any other value declines, and the client
 *   answers with an empty Certificate.
 */
typedef int (*GTLS_ClientIdentityFn)(void * user, const struct GTLS_Conn * conn,
    const GTLS_CertRequestInfo * request, size_t * choice);

/**
 * @brief What a context is made from. Fill it with ::gtls_context_config_default.
 *
 * A NULL list with a count of 0 means the default list.
 */
typedef struct GTLS_ContextConfig {
  GTLS_Role role;                 ///< ::GTLS_ROLE_CLIENT, the default.
  unsigned versions;              ///< Mask of ::GTLS_VERSION_TLS13 and ::GTLS_VERSION_TLS12, for either role; default TLS 1.3 only.
  /**
   * The anchors the peer's chain must end at. Borrowed, and it must
   * outlive the context. Required for a client: there is no mode that
   * skips the chain check. On a server it is the store a client's chain is
   * checked against: required with a ::client_auth mode, and refused
   * (::GTLS_ERR_INVALID) without one, so that it cannot be set and do
   * nothing. Keep a server's store to the CAs that issue the clients it
   * accepts (NIST SP 800-52r2 section 3.5.2), not the system's roots, which
   * would admit any client any public CA certified.
   */
  const GCERT_TrustStore * trust;
  const char * const * alpn;      ///< Protocol names, in preference order; NUL-terminated, 1 to 255 bytes each. A client offers them; a server picks the first that the client offered.
  size_t alpn_count;              ///< Length of @p alpn. Default 0: none offered, or none selected.
  /**
   * The names of @p alpn a server selects only under TLS 1.3. On a
   * connection that negotiates TLS 1.2 the server selects as though these
   * were not in its list: the next of its list that the client offered, and
   * `no_application_protocol` when a client that offered any finds none. A
   * client that offers no list is served with none selected, as always. For
   * a protocol whose TLS 1.2 requirements this server does not meet, such as
   * `h2` without a suite RFC 9113 section 9.2.2 requires. Each name must be
   * one of @p alpn's, and a client's context refuses the list
   * (::GTLS_ERR_INVALID either way), so that it cannot be set and do
   * nothing by a misspelling.
   */
  const char * const * alpn_tls13_only;
  size_t alpn_tls13_only_count;   ///< Length of @p alpn_tls13_only. Default 0.
  const GTLS_Suite * suites;      ///< The TLS 1.3 suites, in preference order (a server's order wins). Default: AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM. A context without TLS 1.3 refuses a list (::GTLS_ERR_INVALID) rather than ignoring it; TLS 1.2's are ::tls12_suites.
  size_t suite_count;             ///< Length of @p suites.
  /**
   * Groups, in preference order, each at most once. Default: X25519MLKEM768,
   * SecP256r1MLKEM768, X25519, P-256, P-384; a context without TLS 1.3 has
   * the last three, and refuses a list with a hybrid group in it
   * (::GTLS_ERR_INVALID). ::GTLS_GROUP_SECP384R1MLKEM1024 is negotiated only
   * by a context that lists it.
   *
   * A client sends key shares for the first group of the list and, when
   * that one is a hybrid, for the first group after it that is not, so
   * that a server without the hybrid needs no HelloRetryRequest; it lists
   * every group in `supported_groups`. A server takes the first of its own
   * groups that the client sent a share for, except that when the first of
   * its groups the client lists at all is a hybrid, it takes a share only
   * for a hybrid, and asks for that first group with a HelloRetryRequest
   * when the client sent none.
   *
   * Under TLS 1.2 the same list is `supported_groups` (a client; one that
   * also offers TLS 1.3 lists its hybrids there too, and takes a
   * ServerKeyExchange only on an ECDH group) or the curves a server picks
   * its ServerKeyExchange's from, passing over the hybrids; an ECDSA key's
   * curve must be among the client's.
   */
  const GTLS_Group * groups;
  size_t group_count;             ///< Length of @p groups, at most 6.
  /**
   * Signature schemes to offer (a client) or to sign with, in preference
   * order (a server). ::GTLS_Limits::max_signature_bytes can take schemes out
   * of what is offered, never out of what is signed with. Default: ML-DSA-65, -87 and -44; then the RSA-PSS, ECDSA
   * and Ed25519 ones; then RSA PKCS#1, which TLS 1.3 allows for certificate
   * signatures only and TLS 1.2 also in a ServerKeyExchange. The ML-DSA
   * schemes (draft-ietf-tls-mldsa) are TLS 1.3's alone: TLS 1.2 never
   * negotiates them, a TLS 1.2-only context's default is without them, and it
   * refuses a list that names one. At most 32, no repeats, and only the codes
   * of ::GCERT_SigScheme: never MD5, SHA-1 or SHA-224 (RFC 9155).
   * ::GCERT_SIG_ECDSA_SHA512 is accepted only in a TLS 1.2-only context:
   * one ClientHello carries the list for both versions, and TLS 1.3 reads
   * that code as ECDSA with a P-521 key, which is not built.
   *
   * SLH-DSA (FIPS 205) is off: the default names none of its twelve schemes
   * (::GCERT_SIG_SLHDSA_SHA2_128S to ::GCERT_SIG_SLHDSA_SHAKE_256F), so none
   * is offered, requested, accepted or signed with until this list, or
   * @p sig_algs_cert, names it. It is off because its specification,
   * draft-reddy-tls-slhdsa, is an Internet-Draft that is not an RFC and may
   * change, the registry does not recommend its code points, and its
   * signatures (7856 to 49856 bytes, up to seconds to make) cost far more than
   * the default limits allow for. To use it: name the scheme here (an end's own
   * key, and the peer's CertificateVerify) and, for chains, in
   * @p sig_algs_cert (which has no default on a client, and on a server is
   * this list), and raise ::GTLS_Limits::max_signature_bytes,
   * ::GTLS_Limits::max_certificate_bytes,
   * ::GTLS_Limits::max_handshake_message and
   * ::GTLS_Limits::max_output_bytes as far as the sets used need. The schemes
   * are TLS 1.3's alone, as ML-DSA's are: a server that enables TLS 1.2 and
   * asks for client certificates has to list a scheme of another kind too
   * (::gtls_context_new refuses it otherwise, ::GTLS_ERR_INVALID).
   *
   * A client needs at least
   * one scheme a server could sign its handshake with under a version it
   * enables: under TLS 1.3 that excludes PKCS#1, under TLS 1.2 it does not.
   */
  const GCERT_SigScheme * sig_algs;
  size_t sig_alg_count;           ///< Length of @p sig_algs.
  /**
   * `signature_algorithms_cert` (RFC 8446 section 4.2.3): the schemes every
   * signature on the peer's validated path below the anchor must be made
   * with (a path whose signature is not among them is
   * ::GTLS_ERR_CERT_INVALID, `unsupported_certificate`). The same codes as
   * @p sig_algs are accepted, at most 32, no repeats. An ML-DSA signature
   * maps to no TLS 1.2 scheme, so under TLS 1.2 a path with one below the
   * anchor is signed by no listed scheme: a server holding clients to a list
   * refuses an ML-DSA CA above a classical leaf there. An SLH-DSA signature
   * maps to its set's scheme under TLS 1.3 and to none under TLS 1.2, so a
   * list takes a path with one below the anchor only when it names that
   * scheme and TLS 1.3 is negotiated. A HashSLH-DSA signature maps to
   * none.
   *
   * On a client it is sent in the ClientHello under either version, and the
   * signatures are read as the negotiated version reads the code points:
   * under TLS 1.3 an ECDSA code names the issuer's curve as well as the hash,
   * under TLS 1.2 the hash only. NULL with a count of 0, the default: not
   * sent, and the chain check is `certificate`'s alone
   * (`signature_algorithms` then speaks for certificates too, which is why
   * it carries PKCS#1).
   *
   * On a server it is sent in the CertificateRequest and a client's chain is
   * held to it. NULL with a count of 0, the default, is @p sig_algs. A server
   * without a ::client_auth mode refuses it (::GTLS_ERR_INVALID).
   */
  const GCERT_SigScheme * sig_algs_cert;
  size_t sig_alg_cert_count;      ///< Length of @p sig_algs_cert.
  /**
   * The TLS 1.2 suites a client offers, in preference order, after the TLS
   * 1.3 ones; or a server accepts, in its own preference order, which wins.
   * Default: ECDHE-ECDSA-AES128-GCM-SHA256 (C02B),
   * ECDHE-RSA-AES128-GCM-SHA256 (C02F), ECDHE-ECDSA-CHACHA20-POLY1305
   * (CCA9), ECDHE-RSA-CHACHA20-POLY1305 (CCA8), ECDHE-ECDSA-AES256-GCM-SHA384
   * (C02C), ECDHE-RSA-AES256-GCM-SHA384 (C030). At most 6, no repeats, only
   * those six (::GTLS_ERR_INVALID otherwise). A context without TLS 1.2, a
   * server's included, refuses a list (::GTLS_ERR_INVALID) rather than
   * ignoring it. With TLS 1.2 alone, some suite must pair with
   * ::sig_algs: an ECDHE_ECDSA suite with a scheme an ECDSA or Ed25519 key
   * can make, an ECDHE_RSA suite with one an RSA key can make
   * (::GTLS_ERR_INVALID otherwise, since no server could complete); and on a
   * server, with the key of one of its identities as well.
   */
  const GTLS_Tls12Suite * tls12_suites;
  size_t tls12_suite_count;       ///< Length of @p tls12_suites.
  /**
   * Non-zero to send a random 32-byte legacy_session_id and so look like
   * the handshake middleboxes were built around (RFC 8446 appendix D.4).
   * Zero, the default, sends an empty one, which is what QUIC requires.
   * Under TLS 1.2 a hello that offers a ticket carries a random session id
   * whatever this says (RFC 5077 section 3.4), and one that offers a
   * session-id session carries that id.
   */
  int middlebox_compat;
  const GTLS_Limits * limits;     ///< NULL for the defaults. Copied.
  /**
   * The identities this endpoint presents. Either this list, or the single
   * chain below, and not both. A server needs at least one. A client may
   * have none (it then answers a CertificateRequest with an empty
   * Certificate) or up to ::GTLS_CLIENT_IDENTITIES_MAX, each with no names
   * and ::default_identity 0; it answers a request with the first, in this
   * order, that fits it (see ::GTLS_CertRequestInfo), preferring one whose
   * chain a CA the server names issued.
   *
   * A server's are chosen by the client's server_name: an exact name before a wildcard; among identities that tie,
   * one whose chain the client listed the signatures of
   * (signature_algorithms_cert, else signature_algorithms) is preferred, then
   * the first listed that can serve the handshake; failing all, the default.
   * ::strict_server_name and ::require_server_name narrow this.
   */
  const GTLS_Identity * identities;
  size_t identity_count;          ///< Length of @p identities.
  size_t default_identity;        ///< Index of the identity chosen when the client sends no server_name, or (without ::strict_server_name) when its name matches none or no identity it matches can serve. Default 0.
  /**
   * A server's: non-zero refuses a ClientHello whose server_name matches
   * none of the identities' names, with ::GTLS_ERR_SERVER_NAME and a fatal
   * `unrecognized_name`, under either version (RFC 9325 section 3.7, which
   * makes this the recommended answer to a name the server does not
   * recognize; RFC 6066 section 3 allowed either it or carrying on). A name
   * is recognized when some identity's names serve it, exactly or by a
   * wildcard. A recognized name is then served only by an identity it
   * matches: when none of those can serve the handshake (no scheme or, under
   * TLS 1.2, no suite their keys make that the client offered) it is
   * ::GTLS_ERR_NO_COMMON with `handshake_failure`, never the default
   * identity's certificate for another name. The check comes after the
   * ClientHello has been read whole (and a second ClientHello, after a
   * HelloRetryRequest, compared with the first: one that changed or dropped
   * the name is `illegal_parameter` under every setting, RFC 8446 section
   * 4.1.2) and before anything is chosen, a ticket included, so neither
   * resumption nor early data gets past it; a refused name stays readable
   * through ::gtls_conn_server_name.
   *
   * What the server takes as the name, here and everywhere (the choice of
   * identity, a ticket's name, ::gtls_conn_server_name): the host_name with
   * one trailing dot dropped (RFC 6066 section 3 sends it without one, and
   * the dot of an absolute name names the same host). A host_name that is
   * an IP literal, IPv4 or IPv6, in brackets or not, is no name (section 3
   * does not permit one), and a server_name extension with no host_name in
   * it, or one that is only a dot, names nothing; either is taken as a
   * ClientHello without a name. Such a ClientHello is not affected by this
   * setting: that is ::require_server_name's. An identity with no names is
   * then chosen only for such a ClientHello. Zero, the default, serves an
   * unmatched name with ::default_identity, as before this setting existed.
   * A client refuses any value but zero (::GTLS_ERR_INVALID).
   */
  int strict_server_name;
  /**
   * A server's: non-zero refuses a ClientHello with no server_name, with
   * ::GTLS_ERR_SERVER_NAME and a fatal `missing_extension` under TLS 1.3
   * (RFC 8446 section 9.2: "Servers MAY require clients to send a valid
   * "server_name" extension", and should answer one that does not with
   * that alert) or `handshake_failure` under TLS 1.2, which has no
   * `missing_extension` and answers every other required extension's
   * absence with it. An IP literal as the host_name is refused the same way,
   * as a ClientHello without a name (see ::strict_server_name). A server_name
   * extension that is there and names no host (no host_name in it, or only
   * a dot) is refused with `illegal_parameter` in either version: present,
   * and of no use. Zero, the default, serves a ClientHello without a name
   * with ::default_identity: a client that reached the server by an IP
   * address sends no name (RFC 6066 section 3 forbids a literal address in
   * it), and a client that names nothing has not named something the server
   * does not recognize, so ::strict_server_name does not cover it.
   * Independent of ::strict_server_name, except that the two together with
   * no identity that has a name (the single chain below has none) would
   * refuse every ClientHello, and ::gtls_context_new refuses that
   * configuration (::GTLS_ERR_INVALID) rather than build a server that
   * cannot complete a handshake. A client refuses any value but zero
   * (::GTLS_ERR_INVALID).
   */
  int require_server_name;
  /**
   * A single identity, as a shorthand for an endpoint with one: the chain,
   * its key, and no names. On a client it is the one identity it may answer
   * a CertificateRequest with.
   */
  const void * const * chain;     ///< A certificate chain to present, DER.
  const size_t * chain_lens;      ///< Length of each entry of @p chain.
  size_t chain_count;             ///< Length of @p chain.
  const GCERT_Key * key;          ///< The private key for @p chain.
  /**
   * @name Client authentication
   * @{ */
  GTLS_ClientAuthMode client_auth; ///< A server's: whether it asks for a client certificate. Default ::GTLS_CLIENT_AUTH_NONE. A client refuses any other value (::GTLS_ERR_INVALID).
  GTLS_CaHints ca_hints;          ///< A server's `certificate_authorities` setting. Default ::GTLS_CA_HINTS_ANCHORS. The list is made when the context is: a list past what the message can carry (its 65535 bytes, or ::GTLS_Limits::max_output_bytes with the largest Certificate beside it) is ::GTLS_ERR_LIMIT, never cut short. A client is free to cap the list lower, and one on this library's defaults refuses more than 1024 names or a name over 4096 bytes (::GTLS_Limits::max_ca_names, ::GTLS_Limits::max_ca_name_bytes): keep the trust store to the CAs that issue the clients, or choose ::GTLS_CA_HINTS_LIST or ::GTLS_CA_HINTS_NONE. Anything but the default without a ::client_auth mode, and on a client, is ::GTLS_ERR_INVALID.
  const void * const * ca_hint_names; ///< With ::GTLS_CA_HINTS_LIST: the names, each a DER Name (a SEQUENCE of RDNs), copied. NULL with a count of 0 otherwise.
  const size_t * ca_hint_name_lens; ///< Length of each of @p ca_hint_names.
  size_t ca_hint_count;           ///< Length of @p ca_hint_names: at least 1 with ::GTLS_CA_HINTS_LIST.
  /**
   * The certificate policies the peer's path must be valid for, as OID
   * content octets (no tag or length, as ::GCERT_PolicyInputs has them),
   * copied: RFC 5280 section 6.1.1's user-initial-policy-set with
   * initial-explicit-policy set, so a path valid for none of them is
   * refused (::GTLS_ERR_CERT_INVALID, `bad_certificate`). NULL with a count
   * of 0, the default: any policy, and none required. At most
   * ::GTLS_REQUIRED_POLICIES_MAX, each 1 to 255 bytes of a well-formed OID
   * (::GTLS_ERR_INVALID otherwise). Either role; a server without a
   * ::client_auth mode refuses them. The policies the path is valid for are
   * reported in ::GTLS_PeerChain::policies, which makes a path valid for more
   * than ::GCERT_X509_POLICY_SET_MAX policies ::GTLS_ERR_LIMIT.
   */
  const unsigned char * const * required_policies;
  const size_t * required_policy_lens; ///< Length of each of @p required_policies.
  size_t required_policy_count;   ///< Length of @p required_policies.
  GTLS_ClientIdentityFn select_identity; ///< A client's choice of identity, in place of the library's (which it is shown). NULL: the library's. A server, or a client with no identity, refuses it (::GTLS_ERR_INVALID).
  void * select_identity_user;    ///< Passed to @p select_identity.
  GTLS_PeerPolicyFn peer_policy;  ///< A refusal of the peer's chain after the library's checks, either role. NULL: none. A server without a ::client_auth mode or ::post_handshake_auth refuses it (::GTLS_ERR_INVALID).
  void * peer_policy_user;        ///< Passed to @p peer_policy.
  /**
   * Post-handshake client authentication (RFC 8446 section 4.6.2), TLS 1.3
   * over the record stream only. Default 0: off.
   *
   * On a client, non-zero offers `post_handshake_auth` in the ClientHello,
   * and the client then answers each CertificateRequest the server sends
   * after the handshake as it answers one in the handshake: with the first
   * identity that fits (or ::select_identity's choice) and its
   * CertificateVerify and Finished, or with an empty Certificate and
   * Finished. Without it, such a request is `unexpected_message`, as the RFC
   * requires.
   *
   * On a server, non-zero lets the caller ask for a certificate on a
   * connected connection (::gtls_conn_request_client_auth), with or
   * without a ::client_auth mode. It is a client-authentication setting like
   * a mode: ::trust is required, and ::sig_algs_cert, ::ca_hints,
   * ::required_policies and ::peer_policy are accepted with mode
   * ::GTLS_CLIENT_AUTH_NONE. The request carries the same lists and hints as
   * the handshake's.
   *
   * Either role: a context without TLS 1.3, or one that sets
   * ::omit_end_of_early_data (QUIC, whose servers must not use it, RFC 9001
   * section 4.4), refuses it (::GTLS_ERR_INVALID).
   */
  int post_handshake_auth;
  /** @} */
  /**
   * @name Session tickets (server)
   * A server seals the state of a session into the ticket it sends, under a
   * key it is given here, and keeps nothing (session.h). With no key, or with
   * ::ticket_count of 0, it issues none and accepts none: a ClientHello that
   * offers a ticket gets the full handshake. A client context refuses these
   * fields (::GTLS_ERR_INVALID); a client's tickets are in the connection.
   * @{ */
  const GTLS_TicketKey * ticket_keys; ///< The keyring, copied. The newest key valid at the time seals; every unexpired one opens. NULL with a count of 0: no tickets.
  size_t ticket_key_count;        ///< Length of @p ticket_keys: at most ::GTLS_TICKET_KEYS_MAX, names distinct.
  unsigned ticket_count;          ///< NewSessionTicket messages sent after each TLS 1.3 handshake (the default of 1 is set by ::gtls_context_config_default; 0 disables them, in both versions). A TLS 1.2 handshake sends one, in the handshake, whatever the count above 0 (RFC 5077 section 3.3). At most ::GTLS_Limits::max_tickets and ::GTLS_TICKET_COUNT_MAX.
  uint32_t ticket_lifetime;       ///< Seconds a ticket is good for, sent to the client (under TLS 1.2 as the NewSessionTicket's lifetime hint), and the age past which this server resumes none it sealed, in either version. 0: ::GTLS_TICKET_LIFETIME_DEFAULT. At most ::GTLS_TICKET_LIFETIME_MAX.
  uint32_t ticket_age_window;     ///< Seconds the age a client reports may differ from the server's own. 0: ::GTLS_TICKET_AGE_WINDOW_DEFAULT. At most ::GTLS_TICKET_AGE_WINDOW_MAX. TLS 1.3 only: a TLS 1.2 client reports no age, and its ticket is judged by when it was sealed.
  /** @} */
  /**
   * @name Early data (0-RTT), RFC 8446 section 2.3
   * Off unless set. Bytes sent as early data can be replayed by anyone who
   * recorded them, so a server accepts them only on a caller's say-so.
   * A server sets both ::max_early_data (the allowance its tickets carry) and
   * ::anti_replay (the decision); either alone is ::GTLS_ERR_LIMIT. A client
   * sets ::max_early_data to offer early data when the session it resumes
   * permits it, up to that many bytes; a client refuses ::anti_replay
   * (::GTLS_ERR_INVALID). Both are at most ::GTLS_Limits::max_early_data_bytes
   * (::GTLS_ERR_LIMIT otherwise). TLS 1.2 has no early data: a TLS 1.2 session
   * permits none, a server that settles on 1.2 accepts none, and a client
   * whose early data meets a TLS 1.2 ServerHello fails with
   * ::GTLS_ERR_PROTOCOL (`protocol_version`).
   * @{ */
  uint32_t max_early_data;        ///< 0: none (the default).
  GTLS_AntiReplayFn anti_replay;  ///< A server's replay decision.
  void * anti_replay_user;        ///< Passed to ::anti_replay.
  /** @} */
  /**
   * Non-zero for a connection that carries its handshake over QUIC, where
   * EndOfEarlyData does not exist (RFC 9001 section 8.3: the end of early data
   * is the transport's, and a client MUST NOT send the message nor a server
   * wait for it). Zero, the default, is TLS over a stream, which needs it.
   *
   * With it set, in the message interface: a client never queues or hashes
   * EndOfEarlyData, so its Finished covers the transcript without it, and a
   * server goes from sending its flight straight to waiting for the client's
   * Finished at ::GTLS_EPOCH_HANDSHAKE, so an EndOfEarlyData in any epoch is
   * ::GTLS_ERR_PROTOCOL (`unexpected_message`). The early secret
   * (::gtls_conn_secret at ::GTLS_EPOCH_EARLY) is available as before, from
   * the ClientHello (a client) or the call that accepts early data (a
   * server), and is wiped by the first ::gtls_conn_feed after the call in which
   * the handshake secrets were derived: the caller reads both from the same
   * call, and has had its return to take the early one. The stream interface is
   * not available to such a connection (every ::gtls_conn_stream_feed and
   * its relatives return ::GTLS_ERR_INVALID): the records it would send carry
   * no end of early data, which a stream peer needs. With TLS 1.2 enabled,
   * which has only the stream interface, it is ::GTLS_ERR_INVALID.
   */
  int omit_end_of_early_data;
  /**
   * @name Revocation of the peer's certificates
   * **A client** checks every certificate of the server's validated path
   * but the anchor for revocation, once per full handshake, after the server
   * has proven possession of its key (TLS 1.3: its CertificateVerify and
   * Finished have verified; TLS 1.2: at the ServerHelloDone, its
   * ServerKeyExchange's signature verified) and before ::peer_policy. The
   * evidence is the OCSP responses the server staples (the client always
   * offers `status_request`) and what ::revocation_store holds, and, with
   * ::revocation_fetch on, what the caller fetches while the handshake waits
   * for it. A revoked certificate refuses the handshake
   * (::GTLS_ERR_CERT_REVOKED, `certificate_revoked`) in every mode, also
   * when what revokes it has expired and the revocation is permanent
   * (GTLS_RevocationOutcome::stale: a CRL entry that cannot be a
   * certificateHold, or an OCSP answer that states a reason that is not one),
   * whatever else says that the certificate is good, or is a
   * delta CRL without its complete list
   * (GTLS_RevocationOutcome::delta_only); ::gtls_conn_revocation_refresh then
   * says what to fetch. So does an unsatisfactory staple, and a leaf whose
   * TLS feature extension
   * lists `status_request` (must-staple) that came without a satisfactory
   * staple (::GTLS_ERR_CERT_STATUS, `bad_certificate_status_response`; or
   * ::GTLS_ERR_CERT_UNCHECKED, `certificate_unknown`, when the staple waits
   * on its delegated responder's status or the budget cut it short), and so
   * does a certificate that evidence the budget left unread says is revoked
   * (GTLS_RevocationOutcome::unread; ::GTLS_ERR_CERT_UNCHECKED). A
   * certificate with no usable evidence is what ::revocation_mode decides.
   * ::gtls_conn_revocation reports the outcome. A resumed handshake receives
   * no chain, and is checked by what its session sealed (below).
   *
   * **A server** that asks for client certificates (::client_auth) checks
   * the path of a chain the client sends in the handshake the same way,
   * with the same settings, after the client has proven possession of its
   * key (its CertificateVerify and its Finished have verified, in both
   * versions) and before ::peer_policy. Under TLS 1.3 its CertificateRequest
   * carries `status_request`, so the client may staple, entry by entry. A
   * revoked certificate refuses (::GTLS_ERR_CERT_REVOKED,
   * `certificate_revoked`), an unsatisfactory staple refuses
   * (::GTLS_ERR_CERT_STATUS, `bad_certificate`: RFC 8446 section 6.2 defines
   * `bad_certificate_status_response` as sent by clients), and under
   * ::GTLS_REVOCATION_HARD so does a certificate with no usable evidence
   * (::GTLS_ERR_CERT_UNCHECKED, `certificate_unknown`), under
   * ::GTLS_CLIENT_AUTH_REQUEST as under ::GTLS_CLIENT_AUTH_REQUIRE: a chain
   * that was sent and fails is never treated as no chain. A client leaf's
   * must-staple is reported (GTLS_RevocationReport::must_staple), not
   * enforced. A chain sent in answer to a post-handshake request
   * (::post_handshake_auth) is checked the same way, with the same
   * settings, once that answer's Finished has verified and before
   * ::peer_policy sees it: its CertificateRequest carries `status_request`
   * as the handshake's does, and with ::revocation_fetch on the check may
   * wait for the caller's fetch while the connection carries on (conn.h).
   * A refusal there fails the connection with the same results and alerts.
   *
   * **Resumption, both roles and both versions.** What a full handshake (or
   * a post-handshake authentication) checked is sealed with the session it
   * makes: a server's ticket carrying its client's identity, and a client's
   * session. Each holds the identifier (::GCERT_RevocationId) of every
   * certificate of the peer's path but the anchor, and a revocation bound:
   * the earliest time the evidence that decided the path stops being fresh
   * (GTLS_RevocationOutcome::expires: a nextUpdate plus the clock skew,
   * or for evidence with no nextUpdate its thisUpdate plus the policy's
   * max_age), and, when a certificate was left unchecked under
   * ::GTLS_REVOCATION_SOFT, no later than the check's time (the
   * handshake's, a fetch's resume, or the post-handshake authentication's)
   * plus ::revocation_recheck. A context that sets none of these settings
   * still checks staples; it seals the bound and the identifiers only when
   * that check decided a certificate from one, and then holds the session
   * to them as any other. A client's session also holds the
   * earliest notAfter of the server's path. The ticket or session is bound
   * to these settings too (mode, scope, policy, local responders, CRL issuer
   * certificates, limits, fetching and ::revocation_recheck): one made under other settings, past
   * its bound or its notAfter, or with a certificate that ::revocation_store
   * now holds evidence of revocation for (::gcert_revstore_may_be_revoked),
   * is passed over quietly, and the handshake is a full one, which checks
   * again (and refuses a revoked certificate). A server passes over such a
   * ticket when it is presented; a client does not offer such a session
   * (::gtls_conn_set_session). A path certificate that cannot be identified
   * (a serial longer than 20 octets, RFC 5280 section 4.1.2.2) leaves the
   * connection with nothing to resume: no ticket carries the identity
   * (::gtls_conn_ticket_withheld), and a client keeps no session.
   * @{ */
  GTLS_RevocationMode revocation_mode; ///< ::GTLS_REVOCATION_SOFT (0, the default) or ::GTLS_REVOCATION_HARD; anything else is ::GTLS_ERR_INVALID. There is no mode that skips the check.
  GTLS_RevocationScope revocation_scope; ///< ::GTLS_REVOCATION_SCOPE_PATH (0, the default) or ::GTLS_REVOCATION_SCOPE_LEAF, which does not meet NIST SP 800-52r2 3.5.1 or 4.5.1; anything else is ::GTLS_ERR_INVALID.
  /**
   * What is tolerated, copied: GCERT_RevocationPolicy::clock_skew, ::max_age
   * (0 for each default; negative is ::GTLS_ERR_INVALID),
   * ::require_next_update, ::use_deltas and ::require_nonce. Its
   * ::soft_fail must be 0 (::GTLS_ERR_INVALID otherwise): @p revocation_mode
   * decides it. ::require_nonce applies only to an OCSP answer the caller
   * fetched (::revocation_fetch), the one kind that answers a request this
   * end made: it makes every request carry a nonce, and an answer that does
   * not echo it unusable. A staple or a stored answer answers no request of
   * this end's, and is not held to it. NULL, the default: `certificate`'s
   * defaults.
   */
  const GCERT_RevocationPolicy * revocation_policy;
  /**
   * CRLs and OCSP responses the caller loaded (::gcert_revstore_new), and
   * those that were fetched and passed a check, read
   * by every handshake. Borrowed: it must outlive the context. The context
   * tells it ::revocation_policy (::gcert_revstore_serve), so that it keeps
   * whatever that policy could still use. **Make every context that shares the
   * store before loading evidence into it**: a store told of one context's
   * policy drops what only a longer one, told of later, could have used (told
   * of none, it drops nothing for its age). One that has
   * expired is evidence of nothing but a permanent revocation, which still
   * refuses (GTLS_RevocationOutcome::stale). The store is
   * safe to share between contexts and threads. NULL, the default: none,
   * so only staples are evidence.
   */
  GCERT_RevocationStore * revocation_store;
  /**
   * OCSP responders the caller trusts locally (RFC 6960 section 4.2.2.2),
   * passed to every check. Borrowed, and each responder's certificate with
   * it: they must outlive the context. At most
   * ::GTLS_REVOCATION_RESPONDERS_MAX, each with a non-NULL
   * GCERT_OcspLocalResponder::responder (::GTLS_ERR_INVALID otherwise).
   */
  const GCERT_OcspLocalResponder * revocation_responders;
  size_t revocation_responder_count; ///< Length of @p revocation_responders; NULL with 0 for none.
  /**
   * Certificates, DER, for CRLs signed by something other than the CA that
   * issued the certificate: a separate CRL-signing key of the same CA, or the
   * issuer of an indirect CRL (RFC 5280 sections 5 and 6.3.3), and whatever
   * certificates lie between it and the peer's trust anchor. The peer's own
   * path is searched too, so what it holds need not be here.
   *
   * **They are untrusted candidates, never trust anchors**: a list counts
   * only when its signer has a valid path, of these and the peer's path's
   * certificates, to the anchor that the peer's own path ends at, and is not
   * itself revoked. They never enter the building of the peer's path. Only
   * the caller supplies them: extra certificates that a peer sends do not
   * become candidates, and none is fetched. One that has expired is taken,
   * since it can still show a permanent revocation signed while it was in force.
   *
   * **Give only certificates chosen for this purpose, never ones that a peer
   * sent.** The status of a list's signer is asked for, and not that of the CAs
   * above the signer. So a revoked CA under the same anchor can certify a key
   * under another CA's name, and with that certificate and its own among these
   * a list signed with the key makes a revoked leaf of the other CA good, under
   * ::GTLS_REVOCATION_HARD too. (What the peer sends makes no certificate of its
   * path good but those below it: GCERT_RevocationCheck::path.)
   *
   * Copied, and parsed, when the context is made: one that does not parse is
   * ::GTLS_ERR_INVALID, as is a NULL among them. They share
   * GCERT_Limits::max_chain_pool of ::revocation_limits with the longest path
   * a peer can present here: ::GTLS_Limits::max_certificates, and never more
   * than GCERT_X509_CHAIN_MAX intermediates and a leaf, 17. More than that
   * leaves room for is ::GTLS_ERR_LIMIT: with every limit at its default,
   * more than 22 (32 less 10). Raise max_chain_pool for more.
   *
   * certificate decides which may sign a CRL (::gcert_crl_check): one with a
   * keyUsage needs cRLSign and nothing else, so it need not be a CA; one
   * without a keyUsage may not say, by basicConstraints, that it is no CA.
   */
  const void * const * revocation_crl_issuers;
  const size_t * revocation_crl_issuer_lens; ///< Length of each of @p revocation_crl_issuers.
  size_t revocation_crl_issuer_count; ///< Length of @p revocation_crl_issuers; NULL, NULL and 0 for none.
  /**
   * Whether a handshake waits for the caller to fetch what the local
   * evidence leaves undecided: ::GTLS_REVOCATION_FETCH_OFF (0, the default),
   * ::GTLS_REVOCATION_FETCH_ON or ::GTLS_REVOCATION_FETCH_NONCE; anything
   * else is ::GTLS_ERR_INVALID. On, the check runs at the same point, and
   * when it leaves a certificate in scope without a usable answer (and
   * neither refused the handshake at once nor spent the whole of
   * ::GTLS_Limits::max_revocation_checks, nor been cut short by it) the
   * handshake is suspended there:
   * see ::gtls_conn_revocation_wanted. Once per handshake: what the answers
   * leave undecided is then what ::revocation_mode says. The library does
   * no I/O; documentation/design.md gives the contract a fetcher follows.
   */
  GTLS_RevocationFetch revocation_fetch;
  /**
   * certificate's limits for the revocation check
   * (GCERT_RevocationCheck::limits), copied when the context is made. NULL,
   * the default: certificate's defaults. Its GCERT_Limits::max_crl_bytes (0:
   * GCERT_CRL_BYTES_DEFAULT) is also the largest CRL a suspended handshake
   * takes from the caller (::GTLS_RevocationWant::max_crl_bytes).
   */
  const GCERT_Limits * revocation_limits;
  /**
   * Seconds a session stays resumable after a check that left a
   * certificate in scope unchecked under ::GTLS_REVOCATION_SOFT: the
   * revocation bound it seals
   * is no later than the check's time plus this, after which a resumption
   * is passed over and the full handshake checks again. 0, the default, is
   * ::GTLS_REVOCATION_RECHECK_DEFAULT (an hour). At most
   * ::GTLS_TICKET_LIFETIME_MAX (::GTLS_ERR_INVALID above it); a server's is
   * also held to its own ticket lifetime (::ticket_lifetime): a longer
   * interval is clamped to it, which changes nothing, since no ticket
   * outlives its lifetime. The configuration fingerprint covers the value
   * configured, not the clamp, so a changed ticket lifetime passes no
   * identity ticket over.
   */
  uint32_t revocation_recheck;
  /** @} */
  /**
   * OCSP responses this end staples for its own certificates (status.h).
   * Borrowed, and may be NULL (the default: nothing is stapled); it must
   * outlive the context, and may be shared by contexts and threads. A
   * server staples from it for the identity it presents, when the client
   * asks (both versions); a client staples from it for the identity it
   * answers a TLS 1.3 CertificateRequest with, when the request asks. Each
   * response is sent only while fresh. ::gtls_conn_staple_report says what
   * was sent.
   */
  GTLS_StatusStore * status_store;
  /** @name Reserved for later pieces; must be zero or NULL today.
   * @{ */
  const void * psk;               ///< A pre-shared key.
  size_t psk_len;                 ///< Length of @p psk.
  const void * psk_identity;      ///< Its identity.
  size_t psk_identity_len;        ///< Length of @p psk_identity.
  /** @} */
} GTLS_ContextConfig;

/** @brief An immutable configuration shared by connections. */
typedef struct GTLS_Context GTLS_Context;

/**
 * @brief Fill in the default configuration.
 *
 * @param config Structure to populate. NULL is ignored.
 */
GTLS_API void gtls_context_config_default(GTLS_ContextConfig * config);

/**
 * @brief Make a context.
 *
 * @param allocator NULL for cutil's default. Kept; it must outlive the context.
 * @param config Not NULL. Copied, except the trust store, the revocation
 *   store, the local responders and the status store, which are borrowed.
 * @param out Receives the context. Not NULL; written only on success.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID for a client with no trust store, a
 *   server with no identity (or with both forms of one), an identity whose key
 *   does not match its leaf or whose names are empty or oversized, a server with a max_client_hello above 65536, an empty
 *   or oversized name, an unknown suite or group, a count with a NULL
 *   list, a ticket key list that is too long, repeats a name or has a window
 *   that ends before it begins, a ticket count above ::GTLS_Limits::max_tickets,
 *   a lifetime or a window above its maximum, ticket fields on a client,
 *   a replay callback on a client,
 *   a TLS 1.2 suite list that is too long, repeats a suite or names another,
 *   or is given to a context without TLS 1.2, a TLS 1.2-only context whose
 *   suites and signature schemes cannot pair (on a server, for the key of
 *   any of its identities), a signature list that names an unknown scheme or
 *   one ::GTLS_ContextConfig::sig_algs describes as needing a TLS 1.2-only
 *   context in another, a client signature list with no scheme usable for a handshake
 *   signature under the versions enabled, or TLS 1.2 with
 *   ::GTLS_ContextConfig::omit_end_of_early_data; for client authentication,
 *   a server with a ::GTLS_ContextConfig::client_auth mode (or
 *   ::GTLS_ContextConfig::post_handshake_auth) and no trust store, a server
 *   that enables TLS 1.2 with a ::GTLS_ContextConfig::client_auth mode and a
 *   signature list of ML-DSA and SLH-DSA schemes alone, a server
 *   with neither that sets the trust store, signature list
 *   for certificates, hints, required policies, policy callback or any
 *   revocation setting (a mode or scope other than the default, a policy,
 *   a revocation store or local responders), a client
 *   with a mode, hints, more than ::GTLS_CLIENT_IDENTITIES_MAX identities, an
 *   identity with names or a default index, or a selection callback and no
 *   identity; a client with ::GTLS_ContextConfig::strict_server_name or
 *   ::GTLS_ContextConfig::require_server_name set, a server with both and
 *   no identity that has a name, or an identity name that ends in a dot or
 *   is an IP literal; a hint that is not a DER Name, or a required policy that is
 *   not a well-formed OID or is one too many;
 *   ::GTLS_ContextConfig::post_handshake_auth without TLS 1.3 or with
 *   ::GTLS_ContextConfig::omit_end_of_early_data; an unknown revocation
 *   mode or scope, a revocation policy that sets ::GCERT_RevocationPolicy::soft_fail
 *   or a negative skew or age, or a responder list that is NULL with a
 *   count, longer than ::GTLS_REVOCATION_RESPONDERS_MAX or holds a NULL
 *   responder, or a ::GTLS_ContextConfig::revocation_recheck above
 *   ::GTLS_TICKET_LIFETIME_MAX;
 *   ::GTLS_ERR_UNSUPPORTED for a reserved field, or an identity whose key is
 *   SLH-DSA;
 *   ::GTLS_ERR_LIMIT for a hints list
 *   past 65535 bytes, or a CertificateRequest that does not fit
 *   ::GTLS_Limits::max_output_bytes beside the largest Certificate, an ALPN list that does not fit in the
 *   extension, a chain too large to send within ::GTLS_Limits::max_output_bytes,
 *   or a ticket key list with ::GTLS_Limits::max_ticket_bytes too small for
 *   the largest ticket this library seals, a ticket count above
 *   ::GTLS_TICKET_COUNT_MAX, a server with
 *   ::GTLS_ContextConfig::max_early_data and no replay callback or the
 *   callback without it, or a ::GTLS_ContextConfig::max_early_data above
 *   ::GTLS_Limits::max_early_data_bytes;
 *   ::GTLS_ERR_OOM.
 */
GTLS_API GTLS_Result gtls_context_new(const GTLS_Allocator * allocator,
    const GTLS_ContextConfig * config, GTLS_Context ** out);

/** @brief Free a context. NULL is allowed. No connection may still use it. */
GTLS_API void gtls_context_free(GTLS_Context * context);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_CONTEXT_H */
