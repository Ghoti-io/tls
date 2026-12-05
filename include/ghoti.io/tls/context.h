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
 * The configuration already has room for what later pieces add: a
 * pre-shared key, and a client certificate. Those are refused with
 * ::GTLS_ERR_UNSUPPORTED while they are not built, rather than ignored, so a
 * caller who sets one finds out.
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

/** @brief Which end of the connection this endpoint is. */
typedef enum GTLS_Role {
  GTLS_ROLE_CLIENT = 1, ///< Dials; authenticates the server.
  GTLS_ROLE_SERVER = 2  ///< Accepts; presents an identity. Client authentication is not built.
} GTLS_Role;

/** @name Protocol versions, as a mask
 * Both are built for both roles. */
/** @{ */
#define GTLS_VERSION_TLS13 0x01u
#define GTLS_VERSION_TLS12 0x02u
/** @} */

/** @brief A key-exchange group, by its IANA NamedGroup code point. */
typedef enum GTLS_Group {
  GTLS_GROUP_NONE = 0,         ///< Not selected.
  GTLS_GROUP_SECP256R1 = 0x0017, ///< P-256.
  GTLS_GROUP_SECP384R1 = 0x0018, ///< P-384.
  GTLS_GROUP_X25519 = 0x001d   ///< X25519.
} GTLS_Group;

/**
 * @brief One certificate chain a server presents, and what it is for.
 *
 * The chain is copied. The key is not: it is borrowed and must outlive the
 * context. The leaf must match the key (::gcert_key_matches), and the
 * name check is the client's.
 */
typedef struct GTLS_Identity {
  const void * const * chain;     ///< The chain in DER, leaf first. Not NULL.
  const size_t * chain_lens;      ///< Length of each entry of @p chain.
  size_t chain_count;             ///< Length of @p chain: 1 to 32.
  const GCERT_Key * key;          ///< The private key for the leaf. Not NULL.
  const char * const * names;     ///< The server names this identity is chosen for, NUL-terminated, 1 to 255 bytes each. A leading "*." stands for one label. NULL with a count of 0: chosen only as the default.
  size_t name_count;              ///< Length of @p names.
} GTLS_Identity;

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
 * @param ticket_id SHA-256 of the identity the client offered: stable for a
 *   ticket, and the same each time it is presented. Use it as the key of the
 *   store; it is not secret.
 * @param issued The Unix second the ticket was sealed.
 * @param age_ms The age the client reports for the ticket, in milliseconds.
 * @return 1 to accept the early data. 0 rejects it, and so does any other
 *   value: the handshake continues without early data and the client resends.
 *   The callback must not block for long and must not call back into the
 *   connection.
 */
typedef int (*GTLS_AntiReplayFn)(void * user, const unsigned char ticket_id[32],
    int64_t issued, uint32_t age_ms);

/**
 * @brief What a context is made from. Fill it with ::gtls_context_config_default.
 *
 * A NULL list with a count of 0 means the default list.
 */
typedef struct GTLS_ContextConfig {
  GTLS_Role role;                 ///< ::GTLS_ROLE_CLIENT, the default.
  unsigned versions;              ///< Mask of ::GTLS_VERSION_TLS13 and ::GTLS_VERSION_TLS12, for either role; default TLS 1.3 only.
  /**
   * The anchors the server's chain must end at. Borrowed, and it must
   * outlive the context. Required for a client: there is no mode that
   * skips the chain check. Optional for a server, which has no client
   * certificate to check yet.
   */
  const GCERT_TrustStore * trust;
  const char * const * alpn;      ///< Protocol names, in preference order; NUL-terminated, 1 to 255 bytes each. A client offers them; a server picks the first that the client offered.
  size_t alpn_count;              ///< Length of @p alpn. Default 0: none offered, or none selected.
  const GTLS_Suite * suites;      ///< The TLS 1.3 suites, in preference order (a server's order wins). Default: AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM. A context without TLS 1.3 refuses a list (::GTLS_ERR_INVALID) rather than ignoring it; TLS 1.2's are ::tls12_suites.
  size_t suite_count;             ///< Length of @p suites.
  const GTLS_Group * groups;      ///< Groups, in preference order. Default: X25519, P-256, P-384. Under TLS 1.2 the same list is `supported_groups` (a client) or the curves a server picks its ServerKeyExchange's from, and an ECDSA key's curve must be among the client's.
  size_t group_count;             ///< Length of @p groups.
  /**
   * Signature schemes to offer (a client) or to sign with, in preference
   * order (a server). Default: the RSA-PSS, ECDSA and Ed25519 ones, then RSA
   * PKCS#1, which TLS 1.3 allows for certificate signatures only and TLS 1.2
   * also in a ServerKeyExchange. At most 16, no repeats, and only the codes
   * of ::GCERT_SigScheme: never MD5, SHA-1 or SHA-224 (RFC 9155).
   * ::GCERT_SIG_ECDSA_SHA512 is accepted only in a TLS 1.2-only context:
   * one ClientHello carries the list for both versions, and TLS 1.3 reads
   * that code as ECDSA with a P-521 key, which is not built. A client needs at least
   * one scheme a server could sign its handshake with under a version it
   * enables: under TLS 1.3 that excludes PKCS#1, under TLS 1.2 it does not.
   */
  const GCERT_SigScheme * sig_algs;
  size_t sig_alg_count;           ///< Length of @p sig_algs.
  /**
   * A client's `signature_algorithms_cert` (RFC 8446 section 4.2.3), sent
   * under either version, and the schemes every signature on the server's
   * validated path below the anchor must then be made with (a path whose
   * signature is not among them is ::GTLS_ERR_CERT_INVALID,
   * `unsupported_certificate`). The signatures are read as the negotiated
   * version reads the code points: under TLS 1.3 an ECDSA code names the
   * issuer's curve as well as the hash, under TLS 1.2 the hash only. NULL
   * with a count of 0, the default: not sent, and the chain check is
   * `certificate`'s alone (`signature_algorithms` then speaks for
   * certificates too, which is why it carries PKCS#1). The same codes as
   * @p sig_algs are accepted, at most 16, no repeats. A server context
   * refuses it (::GTLS_ERR_UNSUPPORTED): on a server it would name what a
   * client certificate may be signed with, and client authentication is not
   * built.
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
   * A server's identities. Either this list, or the single chain below, and
   * not both. A server needs at least one. The client's server_name picks
   * among them, an exact name before a wildcard; among identities that tie,
   * one whose chain the client listed the signatures of
   * (signature_algorithms_cert, else signature_algorithms) is preferred, then
   * the first listed that can serve the handshake; failing all, the default.
   */
  const GTLS_Identity * identities;
  size_t identity_count;          ///< Length of @p identities.
  size_t default_identity;        ///< Index of the identity chosen when the client's name matches none, or sends none. Default 0.
  /**
   * A single identity, as a shorthand for a server with one: the chain, its
   * key, and no names. For a client these are client authentication, which is
   * not built, and are refused.
   */
  const void * const * chain;     ///< A certificate chain to present, DER.
  const size_t * chain_lens;      ///< Length of each entry of @p chain.
  size_t chain_count;             ///< Length of @p chain.
  const GCERT_Key * key;          ///< The private key for @p chain.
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
 * @param config Not NULL. Copied, except the trust store, which is borrowed.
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
 *   ::GTLS_ContextConfig::omit_end_of_early_data;
 *   ::GTLS_ERR_UNSUPPORTED for a reserved field, or
 *   ::GTLS_ContextConfig::sig_algs_cert on a server; ::GTLS_ERR_LIMIT for an ALPN list that does not fit in the
 *   extension, a chain too large to send within ::GTLS_Limits::max_output_bytes,
 *   or a ticket key list with ::GTLS_Limits::max_ticket_bytes too small for
 *   the largest ticket this library seals, a ticket count above
 *   ::GTLS_TICKET_COUNT_MAX (the ticket nonce is one byte), a server with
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
