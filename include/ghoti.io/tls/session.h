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
 * @file session.h
 *
 * Session tickets and resumption (RFC 8446 sections 2.2, 4.2.11 and 4.6.1).
 *
 * **Stateless.** A server keeps nothing per session. It seals what it needs
 * to resume one into the ticket under a key *the caller supplies*, and opens
 * the ticket when it comes back: the PSK, the suite, the ages, the ALPN
 * protocol and the server name of the original session, its early data
 * allowance, and, when the client was authenticated, the client's identity
 * and what the revocation check of it found (below).
 * The library never generates, stores or persists a ticket key: a
 * ::GTLS_TicketKey is a name, 32 bytes of key and a window of Unix seconds,
 * and a context is given a list of them
 * (::GTLS_ContextConfig::ticket_keys). The newest key that is valid at the
 * time seals; every key that has not expired opens, which is what rotation is.
 * The caller is the one who decides how the keys are shared between the
 * processes that serve one name, and for how long.
 *
 * **A client keeps nothing either.** After the handshake a connection holds the
 * tickets the server sent as sessions (::gtls_conn_session, one per ticket),
 * each an opaque object the caller may serialise, store, and hand to a new
 * connection with ::gtls_conn_set_session before ::gtls_conn_start. A session
 * holds the PSK the ticket stands for: **it is a secret.** Serialising it
 * yields the secret in the clear, protected from corruption by a digest and
 * from nothing else; the caller keeps the blob as it would a private key.
 * ::gtls_session_free wipes.
 *
 * A session is for the host name and the hash of the cipher suite it was
 * issued for, and a connection refuses it for any other. It also carries
 * what the handshake learned of the server's path: the earliest notAfter on
 * it, and, under a revocation check (::GTLS_ContextConfig::revocation_mode),
 * when the check is due again and the identifier of each certificate but the
 * anchor (below). **It is bound to nothing else.** In particular it is not
 * bound to the trust store (::GTLS_ContextConfig::trust) or the
 * ::GTLS_ContextConfig::peer_policy that accepted the server of the
 * connection it came from: a resumed connection receives no certificate and
 * runs neither the chain check nor that callback, so a session
 * carried to a connection with a different (or looser) trust configuration
 * resumes on the authority of the first. A caller must not share sessions,
 * or their serialised blobs, across contexts whose trust differs, and should
 * key its session store by host and by the trust configuration alike.
 *
 * **Rotate ticket keys long before they wear out.** A ticket's AES-256-GCM
 * nonce is drawn at random (96 bits), so the chance that two tickets under one
 * key repeat a nonce grows with the square of the number issued; NIST SP
 * 800-38D bounds random-nonce GCM at 2^32 invocations per key. The
 * recommended maximum is far inside that: replace the sealing key (a new
 * ::GTLS_TicketKey with a later ::GTLS_TicketKey::not_before) before it has
 * sealed 2^28 tickets, and in practice daily, keeping the old key in the list
 * until the tickets it sealed have run out. A server that issues
 * ::GTLS_ContextConfig::ticket_count tickets per connection reaches the figure
 * that many times sooner.
 *
 * A server that does not accept a ticket (expired, or older than the server's
 * current ::GTLS_ContextConfig::ticket_lifetime, a key it no longer has, another name, another
 * suite, an ALPN protocol the client no longer offers, an age outside its
 * window, or a server whose ::GTLS_ContextConfig::ticket_count is 0) is not an error: the handshake continues as a full one, and
 * ::gtls_conn_resumed says which happened. A ticket whose *binder* is wrong is
 * an error, and fatal (RFC 8446 section 4.2.11.2): whoever sent it did not know
 * the PSK.
 *
 * **Revocation across resumption.** A resumed handshake has no chain to
 * check, so what the full handshake's check found is sealed for it: by a
 * client into its session, by a server into a ticket that carries its
 * client's identity (context.h). That is the bound (the earliest time the
 * evidence that found a certificate good stops being fresh, which for
 * evidence with no nextUpdate is its thisUpdate plus the policy's max_age,
 * and no later than the check's time plus
 * ::GTLS_ContextConfig::revocation_recheck when a certificate was left
 * unchecked) and each certificate's GCERT_RevocationId, with a
 * fingerprint of the revocation configuration. The check's time is the
 * handshake's, the resume's after a fetch (conn.h), and a post-handshake
 * authentication's own.
 * Past the bound, with an identifier the context's
 * ::GTLS_ContextConfig::revocation_store now holds evidence of revocation
 * for (::gcert_revstore_may_be_revoked: a hit is not a verdict, only a
 * reason to check), or under another revocation configuration, the session
 * is passed over without an error and the handshake is a full one, which
 * checks the path anew: a client does not offer it (::gtls_conn_set_session
 * returns ::GTLS_OK and offers nothing), a server does not accept it. A
 * client also offers no session past the earliest notAfter of the server's
 * path, with a revocation check or without. A context with no revocation
 * setting seals the bound and the identifiers only when its check decided
 * a certificate from a staple, and holds such a session to them as any
 * other; when it decided nothing it seals none of this but the notAfter.
 * Sessions serialized before this layout (version 3 and older) are
 * refused by ::gtls_session_parse, whatever the context.
 *
 * Early data (0-RTT) rides on a ticket whose state carries an allowance:
 * ::GTLS_ContextConfig::max_early_data, and for a server the replay decision
 * that goes with it (::GTLS_AntiReplayFn), set it; ::GTLS_SessionInfo::max_early_data
 * says what a session permits. See record.h for the calls.
 *
 * **TLS 1.2** (RFC 5077, RFC 5246 section 7.3). A TLS 1.2 session holds the
 * master secret of the connection it came from (always an extended one, RFC
 * 7627), its suite, server name and ALPN protocol, and either the ticket the
 * server sent or, from a server that sent none, the session id it issued.
 * Only TLS 1.2 can resume it: a hello that also offers TLS 1.3 carries it
 * beside 1.3, with no PSK, and a server that chooses 1.3 does not resume it.
 * A server of this library issues one ticket
 * in each full TLS 1.2 handshake whose client asks for one, sealing that
 * state under the same keyring, and keeps no session ids (its session id is
 * empty). It takes the ticket back while it opens as a TLS 1.2 state (a TLS
 * 1.3 ticket never resumes TLS 1.2, nor the reverse) whose session had an
 * extended master secret, is younger than its own
 * lifetime and than ::GTLS_ContextConfig::ticket_lifetime, names a suite the
 * client offers and the server enables, was issued for the same server name,
 * and has the ALPN protocol the new hello selects; otherwise the handshake is
 * a full one. A resumed TLS 1.2 handshake makes no new key exchange: **its
 * forward secrecy is the ticket key's**, since whoever holds the key that
 * sealed a ticket can open it and read every connection resumed from it. So
 * rotate the keys regularly, as RFC 9325 section 3.4 requires (its example is
 * once a week), and destroy a key once the tickets it sealed have run out:
 * the window of the oldest key in the list is the bound on how old a
 * resumable session is.
 */

#ifndef GHOTI_IO_GTLS_SESSION_H
#define GHOTI_IO_GTLS_SESSION_H

#include <ghoti.io/tls/allocator.h>
#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/macros.h>
#include <ghoti.io/tls/schedule.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes in a ticket key's name, which is sent in the clear at the front of every ticket. */
#define GTLS_TICKET_KEY_NAME_LEN 16u

/** Bytes in a ticket key (AES-256-GCM). */
#define GTLS_TICKET_KEY_LEN 32u

/** Most ticket keys a context holds. */
#define GTLS_TICKET_KEYS_MAX 8u

/**
 * Most tickets one connection may be sent (::GTLS_ContextConfig::ticket_count).
 * Each stands for a PSK derived from a one-byte ticket nonce, so a 256th would
 * repeat the first's.
 */
#define GTLS_TICKET_COUNT_MAX 255u

/** RFC 8446 section 4.6.1: no ticket may live longer than seven days. */
#define GTLS_TICKET_LIFETIME_MAX 604800u

/** Default lifetime of a ticket this server issues, in seconds: six hours. */
#define GTLS_TICKET_LIFETIME_DEFAULT 21600u

/** Default window, in seconds, for how far the age a client reports may differ from the one the server computes. */
#define GTLS_TICKET_AGE_WINDOW_DEFAULT 10u

/** The most a ticket window may be configured to, in seconds. */
#define GTLS_TICKET_AGE_WINDOW_MAX 86400u

/**
 * How long a client keeps a TLS 1.2 session that came with no lifetime, in
 * seconds: one resumed by session id, or a ticket whose lifetime hint was 0
 * ("unspecified", RFC 5077 section 3.3). 24 hours, the upper bound RFC 5246
 * appendix F.1.4 suggests for a session id.
 */
#define GTLS_SESSION12_ID_LIFETIME 86400u

/**
 * @brief One key a server seals and opens tickets under.
 *
 * Supplied by the caller and copied into the context, which wipes its copy
 * when it is freed. Names must differ within a context. The key seals while
 * @p not_before <= now < @p not_after and opens while now < @p not_after.
 */
typedef struct GTLS_TicketKey {
  unsigned char name[GTLS_TICKET_KEY_NAME_LEN]; ///< Sent in the clear; says which key opens the ticket.
  unsigned char key[GTLS_TICKET_KEY_LEN];       ///< The AES-256-GCM key. Secret.
  int64_t not_before;                           ///< Unix second from which this key seals.
  int64_t not_after;                            ///< Unix second from which this key neither seals nor opens.
} GTLS_TicketKey;

/** @brief A ticket and the PSK it stands for, as a client holds them. Opaque. */
typedef struct GTLS_Session GTLS_Session;

/** @brief What a caller may ask of a session without opening it. */
typedef struct GTLS_SessionInfo {
  uint16_t version;               ///< The protocol version it resumes: 0x0304 or 0x0303. Only that version resumes it, though a client that offers both versions carries a 0x0303 session in its hello beside 1.3.
  uint16_t suite;                 ///< The suite of the session it came from, as its IANA code point: one of ::GTLS_Suite for 0x0304, of ::GTLS_Tls12Suite for 0x0303.
  const unsigned char * host;     ///< The host name it is for, into the session.
  size_t host_len;                ///< Its length.
  const unsigned char * alpn;     ///< The ALPN protocol of the original session, or NULL.
  size_t alpn_len;                ///< Its length; 0 when there was none.
  int64_t received;               ///< The Unix second the ticket (or, for a TLS 1.2 session id, the handshake) arrived.
  uint32_t lifetime;              ///< Seconds it is good for: what the server said, at most seven days; for a TLS 1.2 session without a lifetime (a session id, or a ticket whose hint was 0), ::GTLS_SESSION12_ID_LIFETIME.
  int64_t expires;                ///< ::received plus ::lifetime, saturating at INT64_MAX (a parsed session never needs it to).
  uint32_t max_early_data;        ///< What the server would accept as early data, in bytes; 0 if the ticket permits none, and always 0 for TLS 1.2. A client sends it with ::gtls_conn_write_early.
  int client_authenticated;       ///< 1 when the handshake the session came from authenticated this client (::GTLS_CLIENT_AUTH_AUTHENTICATED): resuming it presents the same identity again, so it is offered only from a context that holds an identity with the same certificate (::gtls_conn_set_session), and a resumed connection reports that identity.
  int64_t server_not_after;       ///< The earliest notAfter on the server's validated path: ::gtls_conn_set_session offers it at that second and not after. INT64_MAX when it is not known (a session made without a validated path).
  int revocation_sealed;          ///< 1 when the session carries what a revocation check found (a bound and the path's identifiers): a configured check, or one that decided anything from a staple. 0 otherwise.
  int64_t revocation_bound;       ///< With ::revocation_sealed, the last second ::gtls_conn_set_session offers it without a full handshake (the earliest of ::server_not_after and this ends it); INT64_MAX otherwise.
} GTLS_SessionInfo;

/** @brief Wipe and free a session. NULL is allowed. */
GTLS_API void gtls_session_free(GTLS_Session * session);

/**
 * @brief What the session is for and until when.
 *
 * @param info Receives the description; pointers in it live as long as the
 *   session. Not NULL.
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_session_info(const GTLS_Session * session,
    GTLS_SessionInfo * info);

/**
 * @brief Write the session as bytes a later process can hand to ::gtls_session_parse.
 *
 * Version 4: a version byte, the fields (the protocol version among them),
 * the secret (a TLS 1.3 session's PSK, a TLS 1.2 session's master secret), a
 * TLS 1.2 session's id, the ticket, whether the session authenticated the
 * client and the SHA-256 of the certificate it sent, the earliest notAfter
 * of the server's path, the revocation configuration's fingerprint, the
 * revocation bound and identifiers (none without a check), and a SHA-256 digest of all of it that
 * catches damage (it is not a MAC: whoever can write the blob can write the
 * digest, and whoever can read it has the secret). The caller protects the
 * blob.
 *
 * @param out Receives the bytes; NULL to ask only for the length.
 * @param cap Room in @p out.
 * @param len Receives the length, also when @p cap is too small. Not NULL.
 * @return ::GTLS_OK; ::GTLS_ERR_LIMIT when @p cap is too small (nothing
 *   written); ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_session_serialize(const GTLS_Session * session,
    void * out, size_t cap, size_t * len);

/**
 * @brief Read a session ::gtls_session_serialize wrote.
 *
 * Every length is checked against the data and against @p limits (a ticket
 * above ::GTLS_Limits::max_ticket_bytes is ::GTLS_ERR_LIMIT) before anything
 * is allocated, and the digest is checked before the result is returned, so a
 * blob with any byte changed, cut short or extended is refused.
 *
 * @param allocator NULL for the default; used for the session.
 * @param limits NULL for the defaults.
 * @param out Receives the session. Not NULL; written only on success.
 * @return ::GTLS_OK; ::GTLS_ERR_CORRUPT (truncated, extended, a length that
 *   does not fit, a digest that differs, a suite not of the protocol version,
 *   a secret of the wrong size for the suite, a TLS 1.2 session with both a
 *   ticket and a session id or neither, a received time so late that adding
 *   the lifetime would overflow, a client-authentication flag other than 0
 *   or 1, or a certificate digest without it, a revocation flag other than 0
 *   or 1, a bound or an identifier without it, none or more than a path has
 *   with it, or an identifier whose serial is not 1 to 20 octets);
 *   ::GTLS_ERR_UNSUPPORTED (a blob version
 *   this library does not read, checked before the length: version 1, the
 *   layout before TLS 1.2 sessions; version 2, the layout before a session
 *   recorded its client's identity; version 3, the layout before it recorded
 *   the server's path; or one it never wrote); ::GTLS_ERR_LIMIT;
 *   ::GTLS_ERR_INVALID (@p data or @p out NULL); ::GTLS_ERR_OOM.
 */
GTLS_API GTLS_Result gtls_session_parse(const GTLS_Allocator * allocator,
    const GTLS_Limits * limits, const void * data, size_t len,
    GTLS_Session ** out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_SESSION_H */
