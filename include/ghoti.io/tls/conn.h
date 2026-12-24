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
 * @file conn.h
 *
 * One TLS connection, as a state machine over buffers.
 *
 * **This file is the message interface: handshake messages in, handshake
 * messages out, never records.** The caller owns the socket, the timers and
 * the record layer (or QUIC's CRYPTO frames). Bytes of handshake messages go
 * in with ::gtls_conn_feed, tagged with the epoch they arrived at; bytes to
 * send come out of ::gtls_conn_pending_output, tagged with the epoch they
 * must be protected at; and ::gtls_conn_secret hands out the traffic secrets
 * by epoch. That is the whole interface RFC 9001 section 4 asks of a TLS
 * stack. A caller that carries a byte stream (TLS over TCP) uses record.h
 * instead: the same connection, driven through the other interface, and the
 * first call decides which.
 *
 * A message may arrive in any number of pieces, down to one byte at a time,
 * but it may not span a change of epoch (RFC 8446 section 5.1 says the same
 * of a key change), and nothing may follow ServerHello (or, for a server, a
 * ClientHello) within its epoch. Both are protocol errors.
 *
 * Either role. A client (::gtls_conn_new) authenticates the server; the
 * chain and the name are checked by `certificate` and there is no mode that
 * skips either. A server (::gtls_conn_new_server) presents one of its
 * context's identities, chosen by the client's server_name, selects ALPN,
 * and answers a ClientHello that needs it with a HelloRetryRequest. Under TLS
 * 1.3 a server may ask for the client's certificate (context.h, "Client
 * authentication"), and a client answers with one of its identities or with
 * none; the flow is the same over this interface as over record.h, which is
 * what QUIC needs. A refusal is a specific ::GTLS_Result, an alert for the
 * caller to send, and a connection whose secrets have been wiped.
 *
 * A connection whose context enables TLS 1.2 is not driven through this
 * interface: ::gtls_conn_feed, ::gtls_conn_pending_output,
 * ::gtls_conn_consume_output and ::gtls_conn_secret answer
 * ::GTLS_ERR_INVALID for it, and it uses record.h (see context.h).
 *
 * **A TLS 1.2 connection** (a client whose server chose 1.2, or a server
 * that chose it, which ::gtls_conn_version reports as 0x0303) differs from
 * a TLS 1.3 one in what
 * follows the handshake. There is no KeyUpdate (::gtls_conn_key_update is
 * ::GTLS_ERR_INVALID), so a write key cannot be replaced: when the next
 * record would reach ::GTLS_Limits::max_records_per_key, ::gtls_conn_write
 * sends `close_notify` under the last record number the key may use and
 * returns ::GTLS_ERR_LIMIT, and the caller makes a new connection. A
 * HelloRequest from the server is answered with a warning
 * `no_renegotiation` and the connection carries on, up to
 * ::GTLS_Limits::max_renegotiations, which also caps, separately, the ones
 * ignored during the handshake; a server answers a ClientHello after the
 * handshake the same way, under the same cap. Nothing renegotiates, and a server sends
 * no session ticket after a TLS 1.2 handshake: its one ticket, when the
 * client asked for one, goes in the handshake (RFC 5077 section 3.3), and a
 * resumption sends none. TLS 1.2 gives
 * alert levels a meaning: a warning whose type may be a warning
 * (`user_canceled`, `unrecognized_name`, the certificate complaints) is
 * ignored, up to ::GTLS_Limits::max_warning_alerts. An always-fatal type
 * sent as a warning, a warning `no_renegotiation` (this library never asks,
 * in either role), and every fatal alert end the connection.
 *
 * Where a function below behaves differently under TLS 1.2, its comment says
 * so under "TLS 1.2".
 */

#ifndef GHOTI_IO_GTLS_CONN_H
#define GHOTI_IO_GTLS_CONN_H

#include <ghoti.io/tls/context.h>
#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/macros.h>
#include <ghoti.io/tls/schedule.h>
#include <ghoti.io/tls/session.h>
#include <ghoti.io/tls/status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The keys a piece of handshake is protected with (RFC 9001 section 4). */
typedef enum GTLS_Epoch {
  GTLS_EPOCH_INITIAL = 0,     ///< No keys: ClientHello and ServerHello.
  GTLS_EPOCH_EARLY = 1,       ///< Early data keys: the client's, so a client's write and a server's read only. EndOfEarlyData is queued and fed at this epoch (not under ::GTLS_ContextConfig::omit_end_of_early_data).
  GTLS_EPOCH_HANDSHAKE = 2,   ///< Handshake traffic keys.
  GTLS_EPOCH_APPLICATION = 3, ///< Application traffic keys.
  GTLS_EPOCH_COUNT = 4
} GTLS_Epoch;

/** @brief Which key a secret is, from this endpoint's point of view. */
typedef enum GTLS_Direction {
  GTLS_DIR_WRITE = 0, ///< Protects what this endpoint sends.
  GTLS_DIR_READ = 1   ///< Protects what this endpoint receives.
} GTLS_Direction;

/** @brief One handshake in progress. Holds secrets; free it with ::gtls_conn_free. */
typedef struct GTLS_Conn GTLS_Conn;

/**
 * @brief Make a connection for dialing @p host.
 *
 * @p host is what the caller meant to reach. It is the server_name sent
 * (unless it is an IP literal, which is never sent) and the name the
 * certificate must carry (see ::gcert_x509_verify_host). A literal in
 * brackets is not one: the caller removes them.
 *
 * @param context Outlives the connection. Not NULL.
 * @param host The name or address, not NUL-terminated. Not NULL; 1 to 255
 *   bytes of ASCII with no NUL and no trailing dot (an A-label: this library
 *   has no IDNA). Anything else is ::GTLS_ERR_INVALID.
 * @param host_len Its length in bytes.
 * @param out Receives the connection. Not NULL; written only on success.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID, ::GTLS_ERR_UNSUPPORTED, or
 *   ::GTLS_ERR_OOM.
 */
GTLS_API GTLS_Result gtls_conn_new(const GTLS_Context * context,
    const char * host, size_t host_len, GTLS_Conn ** out);

/**
 * @brief Make a connection for accepting.
 *
 * @param context A server context (::GTLS_ROLE_SERVER). Outlives the
 *   connection. Not NULL.
 * @param out Receives the connection. Not NULL; written only on success.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID (not a server context), or
 *   ::GTLS_ERR_OOM.
 */
GTLS_API GTLS_Result gtls_conn_new_server(const GTLS_Context * context,
    GTLS_Conn ** out);

/** @brief Wipe and free a connection. NULL is allowed. */
GTLS_API void gtls_conn_free(GTLS_Conn * conn);

/**
 * @brief Begin the handshake.
 *
 * A client builds the ClientHello and queues it at ::GTLS_EPOCH_INITIAL,
 * drawing the random and the ephemeral keys from the kernel generator (for a
 * hybrid group, an ML-KEM-768 key pair as well). A
 * server has nothing to send first: it arms the connection to accept a
 * ClientHello, and does no drawing.
 *
 * TLS 1.2: the same call starts a connection driven through record.h, whose
 * hello comes out of ::gtls_conn_stream_output as a record. A client with TLS 1.2
 * alone draws no key here: its hello carries no key share, and its ephemeral
 * key is drawn when the ServerKeyExchange names the curve.
 *
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID if already started;
 *   ::GTLS_ERR_FAILED if the connection has already failed;
 *   ::GTLS_ERR_IO if the generator failed; ::GTLS_ERR_OOM. After a failure
 *   the connection is failed.
 */
GTLS_API GTLS_Result gtls_conn_start(GTLS_Conn * conn);

/**
 * @brief Give the connection bytes the peer sent.
 *
 * Complete messages are processed as they become complete. Output they
 * cause is queued; ::gtls_conn_pending_output has it.
 *
 * @param epoch The keys the bytes were protected with.
 * @param data The bytes; NULL only when @p len is 0.
 * @param unix_time Seconds since 1970-01-01 UTC, used to check the
 *   certificates. The library has no clock.
 * @return ::GTLS_OK when everything given was accepted (including when the
 *   last message is still incomplete); otherwise the reason the handshake
 *   failed, and the connection is failed and its secrets have been wiped.
 *   After that ::gtls_conn_start, ::gtls_conn_feed, ::gtls_conn_secret,
 *   ::gtls_conn_alpn, ::gtls_conn_server_name_acknowledged and
 *   ::gtls_conn_peer_certificate return ::GTLS_ERR_FAILED; the accessors that
 *   report the failure, and ::gtls_conn_pending_output and
 *   ::gtls_conn_consume_output, keep working.
 *
 * TLS 1.2: ::GTLS_ERR_INVALID, without failing the connection, for any
 * connection whose context enables TLS 1.2, whichever version it would
 * settle on; it is fed through ::gtls_conn_stream_feed.
 */
GTLS_API GTLS_Result gtls_conn_feed(GTLS_Conn * conn, GTLS_Epoch epoch,
    const void * data, size_t len, int64_t unix_time);

/**
 * @brief The bytes waiting to be sent at @p epoch.
 *
 * The pointer is valid until the next call that changes the connection.
 * @p len is 0 when there is nothing. Handshake bytes only: the caller frames
 * them as records or CRYPTO frames.
 *
 * TLS 1.2: ::GTLS_ERR_INVALID for a connection whose context enables TLS 1.2;
 * its output is ::gtls_conn_stream_output's.
 *
 * @return ::GTLS_OK or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_conn_pending_output(const GTLS_Conn * conn,
    GTLS_Epoch epoch, const unsigned char ** data, size_t * len);

/**
 * @brief Drop the first @p n pending bytes at @p epoch, which were sent.
 *
 * A short write is therefore never a protocol event: consume what was
 * written and ask again.
 *
 * TLS 1.2: ::GTLS_ERR_INVALID for a connection whose context enables TLS 1.2
 * (::gtls_conn_stream_consume instead).
 *
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID when @p n exceeds what is pending.
 */
GTLS_API GTLS_Result gtls_conn_consume_output(GTLS_Conn * conn,
    GTLS_Epoch epoch, size_t n);

/**
 * @brief 1 when the handshake has completed and the application secrets exist.
 *
 * TLS 1.2: 1 once both Finished messages are done, the peer's verified and
 * this end's queued; there are no application secrets, only the record keys,
 * which the stream interface holds.
 */
GTLS_API int gtls_conn_is_connected(const GTLS_Conn * conn);

/** @brief 1 when the connection has failed and been wiped. */
GTLS_API int gtls_conn_is_failed(const GTLS_Conn * conn);

/** @brief Why it failed: the result that failed it, or ::GTLS_OK if it has not. */
GTLS_API GTLS_Result gtls_conn_failure(const GTLS_Conn * conn);

/**
 * @brief The alert the caller should send, or ::GTLS_ALERT_NONE.
 *
 * Set when the connection fails. The library does not frame it.
 */
GTLS_API unsigned gtls_conn_alert(const GTLS_Conn * conn);

/**
 * @brief A traffic secret.
 *
 * The handshake secrets exist once ServerHello has been accepted (a client)
 * or built (a server), and the application secrets once the server's Finished
 * has verified (a client) or been built (a server). Asking for one earlier is
 * ::GTLS_ERR_INVALID, and a failed connection answers ::GTLS_ERR_FAILED: no
 * secret outlives the failure that wiped it. They are the epoch's own secrets
 * and stay what they were after a key update: that is the stream interface's
 * to track.
 *
 * The early secret (RFC 8446 section 7.1, client_early_traffic_secret) exists
 * for a client that has offered early data, from the moment its ClientHello is
 * built until the server's answer rejects it (then it is wiped), and for a
 * server that has accepted early data. It is wiped when it has done its work:
 * as the client queues EndOfEarlyData, and as the server reads it; after that
 * it is ::GTLS_ERR_INVALID. It is the client's: only the client's
 * ::GTLS_DIR_WRITE and the server's ::GTLS_DIR_READ are it, and the other
 * direction is ::GTLS_ERR_INVALID. Under
 * ::GTLS_ContextConfig::omit_end_of_early_data (QUIC, RFC 9001 section 8.3)
 * nothing ends it by message, so it is wiped by the first ::gtls_conn_feed
 * after the call in which the handshake secrets were derived.
 *
 * TLS 1.2 has no traffic secrets to hand out: ::GTLS_ERR_INVALID for any
 * connection whose context enables it.
 *
 * @param epoch ::GTLS_EPOCH_EARLY, ::GTLS_EPOCH_HANDSHAKE or ::GTLS_EPOCH_APPLICATION.
 * @param out Receives one digest of the suite's hash; at least
 *   ::GTLS_HASH_MAX bytes unless @p cap is exact.
 * @param len Receives the digest length. Not NULL.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID,
 *   ::GTLS_ERR_LIMIT when @p cap is too small, or ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_secret(const GTLS_Conn * conn, GTLS_Epoch epoch,
    GTLS_Direction direction, void * out, size_t cap, size_t * len);

/**
 * @brief The negotiated protocol version: 0x0304 (TLS 1.3) or 0x0303
 * (TLS 1.2); or 0 before ServerHello (accepted by a client, being built by
 * a server), after a failure, and for NULL.
 */
GTLS_API uint16_t gtls_conn_version(const GTLS_Conn * conn);

/**
 * @brief The negotiated suite, as its IANA code point, or 0 before
 * ServerHello and for NULL.
 *
 * On a TLS 1.3 connection it is one of ::GTLS_Suite, and on a TLS 1.2 one
 * one of ::GTLS_Tls12Suite: ::gtls_conn_version says which to compare with.
 */
GTLS_API uint16_t gtls_conn_suite(const GTLS_Conn * conn);

/**
 * @brief The negotiated group, or ::GTLS_GROUP_NONE before ServerHello: the
 * group of the key shares under TLS 1.3, and the curve of the server's
 * ServerKeyExchange under TLS 1.2 (from that message on).
 */
GTLS_API GTLS_Group gtls_conn_group(const GTLS_Conn * conn);

/**
 * @brief The ALPN protocol the server chose.
 *
 * @param protocol Receives a pointer into the connection, valid until it is
 *   freed; NULL with @p len 0 when none was chosen or EncryptedExtensions has
 *   not arrived (TLS 1.2: the ServerHello, which carries the choice). On a
 *   resumed TLS 1.2 connection it is the protocol this ServerHello chose,
 *   which need not be the session's.
 * @param len Receives its length. Not NULL.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID, or ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_alpn(const GTLS_Conn * conn,
    const unsigned char ** protocol, size_t * len);

/**
 * @brief Whether the server acknowledged the server_name it was sent.
 *
 * @param out Receives 1 or 0 (0 until EncryptedExtensions has arrived; under
 *   TLS 1.2, the ServerHello, and always 0 on a resumed 1.2 connection, where
 *   an acknowledgement is refused).
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID, or ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_server_name_acknowledged(const GTLS_Conn * conn,
    int * out);

/**
 * @brief The host_name the client sent in server_name (server role).
 *
 * It is the name as the server takes it (::GTLS_ContextConfig::strict_server_name):
 * one trailing dot dropped, and none at all for an IP literal or an extension
 * that names no host.
 *
 * @param name Receives a pointer into the connection, valid until it is
 *   freed; NULL with @p len 0 when the client sent none, or no ClientHello
 *   has been read.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID (a client connection, or a NULL
 *   argument), or ::GTLS_ERR_FAILED on a failed connection, except one
 *   that failed with ::GTLS_ERR_SERVER_NAME: the name refused stays
 *   readable, to log.
 */
GTLS_API GTLS_Result gtls_conn_server_name(const GTLS_Conn * conn,
    const unsigned char ** name, size_t * len);

/**
 * @brief Which of the context's identities the server chose (server role).
 *
 * @param index Receives the index into the list the context was made from.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID before the ClientHello has been
 *   accepted, for a client connection, or a NULL argument; ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_identity(const GTLS_Conn * conn, size_t * index);

/**
 * @brief The leaf certificate of the identity this connection uses (server
 * role): the one ::gtls_conn_identity names, from the context the connection
 * was made from.
 *
 * It answers in the states ::gtls_conn_identity answers in, so a resumed
 * handshake, which sends no Certificate, has one too: that of the identity
 * chosen for it. A caller that holds several contexts, as one does while
 * replacing a certificate, reads here the certificate of this connection's,
 * which the identity's index alone does not say.
 *
 * @param der Receives a pointer to the DER encoding, borrowed from the
 *   connection's context and valid until the connection is freed.
 * @param len Receives its length in bytes.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID before the ClientHello has been
 *   accepted, for a client connection, or a NULL argument; ::GTLS_ERR_FAILED
 *   on a failed connection. Nothing is written unless it returns ::GTLS_OK.
 */
GTLS_API GTLS_Result gtls_conn_local_certificate(const GTLS_Conn * conn,
    const unsigned char ** der, size_t * len);

/**
 * @brief 1 when a HelloRetryRequest was answered, or sent.
 *
 * TLS 1.2: always 0, since a HelloRetryRequest means TLS 1.3 and a second
 * ClientHello never settles on 1.2.
 */
GTLS_API int gtls_conn_retried(const GTLS_Conn * conn);

/**
 * @brief How many requests to renegotiate this connection has refused
 * after its handshake: a client's HelloRequests, a server's ClientHellos.
 * Each was answered with a warning `no_renegotiation` (RFC 5746 section
 * 4.2, RFC 5246 section 7.2.2), or with nothing once this end had sent
 * `close_notify`, and the connection carried on. A HelloRequest a client
 * ignores during its handshake asks for nothing not already under way and
 * is not counted here (::GTLS_Limits::max_renegotiations caps those
 * separately).
 *
 * It is the count ::GTLS_Limits::max_renegotiations caps, so a caller can act
 * on an attempt the library tolerates: HTTP/2 over TLS 1.2 must treat a
 * renegotiation as a connection error of type PROTOCOL_ERROR (RFC 9113
 * section 9.2.1), which a server does at the first, by reading this after
 * each feed that took a record. The attempt is counted, and readable here,
 * when the feed that delivered its last byte returns, once however many
 * feeds its bytes came in. The one past the cap fails the connection
 * (::GTLS_ERR_LIMIT, `unexpected_message`) and is counted too, so a failed
 * connection still reports what it took, never more than the cap plus one;
 * feeding a failed connection counts nothing more. Not secret, so a failure
 * does not wipe it.
 *
 * Reading it after a feed sees every attempt that feed delivered, and
 * nothing tells where among the feed's records each came: application data
 * that followed an attempt in the same feed has already been decrypted and
 * buffered for ::gtls_conn_read by then. A caller that must act before
 * using anything sent after an attempt has to feed a record at a time.
 *
 * TLS 1.3 has no renegotiation and counts nothing (a HelloRequest or a
 * ClientHello after its handshake is `unexpected_message`), so this is 0 on
 * a TLS 1.3 connection, and for NULL.
 */
GTLS_API uint32_t gtls_conn_renegotiation_attempts(const GTLS_Conn * conn);

/**
 * @brief 1 when the connection's keys are bound to the handshake that made
 * them: a TLS 1.3 connection (RFC 8446 section 7.1 derives every secret from
 * the transcript), or a TLS 1.2 one whose master secret is the extended
 * master secret of RFC 7627.
 *
 * Here a TLS 1.2 handshake completes only with the extended master secret,
 * full or resumed (a hello without the extension is refused, and a session
 * resumes only if it had one), so this is 1 for every connected connection.
 * It is 0 before the handshake has completed and after a failure.
 */
GTLS_API int gtls_conn_extended_master_secret(const GTLS_Conn * conn);

/**
 * @brief The peer's end-entity certificate, once the handshake has completed:
 * the server's, on a client; on a server, the client's when it authenticated
 * (::GTLS_CLIENT_AUTH_AUTHENTICATED), and NULL with a length of 0 otherwise.
 *
 * Before that, though the chain may already have been accepted, it is NULL:
 * the certificate is trusted only after CertificateVerify and Finished (TLS
 * 1.2: the ServerKeyExchange's signature and the server's Finished). A
 * failed connection answers ::GTLS_ERR_FAILED.
 *
 * On a server that asked for a certificate after the handshake
 * (::gtls_conn_request_client_auth), the chain the client answers with is
 * reported the same way: only once its CertificateVerify, Finished, its
 * revocation check and the policy callback have passed; while the answer
 * is half-read, or its check waits for evidence the caller fetches, this
 * reports what it did before the request.
 *
 * A resumed connection had no Certificate. On a client its length is 0. On a
 * server that resumed a session whose client was authenticated, it is the
 * client's certificate the ticket carried (context.h, client authentication):
 * under TLS 1.3 from the moment the server accepted the ticket, before the
 * handshake completes, so that early data (::gtls_conn_read_early) can be
 * attributed to it; under TLS 1.2 once the handshake has completed.
 *
 * @param der Receives a pointer into the connection, valid until it is
 *   freed; NULL until the connection is connected.
 * @param len Receives its length. Not NULL.
 */
GTLS_API GTLS_Result gtls_conn_peer_certificate(const GTLS_Conn * conn,
    const unsigned char ** der, size_t * len);

/**
 * @brief The chain the peer sent and the path that validated it, once the
 * handshake has completed (see ::GTLS_PeerChain).
 *
 * The server's chain on a client; the client's on a server, when it sent
 * one; in either version. Before the handshake has completed, and when the
 * peer sent no chain (a server whose client declined, or a resumed
 * connection), @p out has a @p count of 0 (and @p resumed set on a resumed
 * connection). The exception is a server that resumed a session whose client
 * was authenticated: @p out has the client's certificate the ticket carried
 * as its one entry, no path, the policy set sealed with it, and @p resumed
 * set, from when ::gtls_conn_peer_certificate reports it. A chain a client
 * sent in answer to a post-handshake request is reported, with
 * @p post_handshake set and @p resumed clear, from when
 * ::gtls_conn_peer_certificate reports it.
 *
 * Like ::gtls_conn_client_auth, this keeps working after a failure, so that
 * the chain a connection was refused over can be logged: @p out has the
 * chain as received (a @p count of 0 when the failure came before one), and
 * a path only when the chain itself passed every check and something later
 * failed (its signature, a Finished, the policy callback). A failed
 * connection's chain is for diagnosis, never an identity.
 *
 * @param out Receives the chain. Not NULL; written on ::GTLS_OK only.
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID (a NULL argument).
 */
GTLS_API GTLS_Result gtls_conn_peer_chain(const GTLS_Conn * conn, GTLS_PeerChain * out);

/**
 * @brief What the revocation check of the peer's path found: a client's of
 * the server's, or a server's of the chain its client sent in the
 * handshake.
 *
 * The check runs once per full handshake, after the peer has proven
 * possession of its key and before ::GTLS_ContextConfig::peer_policy (see
 * ::GTLS_ContextConfig::revocation_mode). Once the handshake has completed,
 * @p out has an outcome for every certificate of the validated path, in the
 * order of ::GTLS_PeerChain::path and then the anchor, the summary (see
 * ::GTLS_RevocationSummary), and whether the leaf lists `status_request` in
 * its TLS feature extension (must-staple, which a client enforces on a
 * server's leaf and a server only reports of a client's). A resumed
 * connection reports ::GTLS_REVOCATION_RESUMED: it received no chain, and
 * checked nothing. When no chain was received (a server whose client sent
 * none), when a test's verdict stood in for the chain check, and whenever
 * the connection is neither connected nor failed, it reports
 * ::GTLS_REVOCATION_NOT_RUN with no outcomes, even when the check has
 * already run: a client's runs under TLS 1.2 at the ServerHelloDone and
 * under TLS 1.3 after the server's Finished, and a server's after the
 * client's Finished, all before the handshake completes. A
 * ::GTLS_PeerPolicyFn, which runs in between, sees the same report through
 * ::GTLS_PeerChain::revocation. A resumed handshake is bounded by what the
 * full handshake's check sealed into its session or ticket instead (see
 * session.h, revocation across resumption).
 *
 * A chain a client sends in answer to a post-handshake request
 * (::gtls_conn_request_client_auth) is checked the same way, once its
 * CertificateVerify and Finished have verified and before the policy
 * callback: its staples (the request asks for them), the store, the local
 * responders, and with fetching on the evidence the caller fetches (below).
 * A revoked chain fails the connection with `certificate_revoked`, one left
 * unchecked under ::GTLS_REVOCATION_HARD with `certificate_unknown`, and an
 * unsatisfactory staple with `bad_certificate`. The report is that check's
 * from when the chain is reported (::gtls_conn_peer_certificate), and what
 * it was before the request until then.
 *
 * On a failed connection it reports what the check found, if it ran: the
 * outcome that refused the handshake (::GTLS_RevocationReport::result is the
 * connection's failure), or what it had passed before something later
 * failed. Like a failed connection's chain, that is for diagnosis.
 *
 * @param out Receives the report. Not NULL; written on ::GTLS_OK only.
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID (a NULL argument).
 */
GTLS_API GTLS_Result gtls_conn_revocation(const GTLS_Conn * conn, GTLS_RevocationReport * out);

/**
 * @name Revocation evidence the caller fetches
 *
 * With ::GTLS_ContextConfig::revocation_fetch on, a handshake whose
 * revocation check is left without a usable answer for a certificate in
 * scope is **suspended**, at the point the check runs (after the peer has
 * proven possession of its key, and before ::GTLS_ContextConfig::peer_policy:
 * a TLS 1.3 client after the server's Finished, a TLS 1.2 client at the
 * ServerHelloDone, a server after its client's Finished), instead of going
 * on unchecked (soft) or refusing (hard). It is not suspended when the local
 * evidence settles it (a revoked certificate or an unsatisfactory staple
 * refuses at once, as does a must-staple leaf whose staple is absent or
 * unsatisfactory; what to fetch when the revocation rests on expired evidence
 * is ::gtls_conn_revocation_refresh's to say), when the check names nothing to fetch, or when the
 * budget (::GTLS_Limits::max_revocation_checks) is spent or cut a
 * certificate short; and once per handshake, or twice (below). A must-staple leaf
 * whose staple waits on its delegated responder's own status does suspend:
 * the responder's status is fetched (a depth-1 want), and settles whether
 * the staple satisfies must-staple.
 *
 * The feed call that reached that point returns ::GTLS_OK, on every
 * interface (::gtls_conn_feed, ::gtls_conn_stream_feed), and
 * ::gtls_conn_revocation_wanted then reports a nonzero count. While it is
 * suspended:
 *
 * - **Nothing advances and nothing new is sent.** Whatever is fed is held
 *   unread, in order, and processed once the handshake resumes, as if it had
 *   come then: what followed the suspending message in the same feed, and
 *   every feed after (a ::gtls_conn_stream_feed consumes all of it). A
 *   peer's NewSessionTicket or application data right behind its Finished
 *   is held like the rest. What is held is bounded by
 *   ::GTLS_Limits::max_handshake_total and ::GTLS_Limits::max_app_buffer
 *   together, counting each record's payload (or each message feed's
 *   bytes), not the framing, and each at least five bytes: past it the feed
 *   fails the connection with ::GTLS_ERR_LIMIT and `internal_error`, as
 *   this end's own buffers do, since the peer did nothing wrong. A 1.3
 *   server sends no NewSessionTicket, and a 1.2 server neither its ticket
 *   nor its ChangeCipherSpec and Finished, until the verdict is in.
 *   ::gtls_conn_close is ::GTLS_ERR_INVALID; the connection is not
 *   connected, so writing, a key update and a post-handshake request are
 *   refused as before the handshake completes. End of stream
 *   (::gtls_conn_stream_eof) fails it as it would any unfinished handshake.
 * - **The caller fetches** what each want names, as documentation/design.md
 *   describes (plain HTTP, GET or POST by the length of the URL, the body
 *   bound), and hands in each answer (::gtls_conn_revocation_answer) or
 *   says it could not get one (::gtls_conn_revocation_unavailable): a timeout
 *   is "unavailable". The library does no I/O, has no clock and keeps no
 *   timer: the wait is the caller's. The peer sees it as handshake latency,
 *   so a total fetch time well below the handshake timeouts peers commonly
 *   use (seconds, not tens of seconds) is advised.
 * - **It resumes** with the time (::gtls_conn_revocation_resume) once every
 *   want is answered or unavailable. The check runs again with the answers
 *   as fetched evidence, judged as everything else is (an answer is never
 *   trusted for having been fetched), and the usable ones are added to
 *   ::GTLS_ContextConfig::revocation_store.
 * - **It may suspend once more, for CRLs.** When a want of depth 0 was
 *   answered with an OCSP response that left its certificate unchecked, and
 *   the certificate names a CRL, the handshake stays suspended and
 *   ::gtls_conn_revocation_wanted reports new wants: those certificates, with
 *   their CRL URLs only, no request and no OCSP answer taken. The wants of
 *   before are gone. So **look at the wants again after every resume**, and
 *   fetch and resume while the count is nonzero; ::GTLS_OK from the resume
 *   does not by itself say that the check is over. There is no third
 *   suspension, and none when a revocation or a staple already refuses, or
 *   the budget is spent.
 * - **The last resume's verdict is final:** what the
 *   answers leave undecided is what ::GTLS_ContextConfig::revocation_mode
 *   says, and a certificate whose answer would need a further fetch is left
 *   unchecked. Then ::GTLS_ContextConfig::peer_policy runs, the handshake
 *   goes on, and what was held is processed. A caller that will not fetch
 *   marks every want unavailable and resumes, or frees the connection
 *   (::gtls_conn_free releases everything the suspension holds).
 *
 * The runs together spend at most ::GTLS_Limits::max_revocation_checks.
 * ::gtls_conn_revocation reports the last, with what became of the latest want
 * about each certificate (::GTLS_RevocationOutcome::fetched and
 * ::GTLS_RevocationOutcome::fetched_signer). The answers of both suspensions
 * count against ::GTLS_Limits::max_revocation_answer_bytes.
 *
 * The resume processes everything held: under the stream interface the
 * application data in it may fill the application buffer past
 * ::GTLS_Limits::max_app_buffer (what was held is bounded already), and no
 * new bytes are taken until the caller has read below that bound again. A
 * close_notify that was held is read then, so ::gtls_conn_stream_eof
 * afterwards finds the closure.
 *
 * **After the handshake** a server's check of a chain answering its
 * post-handshake request (TLS 1.3 over the record stream only) waits the
 * same way, with the same wants, answers and resume, but the connection is
 * connected and carries on: records keep being read and processed as they
 * come, application data flows both ways, KeyUpdates are answered,
 * ::gtls_conn_close closes it, and a second request is refused as while any
 * request is outstanding. ::gtls_conn_client_auth reports
 * ::GTLS_CLIENT_AUTH_PENDING, and the new chain, its outcome and the
 * identity stay unreported until the resume's verdict; tickets that carry
 * the identity follow it. A refusal on resume fails the connection as it
 * would have at once.
 *
 * The message interface is the one a QUIC stack drives, and suspends the
 * same way: the CRYPTO data it hands to ::gtls_conn_feed is held, and no
 * epoch has output until the resume. The transport goes on acknowledging
 * and keeping its own timers; the wait is handshake latency to the peer
 * there as well.
 * @{ */

/** @brief One URL a want may be fetched from, as the certificate wrote it. */
typedef struct GTLS_RevocationUrl {
  unsigned kind;      ///< GCERT_URL_OCSP (authorityInfoAccess), GCERT_URL_CRL (cRLDistributionPoints) or GCERT_URL_DELTA_CRL (freshestCRL, a delta CRL's distribution points).
  const char * url;   ///< Its bytes, not NUL-terminated.
  size_t len;         ///< Their length.
  /**
   * 1 for an `http:` URL (the scheme compared without regard to case), the
   * only scheme RFC 5280 section 4.2.1.13 and RFC 6960 appendix A profile;
   * 0 for any other (`ldap:`, `https:`, ...), reported as written and never
   * to be fetched: TLS to a responder would need a revocation check itself.
   */
  int fetchable;
} GTLS_RevocationUrl;

/**
 * @brief One thing a suspended handshake wants fetched.
 *
 * **Depth 0** is about the peer's path certificate at @p position (an index
 * into ::GTLS_PeerChain::path, never the anchor): its OCSP request, and its
 * URLs, OCSP first, then the CRL distribution points, then the delta CRLs'
 * (freshestCRL), in the order the check gives them. **Depth 1** is about
 * the certificate an answer for @p position depends on, a delegated OCSP
 * responder without `id-pkix-ocsp-nocheck` (the one behind the answer the
 * check reported, or behind a pending staple even when other evidence
 * decided the certificate) or a CRL's issuer,
 * whose own revocation was left unchecked: its CRL URLs only, never an OCSP
 * request, and never anything deeper. **The wants of a second suspension** (see
 * above) are of depth 0, with CRL URLs only, no request, no nonce and a
 * @p max_ocsp_bytes of 0. Every pointer is the connection's, valid until the
 * handshake resumes, fails or the connection is freed.
 */
typedef struct GTLS_RevocationWant {
  size_t position;                ///< The path position the want serves.
  int depth;                      ///< 0 or 1, as above.
  const unsigned char * cert;     ///< The certificate the want is about, DER.
  size_t cert_len;
  /**
   * Its issuer, DER. At depth 0 the next certificate on the path. At depth
   * 1, the certificate that issued it on the path that it was judged by
   * (GCERT_RevocationTarget::issuer): for a delegated responder, the next
   * certificate above @p position; for a CRL's issuer, one of the path's or
   * of ::GTLS_ContextConfig::revocation_crl_issuers. NULL otherwise, which the
   * check's wants do not give.
   */
  const unsigned char * issuer;
  size_t issuer_len;
  /**
   * Depth 0: the OCSP request (RFC 6960 section 4.1), DER, the body of a
   * POST or, through gcert_ocsp_request_url, the path of a GET. NULL at
   * depth 1, or when it could not be built (then only a CRL answers it).
   */
  const unsigned char * request;
  size_t request_len;
  const unsigned char * nonce;    ///< The nonce the request carries (RFC 8954), which an answer must echo; NULL for none. For the caller's information: the library binds the answer to it.
  size_t nonce_len;
  const GTLS_RevocationUrl * urls; ///< NULL when @p url_count is 0; then the certificate names nowhere, and only evidence the caller finds some other way answers it.
  size_t url_count;
  /**
   * The largest OCSP response ::gtls_conn_revocation_answer takes for it:
   * ::GTLS_Limits::max_status_response_bytes. 0 at depth 1, which takes no
   * OCSP response.
   */
  size_t max_ocsp_bytes;
  size_t max_crl_bytes;           ///< The largest CRL it takes: ::GTLS_ContextConfig::revocation_limits' GCERT_Limits::max_crl_bytes, or GCERT_CRL_BYTES_DEFAULT.
  /**
   * ::GTLS_FETCH_NONE while it is open; ::GTLS_FETCH_ANSWERED or
   * ::GTLS_FETCH_UNAVAILABLE once the caller has said.
   */
  GTLS_FetchOutcome state;
} GTLS_RevocationWant;

/**
 * @brief What a suspended handshake wants fetched.
 *
 * @param out Receives the wants, valid until the handshake resumes, fails
 *   or the connection is freed; NULL when it is not suspended.
 * @param count Receives how many: nonzero exactly while the handshake is
 *   suspended for revocation evidence. Never more than three for each
 *   certificate of the path but the anchor.
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID (a NULL argument). On a failed
 *   connection, ::GTLS_OK with NULL and 0: the failure ended the suspension
 *   and freed the wants.
 */
GTLS_API GTLS_Result gtls_conn_revocation_wanted(const GTLS_Conn * conn,
    const GTLS_RevocationWant ** out, size_t * count);

/**
 * @brief What to fetch after a handshake was refused for a revocation that
 * rests on old or partial evidence.
 *
 * A certificate revoked for good is refused also when the evidence has expired
 * (::GTLS_RevocationOutcome::stale) or is a delta CRL alone
 * (::GTLS_RevocationOutcome::delta_only), and at once: the handshake is never
 * suspended to ask whether it still holds, with fetching on or off. No later
 * good answer takes such a revocation back. But a caller that keeps a
 * ::GTLS_ContextConfig::revocation_store should replace the old evidence, by
 * evidence in force that confirms it, or by the issuer's current CRL, which
 * takes the place of its older ones. This names what to
 * fetch, as a suspended handshake's wants do. **Hand what was fetched to
 * ::gtls_conn_revocation_keep**, which verifies it and stores it for the next
 * handshake; this connection has failed, and takes no answers. Do not add it
 * with gcert_revstore_add_crl or gcert_revstore_add_ocsp: it came over plain
 * HTTP, and those believe their caller.
 *
 * @param out Receives the wants, in state ::GTLS_FETCH_NONE, valid until the
 *   connection is freed; NULL when there are none.
 * @param count Receives how many: nonzero only on a connection that failed
 *   with ::GTLS_ERR_CERT_REVOKED, no certificate of which is revoked by
 *   evidence in force, and 0 too when there was no memory to keep them.
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID (a NULL argument).
 */
GTLS_API GTLS_Result gtls_conn_revocation_refresh(const GTLS_Conn * conn,
    const GTLS_RevocationWant ** out, size_t * count);

/**
 * @brief Verify what was fetched for a want of ::gtls_conn_revocation_refresh,
 * and keep it in the context's store only if it passes.
 *
 * It is judged as an answer to a suspended handshake is: for this peer's
 * path, by the context's policy, against the want's nonce, and within
 * ::GTLS_Limits::max_revocation_checks verifications, which each call has
 * afresh. What does not pass is dropped, and is not an error. A want may be given several
 * answers, one a call: a complete CRL before the delta CRL that updates it,
 * since a delta alone passes only for a permanent revocation. The bytes are
 * not kept on the connection, whose failure stands.
 *
 * @param index Into what ::gtls_conn_revocation_refresh reports.
 * @param kind GCERT_EVIDENCE_OCSP (depth 0 only) or GCERT_EVIDENCE_CRL.
 * @param now The caller's clock, in seconds since 1970-01-01 UTC.
 * @param kept NULL, or receives 1 when it passed and the store holds it, held
 *   before or not, and 0 otherwise.
 * @return ::GTLS_OK, kept or not; ::GTLS_ERR_LIMIT for more bytes than the
 *   want's bound for @p kind, or when it passed and the store had no room
 *   (GCERT_RevocationStoreStats::lost); ::GTLS_ERR_OOM; or ::GTLS_ERR_INVALID
 *   (a NULL @p conn, no such want, a context without a store, an unknown
 *   kind, an OCSP response at depth 1, or no bytes).
 */
GTLS_API GTLS_Result gtls_conn_revocation_keep(GTLS_Conn * conn, size_t index, unsigned kind,
    const void * der, size_t len, int64_t now, int * kept);

/**
 * @brief Hand in what was fetched for want @p index.
 *
 * The bytes are copied: @p der need not outlive the call. Nothing is judged
 * here; ::gtls_conn_revocation_resume judges every answer.
 *
 * @param kind GCERT_EVIDENCE_OCSP (an OCSP response, depth 0 only) or
 *   GCERT_EVIDENCE_CRL (a CRL, complete or delta, at either depth).
 * @return ::GTLS_OK; ::GTLS_ERR_LIMIT for more bytes than the want's bound
 *   for @p kind, or than ::GTLS_Limits::max_revocation_answer_bytes leaves
 *   of what the connection's answers hold together, and the want is then
 *   unavailable (the answer is dropped);
 *   ::GTLS_ERR_OOM, and the want stays open; ::GTLS_ERR_FAILED on a failed
 *   connection; or ::GTLS_ERR_INVALID (a NULL @p conn, a handshake not
 *   suspended, an index past the count, a want already answered or
 *   unavailable, an unknown kind, an OCSP response at depth 1, or no bytes).
 */
GTLS_API GTLS_Result gtls_conn_revocation_answer(GTLS_Conn * conn, size_t index,
    unsigned kind, const void * der, size_t len);

/**
 * @brief Say that nothing could be fetched for want @p index: no fetchable
 *   URL, a failure, a timeout, or a choice not to.
 *
 * @return ::GTLS_OK; ::GTLS_ERR_FAILED on a failed connection; or
 *   ::GTLS_ERR_INVALID (a NULL @p conn, a handshake not suspended, an index
 *   past the count, or a want already answered or unavailable).
 */
GTLS_API GTLS_Result gtls_conn_revocation_unavailable(GTLS_Conn * conn, size_t index);

/**
 * @brief Resume a suspended handshake at @p now.
 *
 * The check runs again, at @p now, with every answer handed in, and decides
 * as it does without fetching: a revoked certificate refuses
 * (::GTLS_ERR_CERT_REVOKED); one still without a usable answer is unchecked
 * under ::GTLS_REVOCATION_SOFT and refuses under ::GTLS_REVOCATION_HARD
 * (::GTLS_ERR_CERT_UNCHECKED); and so on, with the alerts context.h gives.
 * Then the policy callback and the rest of the handshake, at @p now, and
 * what was held while suspended. Afterwards the caller collects output and
 * reads as after any feed.
 *
 * @return ::GTLS_OK (the handshake went on; it may have completed; or it is
 *   suspended again, which ::gtls_conn_revocation_wanted tells); the
 *   result the check, the policy or the held bytes failed the connection
 *   with; ::GTLS_ERR_FAILED on a failed connection; or ::GTLS_ERR_INVALID
 *   (a NULL @p conn, a handshake not suspended, or a want still open, in
 *   which case nothing changes).
 */
GTLS_API GTLS_Result gtls_conn_revocation_resume(GTLS_Conn * conn, int64_t now);

/** @} */

/**
 * @brief What this end stapled to the chain it sent (status.h).
 *
 * A server's report covers the Certificate of its full handshake: for each
 * certificate of the chain, leaf first, whether its OCSP response from
 * ::GTLS_ContextConfig::status_store was sent, withheld and why, or not
 * held, and whether the leaf is must-staple and went without a fresh staple
 * the client asked for. Under TLS 1.2 only the leaf's can be sent. A
 * client's covers the chain it last answered a TLS 1.3 CertificateRequest
 * with: the handshake's, then each answer to a post-handshake request
 * (::gtls_conn_request_client_auth), which replaces it once that answer is
 * queued whole (an empty answer leaves a @p count of 0; one to a request
 * without `status_request` reports every held response
 * ::GTLS_STAPLE_WITHHELD_NOT_ASKED). The report is written when the
 * Certificate's flight is queued, and stays: it is readable during the
 * handshake, after it, and after a failure. Before then, on a resumed handshake, and on a client that
 * sent no chain, it has a @p count of 0.
 *
 * @param out Receives the report. Not NULL; written on ::GTLS_OK only.
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID (a NULL argument).
 */
GTLS_API GTLS_Result gtls_conn_staple_report(const GTLS_Conn * conn, GTLS_StapleReport * out);

/** @brief The outcome of client authentication, as one end sees it. */
typedef enum GTLS_ClientAuthStatus {
  GTLS_CLIENT_AUTH_NOT_REQUESTED = 0,        ///< No CertificateRequest was sent (a server in mode none, a resumed handshake of a session whose client was not authenticated) or received, or none has been yet.
  GTLS_CLIENT_AUTH_DECLINED = 1,             ///< A server: the client sent an empty Certificate, and the mode let the handshake go on unauthenticated.
  GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED = 2, ///< A client: it has no identity, and sent an empty Certificate.
  GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED = 3, ///< A client: none of its identities fitted the request, and it sent an empty Certificate.
  GTLS_CLIENT_AUTH_DECLINED_BY_CALLBACK = 4, ///< A client: its ::GTLS_ContextConfig::select_identity declined, and it sent an empty Certificate.
  GTLS_CLIENT_AUTH_AUTHENTICATED = 5,        ///< A server: the client's chain, CertificateVerify, Finished and the policy callback all passed; or, resumed (::gtls_conn_resumed), the ticket carried the client's identity, every check of the resumption passed and the policy callback accepted it again. A client: it sent the identity reported and signed for it, or it resumed a session in which it did; the server's verdict comes later (context.h).
  GTLS_CLIENT_AUTH_REFUSED = 6,              ///< A server: it refused the client's certificate, or its absence, and the connection failed for it.
  GTLS_CLIENT_AUTH_PENDING = 7               ///< A server: it sent a post-handshake CertificateRequest (::gtls_conn_request_client_auth) and the client's answer has not completed; also after a failure that came before it did.
} GTLS_ClientAuthStatus;

/**
 * @brief The outcome of client authentication on this end.
 *
 * A server reports the client's: ::GTLS_CLIENT_AUTH_AUTHENTICATED once the
 * client's Finished and the policy callback have passed, ::GTLS_CLIENT_AUTH_DECLINED
 * once the client's Finished has passed after an empty Certificate, and
 * ::GTLS_CLIENT_AUTH_REFUSED when the connection failed over the client's
 * certificate (its chain, its CertificateVerify, the policy callback, or its
 * absence under ::GTLS_CLIENT_AUTH_REQUIRE). A client reports what it did,
 * once its flight has been queued: which identity it sent, or why it sent
 * none. A server that asked for a certificate after the handshake
 * (::gtls_conn_request_client_auth) reports ::GTLS_CLIENT_AUTH_PENDING until
 * the answer completes, then its outcome as above; a client reports what it
 * sent in its latest answer. A resumed connection reports the identity of the session: a server
 * ::GTLS_CLIENT_AUTH_AUTHENTICATED when the ticket carried one (under TLS 1.3
 * as soon as it accepted the ticket, before early data), a client
 * ::GTLS_CLIENT_AUTH_AUTHENTICATED with the index of the identity whose
 * certificate the session recorded (::GTLS_SessionInfo::client_authenticated)
 * once the ServerHello resumed it; otherwise ::GTLS_CLIENT_AUTH_NOT_REQUESTED. A client never reports a refusal: the server's verdict reaches it as
 * an alert (::gtls_conn_peer_alert) that the message interface does not even
 * show the library. Unlike most accessors this one keeps working after a
 * failure, so the reason can be read.
 *
 * @param status Receives the outcome. Not NULL.
 * @param identity Receives the index of the identity a client sent when
 *   @p status is ::GTLS_CLIENT_AUTH_AUTHENTICATED on a client, and
 *   ::GTLS_NO_IDENTITY otherwise. May be NULL.
 * @return ::GTLS_OK, or ::GTLS_ERR_INVALID (a NULL argument).
 */
GTLS_API GTLS_Result gtls_conn_client_auth(const GTLS_Conn * conn,
    GTLS_ClientAuthStatus * status, size_t * identity);

/**
 * @brief Offer a session to resume (client role, before ::gtls_conn_start).
 *
 * The ClientHello will carry the session's ticket as a `pre_shared_key` with
 * `psk_key_exchange_modes` of psk_dhe_ke, its obfuscated age computed from
 * @p unix_time, and a binder. The connection copies the session; the caller
 * keeps its own. If the server accepts, the handshake is the abbreviated one
 * (no Certificate, no CertificateVerify: ::gtls_conn_resumed says so);
 * if it does not, it continues as a full handshake with the certificate
 * checks it always makes. A HelloRetryRequest does not lose the offer: the
 * binder is computed again for the second ClientHello (or the PSK is
 * dropped, when the suite the server chose has another hash).
 *
 * A TLS 1.2 session (::GTLS_SessionInfo::version 0x0303) is offered in the
 * TLS 1.2 way instead: its ticket in `session_ticket` with a fresh random
 * session id (RFC 5077 section 3.4), or, for a session that has no ticket,
 * the session id the server issued. A ServerHello that echoes that session id
 * resumes it (RFC 5246 section 7.3): no Certificate, no key exchange, the
 * server's ChangeCipherSpec and Finished first, under the session's master
 * secret; one with another suite than the session's, or a server_name
 * acknowledgement, is `illegal_parameter`. Its ALPN protocol need not be the
 * session's (RFC 7301 section 3.1): it is one the hello offered, and it is the
 * one ::gtls_conn_alpn reports. Any other ServerHello is
 * the full handshake. A HelloRetryRequest drops a TLS 1.2 session, since the
 * server has chosen TLS 1.3; the second ClientHello still carries the
 * `session_ticket` extension as the first did (RFC 8446 section 4.1.2 lets it
 * change nothing else), which a TLS 1.3 server ignores.
 *
 * A session that is good otherwise is **passed over**, with ::GTLS_OK and
 * nothing offered, so that the handshake is a full one that checks the
 * server's path anew: past the earliest notAfter of that path (the notAfter
 * itself is inside); made under another revocation configuration than this
 * context's; or, under a revocation check, past the bound its check sealed
 * or with an identifier this context's ::GTLS_ContextConfig::revocation_store
 * now holds evidence of revocation for (session.h).
 *
 * @param session The session, from ::gtls_conn_session or ::gtls_session_parse.
 * @param unix_time Seconds since 1970-01-01 UTC, now.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID for a server connection, one already
 *   started, a second session, a session for another host name, one whose
 *   suite this connection does not offer, or one that has not arrived yet or
 *   has run out (a TLS 1.2 session on a context without TLS 1.2 is one whose
 *   suite this connection does not offer, and so is a TLS 1.3 session on a
 *   context with TLS 1.2 alone), and a session whose handshake authenticated
 *   the client (::GTLS_SessionInfo::client_authenticated) on a context with no
 *   identity whose certificate is the one it sent, so that no client resumes
 *   as an identity it no longer holds; ::GTLS_ERR_FAILED;
 *   ::GTLS_ERR_OOM; ::GTLS_ERR_INTERNAL.
 */
GTLS_API GTLS_Result gtls_conn_set_session(GTLS_Conn * conn,
    const GTLS_Session * session, int64_t unix_time);

/**
 * @brief Say whether this client connection may offer early data.
 *
 * A connection starts out offering it whenever the session it resumes permits
 * it and its context sets ::GTLS_ContextConfig::max_early_data. With an
 * @p offer of 0 it does not: the ClientHello carries no `early_data`, the
 * session is still offered and resumed as it would have been,
 * ::gtls_conn_write_early is refused (::GTLS_ERR_INVALID),
 * ::gtls_conn_early_status stays ::GTLS_EARLY_NONE, no early secret exists,
 * and the server sees a resumption without early data. For a request that must
 * not be replayed, or that a server answered 425 (RFC 8470), on a context that
 * other connections send early data with.
 *
 * Call it before ::gtls_conn_start, before or after ::gtls_conn_set_session;
 * the last call counts. A nonzero @p offer takes a 0 back, and never offers
 * what the context or the session would not. A HelloRetryRequest changes
 * nothing: the second ClientHello carries no `early_data` either way (RFC 8446
 * section 4.2.10). It has no bearing on the tickets the connection receives,
 * nor on a ClientHello the caller supplies.
 *
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID for a NULL @p conn, a server
 *   connection (a server declines by its context) or one already started;
 *   ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_offer_early_data(GTLS_Conn * conn, int offer);

/**
 * @brief 1 when this handshake was an abbreviated one, resumed from a ticket
 * (or, for a TLS 1.2 client, from a session id).
 *
 * Meaningful once the ServerHello has been accepted (a client) or built (a
 * server); 0 before, and for a full handshake.
 */
GTLS_API int gtls_conn_resumed(const GTLS_Conn * conn);

/**
 * @brief 1 when a server issued no ticket on this connection (TLS 1.3), or
 * sent the one it promised empty (TLS 1.2, RFC 5077 section 3.3), because it
 * could not carry the client's identity; or when a client kept no session
 * because it could not carry what its revocation check sealed, or could
 * not read the earliest notAfter of the server's validated path (a session
 * without it would be offered past it).
 *
 * A ticket of a session whose client was authenticated carries the client's
 * certificate (context.h, client authentication), and under a revocation
 * check also its bound and the identifier of each certificate of the path
 * but the anchor (105 octets each, session.h); one longer than
 * ::GTLS_Limits::max_ticket_bytes (or than the 65535 bytes a NewSessionTicket
 * holds) is withheld whole rather than issued without them, which would
 * resume the client as anonymous or unchecked. The handshake completes
 * either way; the client gets a full handshake next time. Raise
 * ::GTLS_Limits::max_ticket_bytes or issue smaller client certificates to
 * resume them. A path with a certificate GCERT_RevocationId cannot identify
 * leaves either end nothing resumable to make, and says so here too. 0
 * otherwise.
 */
GTLS_API int gtls_conn_ticket_withheld(const GTLS_Conn * conn);

/**
 * @brief How many sessions this connection has been sent (client role).
 *
 * One for each NewSessionTicket received after the handshake, at most
 * ::GTLS_Limits::max_tickets; tickets with a lifetime of 0, which the server
 * asks to be discarded, are not kept. 0 for a server and for a failed
 * connection (which has wiped them).
 *
 * TLS 1.2: at most one, kept when the handshake completes: the session of a
 * NewSessionTicket with a ticket in it, or, after a full handshake without
 * one, a session of the server's session id when it gave one
 * (::GTLS_SESSION12_ID_LIFETIME of life). An abbreviated handshake keeps a
 * new session only from a renewal ticket; resumed by id, it keeps the
 * session the caller already holds.
 */
GTLS_API size_t gtls_conn_session_count(const GTLS_Conn * conn);

/**
 * @brief A copy of one of the sessions the server sent (client role).
 *
 * @param index From 0 to ::gtls_conn_session_count minus one, in the order
 *   they arrived.
 * @param out Receives a session the caller frees with ::gtls_session_free.
 *   Not NULL; written only on success.
 * @return ::GTLS_OK, ::GTLS_ERR_INVALID (a server, or no such session),
 *   ::GTLS_ERR_FAILED or ::GTLS_ERR_OOM.
 */
GTLS_API GTLS_Result gtls_conn_session(const GTLS_Conn * conn, size_t index,
    GTLS_Session ** out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_CONN_H */
