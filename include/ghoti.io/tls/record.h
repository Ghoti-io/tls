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
 * @file record.h
 *
 * The TLS 1.3 record layer over a byte stream (RFC 8446 section 5), for a
 * connection of either role.
 *
 * A connection is driven through **one** of two interfaces, and the first
 * call decides which. The message interface of conn.h carries handshake
 * messages tagged by epoch and hands out traffic secrets: that is what QUIC
 * wants (RFC 9001 section 4), and a connection used that way never frames a
 * record. This file is the other one: the caller hands in the bytes that
 * arrived on a stream, takes the bytes to send, writes and reads
 * application data, and the library does the records, the handshake inside
 * them, the key changes, `KeyUpdate`, `close_notify` and the truncation
 * check. Mixing the two on one connection is ::GTLS_ERR_INVALID.
 *
 * The library does no I/O. A short write to the socket is not a protocol
 * event: take what is in ::gtls_conn_stream_output, send as much as the
 * socket takes, and tell ::gtls_conn_stream_consume how much that was.
 *
 * **The nonce is not the caller's.** Every record is sealed with the static
 * IV xor the record's sequence number (RFC 8446 section 5.3), held inside the
 * connection and advanced only by sealing and opening. A sequence number is
 * never reused or wrapped: before the key's record count (::GTLS_Limits::max_records_per_key)
 * is reached the sending side updates its key by itself.
 *
 * The usual loop, for either role:
 *
 *     // bytes arrived from the socket:
 *     gtls_conn_stream_feed(c, buf, n, now, &used);      // may take less than n
 *     while (gtls_conn_read(c, out, sizeof out, &got) == GTLS_OK && got) { ... }
 *     // anything to send (handshake, replies, application data, alerts):
 *     gtls_conn_stream_output(c, &p, &m);  send(p, m);  gtls_conn_stream_consume(c, sent);
 *     // the socket reported end of file:
 *     gtls_conn_stream_eof(c);       // GTLS_ERR_TRUNCATED unless close_notify came first
 *
 * What is sent: plaintext records only until keys exist; protected records
 * with no padding; at most 2^14 bytes of content per record. What is
 * accepted: protected records with padding up to ::GTLS_Limits::max_record_padding,
 * and, before the peer's Finished, a dummy change_cipher_spec record
 * (RFC 8446 appendix D.4), at most twice.
 */

#ifndef GHOTI_IO_GTLS_RECORD_H
#define GHOTI_IO_GTLS_RECORD_H

#include <ghoti.io/tls/conn.h>
#include <ghoti.io/tls/core.h>
#include <ghoti.io/tls/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Most content one record carries (RFC 8446 section 5.1). */
#define GTLS_RECORD_PLAINTEXT_MAX 16384u
/** Most ciphertext a record may carry (section 5.2). A longer one is ::GTLS_ERR_LIMIT with `record_overflow`. */
#define GTLS_RECORD_CIPHERTEXT_MAX (16384u + 256u)

/**
 * @brief Give the connection bytes that arrived on the stream.
 *
 * Records are assembled from any number of pieces, down to one byte at a
 * time, and many may arrive in one call. What they carry is routed:
 * handshake messages to the handshake, application data to ::gtls_conn_read,
 * alerts to the connection's state. The handshake's replies (and the alert,
 * if it fails) are queued for ::gtls_conn_stream_output.
 *
 * Fewer bytes than offered may be taken. Decrypted application data waits
 * for ::gtls_conn_read, in at most ::GTLS_Limits::max_app_buffer bytes, and
 * when that is full no more is taken until some is read: the caller keeps the
 * rest and offers it again. After a close_notify, whatever follows is
 * ignored and counted as consumed.
 *
 * @param data The bytes; NULL only when @p len is 0.
 * @param unix_time Seconds since 1970-01-01 UTC, for the certificate checks.
 * @param consumed Receives how many of the bytes were taken, also on failure.
 *   Not NULL.
 * @return ::GTLS_OK; otherwise the reason the connection failed
 *   (::GTLS_ERR_MISMATCH for a record that does not authenticate, with
 *   `bad_record_mac`; ::GTLS_ERR_LIMIT for a record past its size with
 *   `record_overflow`; ::GTLS_ERR_ALERT when the peer sent a fatal alert; the
 *   handshake's own results), after which every secret has been wiped and the
 *   alert, if there is one, waits in the output. ::GTLS_ERR_FAILED for a
 *   connection that had already failed; ::GTLS_ERR_INVALID before
 *   ::gtls_conn_start, or after the message interface was used.
 */
GTLS_API GTLS_Result gtls_conn_stream_feed(GTLS_Conn * conn, const void * data,
    size_t len, int64_t unix_time, size_t * consumed);

/**
 * @brief The stream ended: the socket was closed or reset by the peer.
 *
 * If the peer sent close_notify first, the end is clean and this is
 * ::GTLS_OK. If not, the data may have been cut off by an attacker, and the
 * connection fails with ::GTLS_ERR_TRUNCATED, which is not the result of a
 * clean close, and no alert (there is no one to tell). Read what is
 * available before calling this: a failed connection discards what it held.
 *
 * @return ::GTLS_OK, ::GTLS_ERR_TRUNCATED, ::GTLS_ERR_FAILED (it had
 *   failed), or ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_conn_stream_eof(GTLS_Conn * conn);

/**
 * @brief The bytes waiting to be sent on the stream.
 *
 * Turns whatever the handshake has queued into records first. The pointer is
 * valid until the next call that changes the connection; @p len is 0 when
 * there is nothing. A failed connection keeps its alert here until it is
 * consumed, and this returns ::GTLS_OK for it: the call that failed it
 * reported the failure, and ::gtls_conn_is_failed says it since.
 *
 * If turning the queue into records fails (an allocation refused, most
 * often), the connection fails here with that result, its secrets wiped,
 * and this call returns it; @p data and @p len still describe whatever
 * could be written (an alert, if there was room for one).
 *
 * @return ::GTLS_OK; the failure the records met (::GTLS_ERR_OOM, or
 *   ::GTLS_ERR_LIMIT and others the record layer gives), the connection
 *   failed with it; or ::GTLS_ERR_INVALID (bad argument, or the message
 *   interface was used).
 */
GTLS_API GTLS_Result gtls_conn_stream_output(GTLS_Conn * conn,
    const unsigned char ** data, size_t * len);

/** @brief Drop the first @p n bytes of the output, which were sent. ::GTLS_ERR_INVALID if @p n is more than is waiting. */
GTLS_API GTLS_Result gtls_conn_stream_consume(GTLS_Conn * conn, size_t n);

/**
 * @brief Send application data.
 *
 * Only once the handshake has completed (a client's Finished is queued
 * before the first record of data, and a server writes once the client's
 * Finished has verified). The data is sealed into records at once; they wait
 * in the output. At most ::GTLS_Limits::max_output_bytes of output are held,
 * so a write may take fewer bytes than offered, and then the caller drains
 * the output and writes the rest.
 *
 * @param written Receives the bytes taken, also when it is 0. Not NULL.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID before the handshake has completed;
 *   ::GTLS_ERR_CLOSED after ::gtls_conn_close; ::GTLS_ERR_FAILED;
 *   ::GTLS_ERR_LIMIT if the key's record limit is below 2, and on a TLS 1.2
 *   connection when the key has reached its limit: `close_notify` has then
 *   been queued under its last record number, this end is closed (later
 *   writes are ::GTLS_ERR_CLOSED), and the caller makes a new connection
 *   (TLS 1.2 has no KeyUpdate; see conn.h). @p written then still reports
 *   the bytes this call took before the limit was reached. When the output
 *   is too full for the `close_notify`, the bytes taken so far are reported
 *   with ::GTLS_OK and the next call sends it, a call with @p len 0
 *   included.
 */
GTLS_API GTLS_Result gtls_conn_write(GTLS_Conn * conn, const void * data,
    size_t len, size_t * written);

/**
 * @brief Take decrypted application data.
 *
 * @param n Receives the bytes copied; 0 when there is none yet. Not NULL.
 * @return ::GTLS_OK (with @p n possibly 0: more has to arrive);
 *   ::GTLS_ERR_CLOSED when the peer sent close_notify and everything it sent
 *   before has been read; ::GTLS_ERR_FAILED, once the connection has
 *   failed (data not yet read was discarded); ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_conn_read(GTLS_Conn * conn, void * out, size_t cap,
    size_t * n);

/**
 * @brief Where an offer of early data (0-RTT) stands.
 *
 * Early data is replayable: whoever recorded the connection can send the same
 * bytes again. The calls below keep it apart from ordinary application data,
 * so that what the caller does with it can differ.
 */
typedef enum GTLS_EarlyStatus {
  GTLS_EARLY_NONE = 0,   ///< No early data was offered, or this end did not take part in an offer.
  GTLS_EARLY_PENDING,    ///< A client has offered it and the server has not answered.
  GTLS_EARLY_ACCEPTED,   ///< The server accepted it.
  GTLS_EARLY_REJECTED    ///< It was offered and not accepted: nothing of it was delivered.
} GTLS_EarlyStatus;

/**
 * @brief Send early data (a client; RFC 8446 section 2.3).
 *
 * Only for a connection that is resuming a session whose ticket permits it
 * (::GTLS_SessionInfo::max_early_data), in a context with
 * ::GTLS_ContextConfig::max_early_data set, after ::gtls_conn_start and before
 * the server's first message has been fed. The ClientHello is queued ahead of
 * the data. The total over all calls is at most the smaller of the session's
 * allowance and the context's; a call that would pass it takes nothing and is
 * ::GTLS_ERR_LIMIT (the connection is not failed). The library keeps the bytes
 * until the server answers, so that they can be handed back if it refuses
 * them (::gtls_conn_early_resend). Like ::gtls_conn_write, a call may take
 * fewer bytes than offered when the output is full.
 *
 * @param written Receives the bytes taken. Not NULL.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID when this is not a client, no session
 *   is being resumed, the session or the context does not permit early data,
 *   the server has already answered, or the stream interface is not in use;
 *   ::GTLS_ERR_LIMIT; ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_write_early(GTLS_Conn * conn, const void * data,
    size_t len, size_t * written);

/**
 * @brief Take early data a server has accepted (a server).
 *
 * These bytes may have been replayed; ::gtls_conn_read never returns them. They
 * can be read as soon as they have been received, before the handshake is
 * done. A connection that accepted none returns ::GTLS_OK with @p n 0.
 *
 * Nothing is added once the handshake is done: every record after the client's
 * EndOfEarlyData is ordinary data. What was received early and not yet read is
 * still here then, and once it has been read this returns 0 from then on.
 *
 * @param n Receives the bytes copied. Not NULL.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID for a client or the message interface;
 *   ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_read_early(GTLS_Conn * conn, void * out,
    size_t cap, size_t * n);

/**
 * @brief The accepted early data received and not yet read, in bytes.
 *
 * What ::gtls_conn_read_early would hand over. A caller that is not reading for
 * now (a server holding back a slow application) can tell from it that the
 * connection still has bytes of the peer's to deliver.
 *
 * @param conn The connection; NULL reads as 0.
 * @return The number of bytes; 0 for a client, for a connection that accepted
 *   none and for a failed one.
 */
GTLS_API size_t gtls_conn_early_pending(const GTLS_Conn * conn);

/**
 * @brief What became of an offer of early data.
 *
 * @param status Receives a ::GTLS_EarlyStatus. Not NULL. A server reports
 *   ::GTLS_EARLY_REJECTED when the ClientHello offered it and it was not
 *   accepted for any reason, ::GTLS_EARLY_ACCEPTED when it was.
 * @return ::GTLS_OK, or ::GTLS_ERR_EARLY_REJECTED when @p status is
 *   ::GTLS_EARLY_REJECTED; ::GTLS_ERR_FAILED; ::GTLS_ERR_INVALID.
 */
GTLS_API GTLS_Result gtls_conn_early_status(const GTLS_Conn * conn,
    GTLS_EarlyStatus * status);

/**
 * @brief Take back the early data a server refused (a client).
 *
 * Copies and removes up to @p cap of the bytes ::gtls_conn_write_early took,
 * for the caller to send again as ordinary data once the handshake is done.
 *
 * @param n Receives the bytes copied; 0 when none are left. Not NULL.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID unless ::gtls_conn_early_status says
 *   ::GTLS_EARLY_REJECTED; ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_early_resend(GTLS_Conn * conn, void * out,
    size_t cap, size_t * n);

/**
 * @brief Send close_notify: this end will write no more.
 *
 * The peer's own close_notify is still read. Writes after this are
 * ::GTLS_ERR_CLOSED. Calling it again is ::GTLS_OK. ::GTLS_ERR_LIMIT when the
 * output has no room for the close_notify: this end is not closed, and the
 * caller drains the output and calls again. On a TLS 1.2 connection whose
 * write key has no record number left, which cannot carry close_notify
 * either, it is ::GTLS_ERR_LIMIT once with this end closed as it is.
 *
 * A client that has written early data and closes before the handshake is
 * complete says nothing: the early key carries application data only (RFC 8446
 * section 2.3). The connection ends there, locally, whatever was not yet taken
 * from the output is dropped, and the call returns ::GTLS_ERR_CLOSED with the
 * connection failed (::gtls_conn_failure says ::GTLS_ERR_CLOSED and
 * ::gtls_conn_alert ::GTLS_ALERT_NONE). The peer sees the stream end, which
 * its ::gtls_conn_stream_eof reports as ::GTLS_ERR_TRUNCATED.
 */
GTLS_API GTLS_Result gtls_conn_close(GTLS_Conn * conn);

/**
 * @brief Update this end's write key (RFC 8446 section 4.6.3).
 *
 * The KeyUpdate message goes out under the old key, and every record after
 * it uses the new one. A connection does this by itself when a key has
 * protected ::GTLS_Limits::max_records_per_key records.
 *
 * @param request_peer Non-zero to ask the peer to update its own write key
 *   too, which it does, and this end's read key follows when the peer's
 *   KeyUpdate arrives.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID before the handshake has completed,
 *   and on a TLS 1.2 connection, which has no KeyUpdate;
 *   ::GTLS_ERR_CLOSED; ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_key_update(GTLS_Conn * conn, int request_peer);

/**
 * @brief Ask the client for its certificate after the handshake (RFC 8446
 * section 4.6.2): post-handshake authentication, TLS 1.3, server role.
 *
 * Queues a CertificateRequest with a fresh random 32-byte context and the
 * lists and hints of the handshake's request (context.h, client
 * authentication), `status_request` among them, so that a client may staple
 * its chain's OCSP responses. The connection carries on: application data and
 * KeyUpdates may come before the client's answer, and the answer may take
 * any time (a client may prompt its user). ::gtls_conn_client_auth reports
 * ::GTLS_CLIENT_AUTH_PENDING until it is in, then:
 *
 * - a chain, its CertificateVerify, Finished, its revocation check (conn.h,
 *   ::gtls_conn_revocation: with fetching on it may wait for the caller's
 *   fetch while the connection carries on) and
 *   ::GTLS_ContextConfig::peer_policy all passing:
 *   ::GTLS_CLIENT_AUTH_AUTHENTICATED, the chain reported by
 *   ::gtls_conn_peer_certificate and ::gtls_conn_peer_chain (with
 *   ::GTLS_PeerChain::post_handshake set) from then on, and tickets issued
 *   after it carry the identity (::GTLS_ContextConfig::ticket_count more
 *   are sent, on the conditions of the handshake's);
 * - an empty Certificate and Finished: under ::GTLS_CLIENT_AUTH_REQUEST,
 *   ::GTLS_CLIENT_AUTH_DECLINED and the connection goes on; under
 *   ::GTLS_CLIENT_AUTH_REQUIRE the connection fails with
 *   ::GTLS_ERR_CERT_REQUIRED and `certificate_required`;
 * - a refused chain, CertificateVerify, revocation check, policy or context:
 *   the connection fails with the handshake's results and alerts, and
 *   ::GTLS_CLIENT_AUTH_REFUSED;
 * - a Finished that does not verify: the connection fails with
 *   ::GTLS_ERR_FINISHED and `decrypt_error`, and the status stays
 *   ::GTLS_CLIENT_AUTH_PENDING (as in the handshake, a broken answer is no
 *   verdict on a certificate).
 *
 * The answer's messages come together: anything else between the client's
 * Certificate and its Finished (application data, a KeyUpdate) is
 * `unexpected_message`, and a Certificate that does not echo the context is
 * `illegal_parameter`. The client's Finished is keyed from its application
 * traffic secret as it stands when the Finished arrives, after any
 * KeyUpdates.
 *
 * One request is outstanding at a time, and a connection has one identity:
 * once the client is ::GTLS_CLIENT_AUTH_AUTHENTICATED (by the handshake, a
 * resumed ticket or an earlier request) no request is made. After a
 * decline, another may be.
 *
 * @param mode ::GTLS_CLIENT_AUTH_REQUEST or ::GTLS_CLIENT_AUTH_REQUIRE:
 *   what an empty Certificate means.
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID for a client, before the handshake
 *   has completed, on a TLS 1.2 connection, on one driven through the
 *   message interface (QUIC forbids it, RFC 9001 section 4.4), on a context
 *   without ::GTLS_ContextConfig::post_handshake_auth, for another @p mode,
 *   while a request is outstanding, and once the client is authenticated;
 *   ::GTLS_ERR_UNSUPPORTED when the client did not offer
 *   `post_handshake_auth`, or ALPN selected `h2` (RFC 8740 section 3); a
 *   connection whose client may never be asked answers this at once and is
 *   unchanged; ::GTLS_ERR_LIMIT past ::GTLS_Limits::max_post_handshake_auth
 *   requests, or when the output has no room for the request (send what is
 *   waiting and call again); ::GTLS_ERR_CLOSED once either end has closed;
 *   ::GTLS_ERR_IO when the random source failed (nothing was sent);
 *   ::GTLS_ERR_FAILED.
 */
GTLS_API GTLS_Result gtls_conn_request_client_auth(GTLS_Conn * conn,
    GTLS_ClientAuthMode mode);

/** @brief 1 once the peer's close_notify has been received. */
GTLS_API int gtls_conn_peer_closed(const GTLS_Conn * conn);

/**
 * @brief The description of the fatal alert the peer sent, or 0.
 *
 * Set when the connection failed with ::GTLS_ERR_ALERT.
 */
GTLS_API unsigned gtls_conn_peer_alert(const GTLS_Conn * conn);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_RECORD_H */
