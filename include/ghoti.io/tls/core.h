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
 * @file core.h
 *
 * Result codes, alerts, limits, and the version this build reports.
 *
 * No function here, and no function in this library, formats key material
 * into a string. ::gtls_result_string returns one of a fixed set of static
 * strings. There is no `_dump` for a secret, a key share or a transcript.
 *
 * This library does no I/O and reads no clock. Everything that has to know
 * the time is handed a Unix second by its caller.
 */

#ifndef GHOTI_IO_GTLS_CORE_H
#define GHOTI_IO_GTLS_CORE_H

#include <ghoti.io/tls/allocator.h>
#include <ghoti.io/tls/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Result of an operation.
 *
 * Zero is success. ::GTLS_RESULT_COUNT closes the enum so a test can check
 * the string table is complete.
 *
 * The first nine are the suite's fixed vocabulary. The rest say *why* a
 * handshake was refused, because a caller that logs "handshake failed" cannot
 * tell an attack from a misconfiguration. Each refusal that must be sent to
 * the peer also sets an alert, see ::gtls_conn_alert.
 */
typedef enum {
  GTLS_OK = 0,                 ///< The operation succeeded.
  GTLS_ERR_IO,                 ///< The entropy source failed.
  GTLS_ERR_FORMAT,             ///< Well-formed bytes, but not something handled here.
  GTLS_ERR_UNSUPPORTED,        ///< A known feature that is not implemented.
  GTLS_ERR_LIMIT,              ///< A ::GTLS_Limits field was exceeded.
  GTLS_ERR_CORRUPT,            ///< The bytes are not a valid encoding.
  GTLS_ERR_OOM,                ///< The allocator returned NULL.
  GTLS_ERR_INVALID,            ///< A caller-supplied argument is wrong, or a call was out of order.
  GTLS_ERR_INTERNAL,           ///< The library's own invariant failed.
  GTLS_ERR_MISMATCH,           ///< A comparison, MAC or signature did not match.
  GTLS_ERR_PROTOCOL,           ///< The peer broke the protocol: a message out of order, an illegal value.
  GTLS_ERR_DOWNGRADE,          ///< ServerHello.random carried a downgrade sentinel.
  GTLS_ERR_FINISHED,           ///< The peer's Finished did not verify.
  GTLS_ERR_SIGNATURE,          ///< CertificateVerify (or a TLS 1.2 ServerKeyExchange) did not verify.
  GTLS_ERR_CERT_HOST,          ///< The certificate does not name the host that was dialed.
  GTLS_ERR_CERT_EXPIRED,       ///< A certificate on the only fitting path is past its notAfter.
  GTLS_ERR_CERT_NOT_YET_VALID, ///< A certificate on the only fitting path is before its notBefore.
  GTLS_ERR_CERT_ISSUER,        ///< No path leads to an anchor in the trust store.
  GTLS_ERR_CERT_PURPOSE,       ///< The leaf is not for the purpose this role needs of the peer: its extendedKeyUsage does not permit serverAuth (a server's) or clientAuth (a client's), or its keyUsage lacks digitalSignature; or a client's key can make none of the server's CertificateVerify schemes.
  GTLS_ERR_CERT_INVALID,       ///< A path to an anchor exists and policy refused it, or a signature on it failed.
  GTLS_ERR_FAILED,             ///< The connection has already failed; see ::gtls_conn_failure.
  GTLS_ERR_TRUNCATED,          ///< The stream ended without a close_notify: the peer may have been cut off.
  GTLS_ERR_CLOSED,             ///< The stream ended cleanly (close_notify), or this end has closed it; nothing more will come or go.
  GTLS_ERR_ALERT,              ///< The peer sent a fatal alert; see ::gtls_conn_peer_alert.
  GTLS_ERR_NO_COMMON,          ///< The server found no suite, group or signature scheme both ends accept.
  GTLS_ERR_ALPN,               ///< Both ends have ALPN lists and no protocol is in both.
  GTLS_ERR_EARLY_REJECTED,     ///< Early data was offered and the server did not accept it; see ::gtls_conn_early_status.
  GTLS_ERR_CERT_REQUIRED,      ///< A server that requires a client certificate was sent none (`certificate_required`).
  GTLS_ERR_POLICY,             ///< The caller's ::GTLS_PeerPolicyFn refused a peer's chain that the library's checks accepted (`access_denied`).
  GTLS_ERR_CERT_REVOKED,       ///< A certificate on the server's validated path is revoked, by a staple or by the caller's evidence (`certificate_revoked`); see ::gtls_conn_revocation.
  GTLS_ERR_CERT_STATUS,        ///< A stapled OCSP response is unsatisfactory, or a must-staple leaf came without a satisfactory one (`bad_certificate_status_response`), in every revocation mode.
  GTLS_ERR_CERT_UNCHECKED,     ///< Under ::GTLS_REVOCATION_HARD, a certificate in scope had no usable revocation evidence; or, in every revocation mode, ::GTLS_Limits::max_revocation_checks ran out before evidence that says a certificate is revoked was read (`certificate_unknown`).
  GTLS_ERR_SERVER_NAME,        ///< A server refused the client's server_name: one that matches none of its identities under ::GTLS_ContextConfig::strict_server_name (`unrecognized_name`), or none sent under ::GTLS_ContextConfig::require_server_name (`missing_extension`; `handshake_failure` under TLS 1.2).
  GTLS_RESULT_COUNT
} GTLS_Result;

/**
 * @brief Static description of a result code.
 *
 * The string is never NULL, never allocated, and never contains peer data.
 *
 * @param result The result code, including values outside the enum.
 * @return A static string.
 */
GTLS_API const char * gtls_result_string(GTLS_Result result);

/** @name Alert descriptions (RFC 8446 section 6)
 * The ones this library can ask a caller to send. 0 means none. */
/** @{ */
#define GTLS_ALERT_NONE 0u
#define GTLS_ALERT_UNEXPECTED_MESSAGE 10u
#define GTLS_ALERT_BAD_RECORD_MAC 20u
#define GTLS_ALERT_RECORD_OVERFLOW 22u
#define GTLS_ALERT_HANDSHAKE_FAILURE 40u
#define GTLS_ALERT_BAD_CERTIFICATE 42u
#define GTLS_ALERT_UNSUPPORTED_CERTIFICATE 43u
/** `certificate_revoked` (RFC 8446 section 6.2): a certificate on the peer's path was revoked by its issuer. */
#define GTLS_ALERT_CERTIFICATE_REVOKED 44u
#define GTLS_ALERT_CERTIFICATE_EXPIRED 45u
#define GTLS_ALERT_CERTIFICATE_UNKNOWN 46u
#define GTLS_ALERT_ILLEGAL_PARAMETER 47u
#define GTLS_ALERT_UNKNOWN_CA 48u
#define GTLS_ALERT_ACCESS_DENIED 49u
#define GTLS_ALERT_USER_CANCELED 90u
#define GTLS_ALERT_NO_RENEGOTIATION 100u
#define GTLS_ALERT_DECODE_ERROR 50u
#define GTLS_ALERT_DECRYPT_ERROR 51u
#define GTLS_ALERT_PROTOCOL_VERSION 70u
#define GTLS_ALERT_INTERNAL_ERROR 80u
#define GTLS_ALERT_MISSING_EXTENSION 109u
#define GTLS_ALERT_UNSUPPORTED_EXTENSION 110u
/**
 * `unrecognized_name` (RFC 6066 section 3): a server sends it, fatal, for a
 * server_name it does not recognize under
 * ::GTLS_ContextConfig::strict_server_name (RFC 9325 section 3.7).
 */
#define GTLS_ALERT_UNRECOGNIZED_NAME 112u
/**
 * `bad_certificate_status_response` (RFC 6066 section 8, RFC 8446 section
 * 6.2): a stapled OCSP response that was asked for and is not satisfactory.
 */
#define GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE 113u
#define GTLS_ALERT_CERTIFICATE_REQUIRED 116u
#define GTLS_ALERT_NO_APPLICATION_PROTOCOL 120u
/** @} */

/** Default for ::GTLS_Limits::max_handshake_message. */
#define GTLS_HANDSHAKE_MESSAGE_DEFAULT 262144u

/**
 * A limit of zero, for the fields below that say they take it.
 *
 * In a ::GTLS_Limits field 0 means "the default", so a caller who wants the
 * cap to be zero cannot write zero. For the nine fields that name this
 * constant, @c GTLS_LIMIT_ZERO (the largest 32-bit value) is resolved to a
 * real zero when a context is made: ::GTLS_Limits::max_record_padding,
 * ::GTLS_Limits::max_key_updates, ::GTLS_Limits::max_ticket_bytes,
 * ::GTLS_Limits::max_cookie_bytes, ::GTLS_Limits::max_early_data_bytes,
 * ::GTLS_Limits::max_early_skip_bytes, ::GTLS_Limits::max_empty_records,
 * ::GTLS_Limits::max_warning_alerts and ::GTLS_Limits::max_renegotiations.
 * That also means a cap of 4294967295
 * cannot be written for those nine (it is zero); no cap that large is
 * useful, since each is bounded by a smaller wire field or by what a peer
 * can be allowed to repeat. In every other field the
 * value is an ordinary one. Most have no use for a zero (a handshake with no
 * messages). ::GTLS_Limits::max_tickets does, but only as a way to make every
 * client that offers a ticket fatal, which is not what "no resumption" means:
 * that is a server with no ticket keys or a ::GTLS_ContextConfig::ticket_count
 * of 0, and a client that never offers a session.
 */
#define GTLS_LIMIT_ZERO 0xffffffffu

/**
 * @brief Caps on quantities a peer can ask the library to spend.
 *
 * NULL at a call means these defaults, and 0 in a field means that field's
 * default. A cap reached is ::GTLS_ERR_LIMIT, never a truncation. To ask for
 * a cap of zero where zero is meaningful, write ::GTLS_LIMIT_ZERO.
 */
typedef struct GTLS_Limits {
  /**
   * Largest handshake message body, in bytes. The reassembly buffer never
   * grows past this plus the 4-byte header. Default
   * ::GTLS_HANDSHAKE_MESSAGE_DEFAULT: ten certificates of 16 KiB with room.
   */
  uint32_t max_handshake_message;
  /**
   * Most bytes of handshake messages one connection accepts in all,
   * counting every message before the handshake completes. Default 1 MiB.
   */
  uint32_t max_handshake_total;
  /** Most entries in a Certificate's list. Default 10. */
  uint32_t max_certificates;
  /**
   * Largest single certificate, in bytes. Default 16384. A certificate signed
   * with SLH-DSA is its signature and about 400 bytes: 8 KB for the smallest
   * set, 17 to 50 KB for the others, so a peer that may present one needs this
   * raised (65536 takes every set, being the largest certificate
   * `certificate` reads). Under the default such a certificate is
   * ::GTLS_ERR_LIMIT. A chain of them is also bounded by
   * ::GTLS_Limits::max_handshake_message, whose default of 262144 takes five
   * of the largest, and on the sending side by
   * ::GTLS_Limits::max_output_bytes, whose default takes one.
   */
  uint32_t max_certificate_bytes;
  /** Most extensions in one message. Default 32. */
  uint32_t max_extensions;
  /**
   * Largest CertificateVerify or ServerKeyExchange signature this end takes
   * from its peer, in bytes. Default 8192. A scheme none of whose signatures
   * can fit is not asked for: it is left out of a client's
   * `signature_algorithms` and of a server's CertificateRequest, though not
   * out of what either end signs with itself, nor out of the schemes it takes
   * for certificate signatures (`signature_algorithms_cert`, which a client
   * then sends). A server's TLS 1.2 CertificateRequest is the exception: it
   * has one list, for the client's CertificateVerify and its chain alike
   * (RFC 5246 sections 7.4.4 and 7.4.6), and lists what a CertificateVerify
   * may use. A limit that drops a scheme from it therefore also asks a 1.2
   * client for no certificate signed with that scheme, and one that follows
   * the list sends none. Only a limit under 131 bytes drops a classical
   * scheme (the longest of the shortest signatures, RSA-PSS with SHA-512, is
   * 130). The ML-DSA signatures are 2420, 3309 and 4627 bytes and
   * Ed25519's 64. The SLH-DSA ones (off unless listed) are 7856 (128s), 17088
   * (128f), 16224 (192s), 35664 (192f), 29792 (256s) and 49856 (256f) bytes,
   * so under the default only the two 128s schemes can be asked for, and
   * 65536 takes all twelve. A limit that leaves a client, or a server that asks for
   * certificates, no scheme a peer could sign with is ::GTLS_ERR_LIMIT when
   * the context is made. An RSA or ECDSA signature's length depends on the
   * peer's key, so those schemes are asked for wherever some key would fit,
   * and a signature past the limit is ::GTLS_ERR_LIMIT when it arrives.
   */
  uint32_t max_signature_bytes;
  /**
   * Largest NewSessionTicket ticket a client keeps, in bytes, and largest
   * identity in a ClientHello's `pre_shared_key` a server will try to open.
   * Neither is an error when exceeded: a client counts a larger ticket
   * and discards it, and a server passes over a larger identity as not its
   * own (the handshake is a full one). Default 16384. A server with ticket
   * keys needs at least the largest ticket it seals for a session without a
   * client identity (::GTLS_ERR_LIMIT at context creation otherwise). A
   * ticket that carries a client's certificate is as long as the certificate
   * makes it: one longer than this limit, or than the 65535 bytes a
   * NewSessionTicket can carry, is withheld for that connection
   * (::gtls_conn_ticket_withheld), never sent and never an error.
   * ::GTLS_LIMIT_ZERO: a client keeps no ticket and a server tries no
   * identity, so nothing resumes; a server with ticket keys is refused as
   * above.
   */
  uint32_t max_ticket_bytes;
  /** Largest cookie a HelloRetryRequest may ask to be echoed. Default 1024. ::GTLS_LIMIT_ZERO: a HelloRetryRequest that carries a cookie is ::GTLS_ERR_LIMIT. */
  uint32_t max_cookie_bytes;
  /**
   * Most post-handshake NewSessionTicket messages one connection accepts,
   * and most identities a ClientHello's `pre_shared_key` may offer to a
   * server (more is fatal on either side). Default 16. There is no zero (see
   * ::GTLS_LIMIT_ZERO).
   */
  uint32_t max_tickets;
  /**
   * Most bytes of output a connection holds unconsumed, per epoch. Default
   * 65536. An identity whose Certificate message does not fit, as a chain of
   * two SLH-DSA-256f certificates does not, is ::GTLS_ERR_LIMIT when the
   * context is made.
   */
  uint32_t max_output_bytes;
  /**
   * Largest ClientHello a server accepts, body only. Default 16384, which is
   * more than any browser sends (a post-quantum key share is about 1.2 KiB).
   * A server context refuses a value above 65536, the most a ClientHello
   * can come to.
   */
  uint32_t max_client_hello;
  /**
   * Records one key protects before the sending side must update it (a
   * KeyUpdate is sent by itself when the next record would reach the cap).
   * RFC 8446 section 5.5 puts the AES-GCM limit at 2^24.5 full records.
   * Default 2^24.
   */
  uint32_t max_records_per_key;
  /** Most bytes of zero padding accepted inside one received record. Default 16384. ::GTLS_LIMIT_ZERO: a record with any padding is ::GTLS_ERR_LIMIT. */
  uint32_t max_record_padding;
  /**
   * Most bytes of decrypted application data a connection holds unread. When
   * the buffer is full ::gtls_conn_stream_feed stops taking bytes until the
   * caller reads. Default 65536.
   */
  uint32_t max_app_buffer;
  /**
   * Most KeyUpdate messages accepted in a row. Application data with content
   * ends the run; nothing else does (an empty record between them does not,
   * or empty records would launder a flood). Default 65536.
   * ::GTLS_LIMIT_ZERO: the first KeyUpdate received is ::GTLS_ERR_LIMIT.
   */
  uint32_t max_key_updates;
  /**
   * Most plaintext bytes of a client's early-data records a server discards
   * without reading them, after a ClientHello that offered `early_data` and
   * does not accept it (RFC 8446 section 4.2.10). A record costs its body less
   * the 17 bytes of inner type and tag (one byte, at least), which is what the
   * allowances count; the budget is this or the context's ::GTLS_ContextConfig::max_early_data,
   * whichever is larger. Past it the connection fails with ::GTLS_ERR_LIMIT.
   * Default 16384 plus the record overhead (16384 + 256 + 5). ::GTLS_LIMIT_ZERO:
   * the first skipped record that costs anything is ::GTLS_ERR_LIMIT, unless
   * the context's allowance covers it.
   */
  uint32_t max_early_skip_bytes;
  /**
   * Most early data a context may allow: a server's tickets carry at most
   * this as `max_early_data_size`, and a client holds at most this many bytes
   * it has sent as early data until the server's answer is known. A context
   * whose @c max_early_data is above it is ::GTLS_ERR_LIMIT. Default 16384.
   * ::GTLS_LIMIT_ZERO: no context may allow any early data.
   */
  uint32_t max_early_data_bytes;
  /**
   * Most zero-length application-data records accepted in a row. Such a
   * record costs the receiver a decryption and moves nothing forward, so a
   * run of them is a flood. Application data with content ends the run;
   * nothing else does (a KeyUpdate, an alert or any other record between
   * them does not).
   * Past the cap the connection fails with ::GTLS_ERR_LIMIT and
   * `unexpected_message`. Default 32. ::GTLS_LIMIT_ZERO: the first empty
   * application-data record is ::GTLS_ERR_LIMIT.
   */
  uint32_t max_empty_records;
  /**
   * Most warning alerts one connection ignores in all. Under TLS 1.3 that
   * is `user_canceled`, the only alert that is neither a closure nor fatal.
   * Under TLS 1.2 it is every warning-level alert whose type may be a
   * warning (`user_canceled`, `unrecognized_name`, and the certificate
   * complaints `bad_certificate`, `unsupported_certificate`,
   * `certificate_revoked`, `certificate_expired` and
   * `certificate_unknown`), whether it comes in the clear during the
   * handshake or under the keys after it. Past the cap the connection fails
   * with ::GTLS_ERR_LIMIT and `unexpected_message`. Default 4.
   * ::GTLS_LIMIT_ZERO: the first ignored warning is ::GTLS_ERR_LIMIT.
   */
  uint32_t max_warning_alerts;
  /**
   * Most requests to renegotiate one TLS 1.2 connection refuses. Nothing
   * here renegotiates. After the handshake a client answers a HelloRequest
   * with a warning-level `no_renegotiation` and carries on (RFC 5746
   * section 4.2), and a server answers a ClientHello the same way,
   * discarding it unread; each is a refused attempt, counted against this
   * cap and reported by ::gtls_conn_renegotiation_attempts. After this end
   * has sent `close_notify` (::gtls_conn_close) one is still counted, and
   * no warning is sent. During a 1.2 handshake, once the ServerHello has
   * settled the version, a client ignores a HelloRequest in every state
   * (RFC 5246 section 7.4.1.1): that is no attempt, but the ones ignored
   * have a cap of their own, this same number. Before the ServerHello a
   * HelloRequest is `unexpected_message`, as under TLS 1.3, and counts
   * nowhere. Past a cap the connection fails with ::GTLS_ERR_LIMIT and
   * `unexpected_message`. Default 4. ::GTLS_LIMIT_ZERO: the first
   * HelloRequest, or at a server the first ClientHello after the handshake,
   * is ::GTLS_ERR_LIMIT.
   */
  uint32_t max_renegotiations;
  /**
   * Most distinguished names a client accepts in a CertificateRequest's
   * `certificate_authorities` list, under either version (RFC 8446 section
   * 4.2.4, RFC 5246 section 7.4.4). More is ::GTLS_ERR_LIMIT and
   * `decode_error`, never a list read in part. The list is at most 65535
   * bytes on the wire, which ordinary names fill at well under the default.
   * A server never reads a CertificateRequest, so this binds clients only:
   * under TLS 1.3, which a client answers (a TLS 1.2 client still refuses
   * every CertificateRequest unread, so none of the three caps binds it).
   * Default 1024. There is no zero.
   */
  uint32_t max_ca_names;
  /**
   * Largest single distinguished name a client accepts in a
   * CertificateRequest's `certificate_authorities` list, in bytes. Larger is
   * ::GTLS_ERR_LIMIT and `decode_error`. Default 4096. There is no zero.
   * TLS 1.3 only, as ::GTLS_Limits::max_ca_names.
   */
  uint32_t max_ca_name_bytes;
  /**
   * Most entries a client accepts in a TLS 1.3 CertificateRequest's
   * `oid_filters` extension (RFC 8446 section 4.2.5). More is
   * ::GTLS_ERR_LIMIT and `decode_error`. Each entry's OID is at most 255
   * bytes by the wire, and its values are read only for keyUsage and
   * extendedKeyUsage, once each, so no byte cap is kept beside this one.
   * Default 32. There is no zero.
   */
  uint32_t max_oid_filters;
  /**
   * Most post-handshake CertificateRequests (RFC 8446 section 4.6.2) one TLS
   * 1.3 connection takes part in: a server sends at most this many
   * (::gtls_conn_request_client_auth is ::GTLS_ERR_LIMIT past it), and a
   * client answers at most this many (one more is ::GTLS_ERR_LIMIT and
   * `unexpected_message`). Each costs a client a signature, so a server
   * cannot make it sign without end. Binds only a connection whose context
   * sets ::GTLS_ContextConfig::post_handshake_auth. Default 16. There is no
   * zero: a context that wants none leaves post_handshake_auth unset.
   */
  uint32_t max_post_handshake_auth;
  /**
   * Largest stapled OCSP response accepted, in bytes: the `OCSPResponse` of a
   * TLS 1.2 CertificateStatus message, or of a TLS 1.3 CertificateEntry's
   * `status_request` extension (RFC 6066 section 8, RFC 8446 section
   * 4.4.2.1). Larger is ::GTLS_ERR_LIMIT and `decode_error`. The wire allows
   * 16 MiB; a response with a responder certificate in it is typically 1.5 to
   * 5 KB; signed with ML-DSA-87, with the responder's and its issuer's
   * certificates in it, about 20 KB; signed with SLH-DSA, from 8 KB to about
   * 100 KB with a responder certificate, and one past 65527 bytes cannot be
   * stapled under TLS 1.3. Default 32768. There is no zero: an empty
   * response is malformed.
   */
  uint32_t max_status_response_bytes;
  /**
   * Most stapled OCSP responses accepted in one TLS 1.3 Certificate message
   * (one per CertificateEntry at most). More is ::GTLS_ERR_LIMIT and
   * `decode_error`. 0 (the default, which ::gtls_limits_default leaves in
   * place) means the value of ::GTLS_Limits::max_certificates as set, so
   * that a full chain may carry a staple for every certificate, however far
   * that cap is raised. There is no zero.
   */
  uint32_t max_status_responses;
  /**
   * Most signature verifications that checking revocation may spend in one
   * handshake: stapled responses, entries of a revocation store on their
   * first use, and the certificates of delegated OCSP responders. A hostile
   * path as long as ::GTLS_Limits::max_certificates allows, each certificate
   * with a staple from a delegated responder, would otherwise cost about
   * three verifications per certificate. Default 64. There is no zero. It is
   * spent by a client's revocation check of the server's path (see
   * ::GTLS_ContextConfig::revocation_mode). A certificate whose evidence
   * would pass it is left unchecked (::GCERT_REVOCATION_LIMIT), never read
   * as checked: soft mode goes on, hard mode refuses.
   */
  uint32_t max_revocation_checks;
  /**
   * Most bytes of revocation answers one connection copies in from the
   * caller while its handshake is suspended (::gtls_conn_revocation_answer),
   * all of them together. An answer that would pass it is ::GTLS_ERR_LIMIT
   * and its want is marked unavailable, as for an answer over its own bound.
   * A path can name three things to fetch for each certificate, and a
   * server's client chooses the chain, so each answer's bound alone does not
   * bound the whole. Default 64 MiB (one CRL at certificate's default
   * bound). There is no zero.
   */
  uint32_t max_revocation_answer_bytes;
} GTLS_Limits;

/**
 * @brief Fill in the default limits.
 *
 * @param limits Structure to populate. NULL is ignored.
 */
GTLS_API void gtls_limits_default(GTLS_Limits * limits);

/**
 * @brief This build's version, as the string the Makefile generated.
 *
 * @return A static string, never NULL.
 */
GTLS_API const char * gtls_version_string(void);

/**
 * @brief This build's version, packed as ::GTLS_MAKE_VERSION packs it.
 *
 * @return `(major << 16) | (minor << 8) | patch`.
 */
GTLS_API unsigned gtls_version_number(void);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GTLS_CORE_H */
