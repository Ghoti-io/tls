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
 * @file msg_internal.h
 *
 * Handshake messages: a bounded byte buffer, a bounds-checked reader, the
 * ClientHello builder, and a parser for each message a TLS 1.3 client can
 * receive (RFC 8446 section 4).
 *
 * Every parser takes the message body without its 4-byte header, writes its
 * result only on success, and points into its input rather than copying. A
 * length that runs past the end of the data, a vector outside its stated
 * bounds, or trailing bytes is ::GTLS_ERR_CORRUPT; a duplicate extension is
 * ::GTLS_ERR_PROTOCOL; a peer-controlled size past a ::GTLS_Limits cap is
 * ::GTLS_ERR_LIMIT.
 */

#ifndef GHOTI_IO_GTLS_SRC_MSG_MSG_INTERNAL_H
#define GHOTI_IO_GTLS_SRC_MSG_MSG_INTERNAL_H

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/context.h>
#include <ghoti.io/tls/core.h>

#include <stddef.h>
#include <stdint.h>

/* Handshake message types, RFC 8446 section 4, and the TLS 1.2 ones of
 * RFC 5246 section 7.4. */
#define GTLS_HS_HELLO_REQUEST 0u
#define GTLS_HS_CLIENT_HELLO 1u
#define GTLS_HS_SERVER_HELLO 2u
#define GTLS_HS_NEW_SESSION_TICKET 4u
#define GTLS_HS_END_OF_EARLY_DATA 5u
#define GTLS_HS_ENCRYPTED_EXTENSIONS 8u
#define GTLS_HS_CERTIFICATE 11u
#define GTLS_HS_SERVER_KEY_EXCHANGE 12u
#define GTLS_HS_CERTIFICATE_REQUEST 13u
#define GTLS_HS_SERVER_HELLO_DONE 14u
#define GTLS_HS_CERTIFICATE_VERIFY 15u
#define GTLS_HS_CLIENT_KEY_EXCHANGE 16u
#define GTLS_HS_FINISHED 20u
#define GTLS_HS_CERTIFICATE_STATUS 22u
#define GTLS_HS_KEY_UPDATE 24u
#define GTLS_HS_MESSAGE_HASH 254u

/* Extension types, RFC 8446 section 4.2 and the registry. */
#define GTLS_EXT_SERVER_NAME 0u
#define GTLS_EXT_MAX_FRAGMENT_LENGTH 1u
#define GTLS_EXT_STATUS_REQUEST 5u
#define GTLS_EXT_SUPPORTED_GROUPS 10u
#define GTLS_EXT_EC_POINT_FORMATS 11u
#define GTLS_EXT_SIGNATURE_ALGORITHMS 13u
#define GTLS_EXT_USE_SRTP 14u
#define GTLS_EXT_HEARTBEAT 15u
#define GTLS_EXT_ALPN 16u
/* status_request_v2 (RFC 6961): named so that tests can send it. Nothing
 * reads it; RFC 8446 section 4.4.2.1 deprecates it and forbids a TLS 1.3
 * server to act on it, and a TLS 1.2 server here passes it over too. */
#define GTLS_EXT_STATUS_REQUEST_V2 17u
#define GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP 18u
#define GTLS_EXT_CLIENT_CERT_TYPE 19u
#define GTLS_EXT_SERVER_CERT_TYPE 20u
#define GTLS_EXT_PADDING 21u
#define GTLS_EXT_EXTENDED_MASTER_SECRET 23u
#define GTLS_EXT_SESSION_TICKET 35u
#define GTLS_EXT_RECORD_SIZE_LIMIT 28u
#define GTLS_EXT_PRE_SHARED_KEY 41u
#define GTLS_EXT_EARLY_DATA 42u
#define GTLS_EXT_SUPPORTED_VERSIONS 43u
#define GTLS_EXT_COOKIE 44u
#define GTLS_EXT_PSK_KEY_EXCHANGE_MODES 45u
#define GTLS_EXT_CERTIFICATE_AUTHORITIES 47u
#define GTLS_EXT_OID_FILTERS 48u
#define GTLS_EXT_POST_HANDSHAKE_AUTH 49u
#define GTLS_EXT_SIGNATURE_ALGORITHMS_CERT 50u
#define GTLS_EXT_KEY_SHARE 51u
#define GTLS_EXT_RENEGOTIATION_INFO 0xff01u

/** ECCurveType named_curve (RFC 8422 section 5.4), the only one built. */
#define GTLS_CURVE_TYPE_NAMED 3u
/** ECPointFormat uncompressed (RFC 8422 section 5.1.2), the only one built. */
#define GTLS_POINT_FORMAT_UNCOMPRESSED 0u

/** The most extensions one message is parsed with, whatever the limit says. */
#define GTLS_EXT_MAX 64u

/** The most certificates one Certificate message is parsed with. */
#define GTLS_CERT_MAX 32u

/**
 * A longest ECDH public key or (EC)DHE shared secret: a P-384 point in
 * uncompressed form. A hybrid group's shared secret, at most 80 bytes, fits
 * too.
 */
#define GTLS_KX_MAX 97u

/**
 * A longest key_share entry this library builds or reads as its own group's:
 * a SecP384r1MLKEM1024 share of either side, an uncompressed P-384 point and
 * an ML-KEM-1024 encapsulation key or ciphertext, 1568 bytes each (RFC 10024
 * sections 4.1 and 4.2).
 */
#define GTLS_SHARE_MAX (97u + 1568u)

/* ------------------------------------------------------------------ buffer */

/**
 * A growing byte buffer with a ceiling. The first failure is remembered in
 * @p err and every later append is a no-op, so a builder can write a whole
 * message and look once at the end.
 */
typedef struct GTLS_Buf {
  unsigned char * data;
  size_t len;
  size_t cap;
  size_t max;
  const GTLS_Allocator * allocator;
  GTLS_Result err;
} GTLS_Buf;

void gtls_buf_init(GTLS_Buf * b, const GTLS_Allocator * allocator, size_t max);
void gtls_buf_free(GTLS_Buf * b);
GTLS_Result gtls_buf_append(GTLS_Buf * b, const void * data, size_t n);
/**
 * Make room for @p n bytes at once, zeroed, so that what is kept in the buffer
 * is never moved to a larger block by a growth (which would leave the old block
 * freed with the bytes still in it). ::GTLS_ERR_LIMIT past the buffer's maximum.
 */
GTLS_Result gtls_buf_reserve(GTLS_Buf * b, size_t n);
void gtls_buf_u8(GTLS_Buf * b, unsigned v);
void gtls_buf_u16(GTLS_Buf * b, unsigned v);
void gtls_buf_u24(GTLS_Buf * b, unsigned v);
/** Drop the first @p n bytes, keeping the rest. */
void gtls_buf_consume(GTLS_Buf * b, size_t n);
/** Reserve a length field of @p width bytes; returns its offset. */
size_t gtls_buf_begin(GTLS_Buf * b, unsigned width);
/** Fill the length field made by ::gtls_buf_begin with what follows it. */
void gtls_buf_end(GTLS_Buf * b, size_t offset, unsigned width);

/* ------------------------------------------------------------------ reader */

typedef struct GTLS_Reader {
  const unsigned char * p;
  size_t len;
  size_t pos;
} GTLS_Reader;

void gtls_reader_init(GTLS_Reader * r, const void * data, size_t len);
size_t gtls_reader_left(const GTLS_Reader * r);
GTLS_Result gtls_reader_u8(GTLS_Reader * r, unsigned * v);
GTLS_Result gtls_reader_u16(GTLS_Reader * r, unsigned * v);
GTLS_Result gtls_reader_u24(GTLS_Reader * r, unsigned * v);
GTLS_Result gtls_reader_bytes(GTLS_Reader * r, size_t n,
    const unsigned char ** out);
/**
 * A vector with a @p width-byte length prefix, @p min to @p max bytes long
 * (@p max 0 means no upper bound but the prefix). @p sub reads its contents.
 */
GTLS_Result gtls_reader_vector(GTLS_Reader * r, unsigned width, size_t min,
    size_t max, GTLS_Reader * sub);
/** ::GTLS_OK if nothing is left, ::GTLS_ERR_CORRUPT otherwise. */
GTLS_Result gtls_reader_end(const GTLS_Reader * r);

/* -------------------------------------------------------------- extensions */

typedef struct GTLS_Ext {
  uint16_t type;
  const unsigned char * data;
  size_t len;
} GTLS_Ext;

/**
 * Read an extension block (a 2-byte length, then extensions) into @p out.
 * More than @p max_ext, or ::GTLS_EXT_MAX, is ::GTLS_ERR_LIMIT; two of one
 * type is ::GTLS_ERR_PROTOCOL.
 */
GTLS_Result gtls_msg_extensions(GTLS_Reader * r, uint32_t max_ext,
    GTLS_Ext * out, size_t * count);

/** The extension of @p type among @p count, or NULL. */
const GTLS_Ext * gtls_msg_find_ext(const GTLS_Ext * exts, size_t count,
    unsigned type);

/* ------------------------------------------------------------- ClientHello */

/** The fixed-size and vector parts of a ClientHello, as views. */
typedef struct GTLS_ClientHello {
  unsigned legacy_version;
  const unsigned char * random;     /* 32 bytes */
  const unsigned char * session_id;
  size_t session_id_len;
  const unsigned char * suites;     /* 2 bytes each */
  size_t suites_len;
  const unsigned char * compression; /* legacy_compression_methods */
  size_t compression_len;
  size_t prefix_len;                /* body bytes before the extension block */
  GTLS_Ext exts[GTLS_EXT_MAX];
  size_t ext_count;
} GTLS_ClientHello;

/** One key share to offer or send. @p pub is the key_exchange field as sent. */
typedef struct GTLS_KeyShare {
  uint16_t group;
  unsigned char pub[GTLS_SHARE_MAX];
  size_t pub_len;
} GTLS_KeyShare;

/**
 * A pre_shared_key to offer in a ClientHello (RFC 8446 section 4.2.11): one
 * identity, its obfuscated age, and the length of its binder. The builder
 * writes the binder as zeros and it is the last @p binder_len bytes of the
 * message; the caller computes the real one over the message cut before the
 * binders list (::GTLS_PSK_BINDERS_TAIL bytes plus the binder) and writes it
 * in place. psk_key_exchange_modes (psk_dhe_ke) is written in every hello
 * that offers TLS 1.3, with an offer or without.
 */
typedef struct GTLS_PskParams {
  const unsigned char * identity;
  size_t identity_len;
  uint32_t obfuscated_age;
  size_t binder_len;
} GTLS_PskParams;

/** Bytes at the end of a ClientHello that offered a PSK and are not truncated away: the binders list's length (2) and the binder's (1), plus the binder itself. */
#define GTLS_PSK_BINDERS_TAIL(binder_len) (2u + 1u + (size_t)(binder_len))

/**
 * Everything a first ClientHello is built from. Its shape follows
 * @p versions:
 *
 * - TLS 1.3 only: the TLS 1.3 suites, supported_versions {0x0304} and the
 *   key share (@p share, then @p share2 when it is not NULL);
 * - TLS 1.3 and 1.2: the same, with the TLS 1.2 suites after the 1.3 ones,
 *   supported_versions {0x0304, 0x0303}, and ec_point_formats
 *   {uncompressed}, an empty extended_master_secret and an empty
 *   renegotiation_info after the key share, then session_ticket (RFC 5077
 *   section 3.2: holding @p ticket, or empty) when @p session_ticket is set;
 * - TLS 1.2 only: the TLS 1.2 suites and those extensions, with no
 *   supported_versions, key share, PSK or early data (a PSK or early data is
 *   ::GTLS_ERR_INVALID).
 *
 * Both shapes with 1.3 then carry psk_key_exchange_modes {psk_dhe_ke}, so
 * that a server may send tickets (RFC 8446 section 4.2.9).
 *
 * session_ticket needs 1.2 among the versions, and a ticket in it is never
 * offered beside a PSK (::GTLS_ERR_INVALID).
 *
 * status_request (RFC 6066 section 8: ocsp, an empty responder_id_list and
 * no request_extensions) follows server_name when @p status_request is set,
 * in every shape.
 *
 * signature_algorithms_cert follows signature_algorithms when
 * @p sig_alg_cert_count is not 0. An empty post_handshake_auth comes after
 * early_data when @p post_handshake_auth is set, which needs 1.3 among the
 * versions (::GTLS_ERR_INVALID otherwise). Padding and then pre_shared_key
 * end every shape.
 */
typedef struct GTLS_HelloParams {
  unsigned versions;                /* GTLS_VERSION_* mask, not 0 */
  unsigned char random[32];
  unsigned char session_id[32];
  size_t session_id_len;            /* 0 to 32 */
  const GTLS_Suite * suites;        /* TLS 1.3; needed when 1.3 is offered */
  size_t suite_count;
  const GTLS_Tls12Suite * tls12_suites; /* needed when 1.2 is offered */
  size_t tls12_suite_count;
  const char * host;                /* SNI; NULL for none */
  size_t host_len;
  const unsigned char * alpn;       /* ProtocolNameList contents */
  size_t alpn_len;
  const GTLS_Group * groups;
  size_t group_count;
  const GCERT_SigScheme * sig_algs;
  size_t sig_alg_count;
  const GCERT_SigScheme * sig_algs_cert; /* signature_algorithms_cert; NULL with 0: not sent */
  size_t sig_alg_cert_count;
  GTLS_KeyShare share;              /* TLS 1.3 only */
  const GTLS_KeyShare * share2;     /* TLS 1.3: a second share, after @p share; NULL for none */
  const GTLS_PskParams * psk;       /* a session to resume, or NULL */
  int early_data;                   /* offer early_data (section 4.2.10); needs a psk */
  int session_ticket;               /* TLS 1.2: write session_ticket */
  const unsigned char * ticket;     /* ... holding the ticket of a session to resume (RFC 5077); NULL with 0 for an empty one */
  size_t ticket_len;                /* at most 65535 */
  int post_handshake_auth;          /* offer post_handshake_auth (RFC 8446 section 4.2.6); needs TLS 1.3 */
  int status_request;               /* offer status_request (RFC 6066 section 8): ocsp, no responders, no extensions */
} GTLS_HelloParams;

/** Build a whole ClientHello message, header included, into @p out. */
GTLS_Result gtls_msg_build_client_hello(const GTLS_HelloParams * params,
    GTLS_Buf * out);

/** Parse a ClientHello body. */
GTLS_Result gtls_msg_parse_client_hello(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_ClientHello * out);

/**
 * As ::gtls_msg_retry_client_hello, with the pre_shared_key the first hello
 * carried replaced by @p psk (a new age, a binder to be recomputed over the
 * second hello's transcript) or, when @p psk is NULL, dropped (the
 * HelloRetryRequest chose a suite whose hash the PSK does not fit).
 */
GTLS_Result gtls_msg_retry_client_hello_psk(const void * hello1, size_t hello1_len,
    const GTLS_KeyShare * share, const void * cookie, size_t cookie_len,
    const GTLS_PskParams * psk, const GTLS_Limits * limits, GTLS_Buf * out);

/**
 * Build the second ClientHello from the first (RFC 8446 section 4.1.2): the
 * same, with the key_share replaced by @p share when it is not NULL, a cookie
 * extension carrying @p cookie when @p cookie_len is not 0, and the padding
 * recomputed. @p hello1 is the whole first message, header included.
 *
 * The cookie goes before psk_key_exchange_modes when that extension is there
 * and at the end otherwise; the extension order is otherwise unchanged.
 */
GTLS_Result gtls_msg_retry_client_hello(const void * hello1, size_t hello1_len,
    const GTLS_KeyShare * share, const void * cookie, size_t cookie_len,
    const GTLS_Limits * limits, GTLS_Buf * out);

/* ------------------------------------------------------------- ServerHello */

#define GTLS_SH_FLAG_VERSION 0x01u
#define GTLS_SH_FLAG_KEY_SHARE 0x02u
#define GTLS_SH_FLAG_COOKIE 0x04u
#define GTLS_SH_FLAG_PSK 0x08u
#define GTLS_SH_FLAG_UNKNOWN 0x10u
/* Extensions a TLS 1.2 ServerHello may carry. The parser records them and
 * their bodies and judges nothing: which are allowed, and in what form, is
 * the version's to say. */
#define GTLS_SH_FLAG_EMS 0x20u
#define GTLS_SH_FLAG_RENEGOTIATION 0x40u
#define GTLS_SH_FLAG_POINT_FORMATS 0x80u
#define GTLS_SH_FLAG_ALPN 0x100u
#define GTLS_SH_FLAG_SERVER_NAME 0x200u
#define GTLS_SH_FLAG_SESSION_TICKET 0x400u
/** status_request (RFC 6066 section 8): its body is ::gtls_msg_parse_sh_status_request's to judge. */
#define GTLS_SH_FLAG_STATUS_REQUEST 0x800u
/** The flags of extensions that only a TLS 1.2 ServerHello may carry; under 1.3 they are unsupported_extension. */
#define GTLS_SH_FLAGS_TLS12 (GTLS_SH_FLAG_EMS | GTLS_SH_FLAG_RENEGOTIATION | \
    GTLS_SH_FLAG_POINT_FORMATS | GTLS_SH_FLAG_ALPN | GTLS_SH_FLAG_SERVER_NAME | \
    GTLS_SH_FLAG_SESSION_TICKET | GTLS_SH_FLAG_STATUS_REQUEST)

/** A ServerHello or a HelloRetryRequest; @p is_hrr says which. */
typedef struct GTLS_ServerHello {
  int is_hrr;
  unsigned legacy_version;
  const unsigned char * random;     /* 32 bytes */
  const unsigned char * session_id;
  size_t session_id_len;
  unsigned suite;
  unsigned compression;
  unsigned flags;                   /* GTLS_SH_FLAG_* */
  unsigned selected_version;
  unsigned group;                   /* key_share: the group chosen */
  const unsigned char * key_exchange; /* the server's share; unused in an HRR */
  size_t key_exchange_len;
  const unsigned char * cookie;
  size_t cookie_len;
  unsigned unknown_exts[GTLS_EXT_MAX]; /* every extension type this parser does not name, in order
                                       (GTLS_SH_FLAG_UNKNOWN); a 1.2-only one is named and flagged
                                       (GTLS_SH_FLAGS_TLS12) instead */
  size_t unknown_count;
  unsigned psk_identity;            /* pre_shared_key: the identity selected */
  /* The bodies of the TLS 1.2 extensions, as received, for the flags above. */
  const unsigned char * ems;
  size_t ems_len;
  const unsigned char * renegotiation;
  size_t renegotiation_len;
  const unsigned char * point_formats;
  size_t point_formats_len;
  const unsigned char * alpn;
  size_t alpn_len;
  const unsigned char * server_name;
  size_t server_name_len;
  const unsigned char * session_ticket;
  size_t session_ticket_len;
  const unsigned char * status_request;
  size_t status_request_len;
} GTLS_ServerHello;

/** 1 when @p random is the fixed value that marks a HelloRetryRequest. */
int gtls_msg_is_hrr_random(const unsigned char * random);

/** 1 when @p random ends in a downgrade sentinel, 2 for TLS 1.2's, 3 for 1.1's. */
int gtls_msg_downgrade_sentinel(const unsigned char * random);

GTLS_Result gtls_msg_parse_server_hello(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_ServerHello * out);

/**
 * A TLS 1.2 ServerHello's status_request (RFC 6066 section 8): the server
 * will send a CertificateStatus, and the extension_data is empty. A body is
 * ::GTLS_ERR_CORRUPT (`decode_error`). Whether one was asked for is the
 * caller's to say.
 */
GTLS_Result gtls_msg_parse_sh_status_request(const unsigned char * data, size_t len);

/* -------------------------------------------------- EncryptedExtensions etc. */

typedef struct GTLS_EncryptedExtensions {
  GTLS_Ext exts[GTLS_EXT_MAX];
  size_t ext_count;
  int has_alpn;
  const unsigned char * alpn;       /* the one protocol name */
  size_t alpn_len;
  int has_server_name;
  int has_early_data;               /* early_data (empty), the server's acceptance */
} GTLS_EncryptedExtensions;

GTLS_Result gtls_msg_parse_encrypted_extensions(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_EncryptedExtensions * out);

/**
 * An ALPN extension body as a server answers it (RFC 7301 section 3.1): a
 * ProtocolNameList holding exactly one name of 1 to 255 bytes, else
 * ::GTLS_ERR_CORRUPT. The name is a view into @p data.
 */
GTLS_Result gtls_msg_parse_alpn_answer(const unsigned char * data, size_t len,
    const unsigned char ** name, size_t * name_len);

/**
 * ec_point_formats (RFC 8422 section 5.1.2): a one-byte-length list of 1 to
 * 255 formats, else ::GTLS_ERR_CORRUPT. @p has_uncompressed is set when
 * uncompressed (0) is in it.
 */
GTLS_Result gtls_msg_parse_point_formats(const unsigned char * data,
    size_t len, int * has_uncompressed);

/**
 * A Certificate of either version, as views into the message. The entry
 * fields are TLS 1.3's (RFC 8446 section 4.4.2) and stay zero under 1.2.
 */
typedef struct GTLS_CertificateMsg {
  const unsigned char * context;
  size_t context_len;
  const unsigned char * der[GTLS_CERT_MAX];
  size_t der_len[GTLS_CERT_MAX];
  size_t count;
  int has_entry_extensions;         /* some entry's extension block is not empty */
  /* Per entry: the OCSPResponse of its status_request (RFC 8446 section
   * 4.4.2.1), 1 to max_status_response_bytes bytes, or NULL with 0. */
  const unsigned char * staple[GTLS_CERT_MAX];
  size_t staple_len[GTLS_CERT_MAX];
  size_t staple_count;              /* entries with a staple */
  int has_sct;                      /* some entry carries signed_certificate_timestamp (passed over) */
  int has_unknown_entry_ext;        /* some entry carries a type this library does not name */
} GTLS_CertificateMsg;

/**
 * Parse a TLS 1.3 Certificate body (RFC 8446 section 4.4.2).
 *
 * Each entry's extensions are read: status_request is a CertificateStatus
 * (as ::gtls_msg_parse_certificate_status reads one) whose response is kept
 * in the entry's staple; signed_certificate_timestamp is passed over and
 * flagged; a type this library does not name is flagged, unread. Nothing is
 * judged against what was offered: that is the caller's (section 4.4.2: an
 * entry extension must answer one the peer sent).
 *
 * Refused:
 * - ::GTLS_ERR_CORRUPT (`decode_error`): a length that does not add up,
 *   trailing bytes, an empty certificate, a staple that does not parse;
 * - ::GTLS_ERR_LIMIT (`decode_error`): more certificates than
 *   ::GTLS_Limits::max_certificates (or ::GTLS_CERT_MAX), one longer than
 *   ::GTLS_Limits::max_certificate_bytes, more extensions in an entry than
 *   ::GTLS_Limits::max_extensions, a staple longer than
 *   ::GTLS_Limits::max_status_response_bytes, or more staples than
 *   ::GTLS_Limits::max_status_responses;
 * - ::GTLS_ERR_PROTOCOL (`illegal_parameter`): two extensions of one type in
 *   an entry, or one this library names that RFC 8446 section 4.2 does not
 *   allow in a Certificate (only status_request and
 *   signed_certificate_timestamp are).
 */
GTLS_Result gtls_msg_parse_certificate(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateMsg * out);

/** CertificateStatusType ocsp (RFC 6066 section 8), the only one there is. */
#define GTLS_STATUS_TYPE_OCSP 1u

/**
 * A CertificateStatus (RFC 6066 section 8): the body of a TLS 1.2
 * CertificateStatus message (handshake type 22), and the extension_data of a
 * TLS 1.3 CertificateEntry's status_request (RFC 8446 section 4.4.2.1). It is
 * a status_type, which must be ocsp(1), and an OCSPResponse<1..2^24-1>, kept
 * as a view in @p response; its contents are not read here.
 *
 * A status_type other than ocsp, an empty response, a length that does not
 * add up or trailing bytes is ::GTLS_ERR_CORRUPT (`decode_error`: the
 * structure has no arm for another type, so nothing after it can be read); a
 * response longer than ::GTLS_Limits::max_status_response_bytes is
 * ::GTLS_ERR_LIMIT (`decode_error`).
 */
GTLS_Result gtls_msg_parse_certificate_status(const void * body, size_t len,
    const GTLS_Limits * limits, const unsigned char ** response,
    size_t * response_len);

/** The longest OCSPResponse a CertificateStatus message can carry: its body (status type, 3-byte length, response) fits a handshake message's 24-bit length. */
#define GTLS_STATUS_RESPONSE_MAX (0xffffffu - 1u - 3u)

/**
 * A whole TLS 1.2 CertificateStatus message carrying @p response, an
 * OCSPResponse as DER bytes, 1 to ::GTLS_STATUS_RESPONSE_MAX of them (the
 * message's own 24-bit length holds the 4 bytes before it too). An empty or
 * missing one is ::GTLS_ERR_INVALID; a longer one ::GTLS_ERR_LIMIT.
 */
GTLS_Result gtls_msg_build_certificate_status(const void * response,
    size_t response_len, GTLS_Buf * out);

/**
 * A TLS 1.2 Certificate (RFC 5246 section 7.4.2): a u24 list of u24
 * ASN.1Cert, with no request context and no entry extensions (@p out has
 * neither). An empty list, an empty certificate, a length that does not
 * add up or trailing bytes is ::GTLS_ERR_CORRUPT; more certificates than
 * ::GTLS_Limits::max_certificates (or ::GTLS_CERT_MAX), or one longer than
 * ::GTLS_Limits::max_certificate_bytes, is ::GTLS_ERR_LIMIT.
 */
GTLS_Result gtls_msg_parse_certificate12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateMsg * out);

/**
 * A TLS 1.2 Certificate as a server reads a client's (RFC 5246 section
 * 7.4.6): as ::gtls_msg_parse_certificate12, except that an empty list is
 * the client's answer that it has no certificate, and parses with
 * @p out->count 0.
 */
GTLS_Result gtls_msg_parse_client_certificate12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateMsg * out);

/**
 * A whole TLS 1.2 Certificate message, a server's: @p count DER certificates,
 * 1 to ::GTLS_CERT_MAX (a server's is never empty).
 */
GTLS_Result gtls_msg_build_certificate12(const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out);

/**
 * A whole TLS 1.2 Certificate message, a client's: as
 * ::gtls_msg_build_certificate12, except that a count of 0 is the empty
 * Certificate a client without a fitting certificate answers a request with
 * (RFC 5246 section 7.4.6); @p der and @p der_len may then be NULL.
 */
GTLS_Result gtls_msg_build_client_certificate12(const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out);

/**
 * A TLS 1.2 ServerKeyExchange for ECDHE (RFC 8422 section 5.4), as views
 * into the message: the ServerECDHParams (@p params, what the signature
 * covers after the two randoms), the point in it, and the signature.
 */
typedef struct GTLS_ServerKeyExchange {
  unsigned group;                   /* NamedCurve */
  const unsigned char * point;      /* ECPoint, 1 to 255 bytes */
  size_t point_len;
  const unsigned char * params;     /* curve_type through the point */
  size_t params_len;
  unsigned scheme;                  /* SignatureAndHashAlgorithm */
  const unsigned char * signature;  /* 0 to 65535 bytes */
  size_t signature_len;
} GTLS_ServerKeyExchange;

/**
 * Parse a ServerKeyExchange body. A curve type other than named_curve is
 * ::GTLS_ERR_PROTOCOL (illegal_parameter: nothing after it can be read).
 * An empty point, a length that does not add up or trailing bytes is
 * ::GTLS_ERR_CORRUPT; an empty signature is well formed (RFC 5246 section
 * 4.7), and its verification refuses it. A signature longer than
 * ::GTLS_Limits::max_signature_bytes is ::GTLS_ERR_LIMIT. The group, the
 * point's form and the scheme are the caller's to judge.
 */
GTLS_Result gtls_msg_parse_server_key_exchange(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_ServerKeyExchange * out);

/**
 * Write ServerECDHParams (named_curve, @p group, @p point) into @p out: what a
 * server signs and the first part of its ServerKeyExchange.
 */
GTLS_Result gtls_msg_build_ecdh_params(unsigned group, const void * point,
    size_t point_len, GTLS_Buf * out);

/** A whole ServerKeyExchange from @p params (see ::gtls_msg_build_ecdh_params) and a signature. */
GTLS_Result gtls_msg_build_server_key_exchange(const void * params,
    size_t params_len, unsigned scheme, const void * signature,
    size_t signature_len, GTLS_Buf * out);

/** ServerHelloDone (RFC 5246 section 7.4.5): the four bytes of a message with no body. */
GTLS_Result gtls_msg_build_server_hello_done(GTLS_Buf * out);

/** The body of a ServerHelloDone: empty, else ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_server_hello_done(const void * body, size_t len);

/** HelloRequest (RFC 5246 section 7.4.1.1): the four bytes of a message with no body. */
GTLS_Result gtls_msg_build_hello_request(GTLS_Buf * out);

/** The body of a HelloRequest: empty, else ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_hello_request(const void * body, size_t len);

/**
 * ClientKeyExchange for ECDHE (RFC 8422 section 5.7): the client's point as
 * a one-byte-length ECPoint of 1 to 255 bytes.
 */
GTLS_Result gtls_msg_build_client_key_exchange(const void * point,
    size_t point_len, GTLS_Buf * out);

/** Parse a ClientKeyExchange body; an empty point, a wrong length or trailing bytes is ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_client_key_exchange(const void * body, size_t len,
    const unsigned char ** point, size_t * point_len);

typedef struct GTLS_CertificateVerifyMsg {
  unsigned scheme;
  const unsigned char * signature;
  size_t signature_len;
} GTLS_CertificateVerifyMsg;

/**
 * Parse a CertificateVerify body, either version: a scheme and a signature
 * of 0 to 65535 bytes (RFC 8446 section 4.4.3, RFC 5246 section 7.4.8). An
 * empty signature is well formed, and its verification refuses it
 * (decrypt_error). A length that does not add up or trailing bytes is
 * ::GTLS_ERR_CORRUPT; a signature longer than
 * ::GTLS_Limits::max_signature_bytes is ::GTLS_ERR_LIMIT.
 */
GTLS_Result gtls_msg_parse_certificate_verify(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertificateVerifyMsg * out);

typedef struct GTLS_NewSessionTicket {
  uint32_t lifetime;
  uint32_t age_add;
  const unsigned char * nonce;
  size_t nonce_len;
  const unsigned char * ticket;
  size_t ticket_len;
  int early_data;
  uint32_t max_early_data;
} GTLS_NewSessionTicket;

GTLS_Result gtls_msg_parse_new_session_ticket(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_NewSessionTicket * out);

/**
 * Build a whole NewSessionTicket (section 4.6.1). The early_data extension
 * is written when @p t has ::GTLS_NewSessionTicket::early_data set.
 */
GTLS_Result gtls_msg_build_new_session_ticket(const GTLS_NewSessionTicket * t,
    GTLS_Buf * out);

/** A TLS 1.2 NewSessionTicket (RFC 5077 section 3.3), as views into the message. */
typedef struct GTLS_NewSessionTicket12 {
  uint32_t lifetime_hint;           /* seconds; 0: unspecified */
  const unsigned char * ticket;     /* 0 to 65535 bytes; empty: the server will not renew */
  size_t ticket_len;
} GTLS_NewSessionTicket12;

/**
 * Parse a TLS 1.2 NewSessionTicket body: a u32 lifetime hint and a
 * u16-length ticket, and nothing after. A length that does not add up or
 * trailing bytes is ::GTLS_ERR_CORRUPT; a ticket longer than
 * ::GTLS_Limits::max_ticket_bytes is ::GTLS_ERR_LIMIT.
 */
GTLS_Result gtls_msg_parse_new_session_ticket12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_NewSessionTicket12 * out);

/** Build a whole TLS 1.2 NewSessionTicket; a ticket above 65535 bytes is ::GTLS_ERR_INVALID. */
GTLS_Result gtls_msg_build_new_session_ticket12(uint32_t lifetime_hint,
    const void * ticket, size_t ticket_len, GTLS_Buf * out);

/* ------------------------------------------- ClientHello, as a server reads it */

/** Most entries read out of one list in a ClientHello extension; more is ::GTLS_ERR_LIMIT. */
#define GTLS_CH_LIST_MAX 128u
/** Most key shares read out of one ClientHello. */
#define GTLS_CH_SHARES_MAX 16u
/** Most ALPN protocol names read out of one ClientHello. */
#define GTLS_CH_NAMES_MAX 64u

/** One protocol name or host name, a view into the message. */
typedef struct GTLS_Name {
  const unsigned char * p;
  size_t len;
} GTLS_Name;

/** One entry of a client's key_share extension, a view into the message. */
typedef struct GTLS_ClientShare {
  unsigned group;
  const unsigned char * kx;
  size_t kx_len;
} GTLS_ClientShare;

/**
 * supported_versions in a ClientHello (RFC 8446 section 4.2.1): a one-byte
 * length of 2 to 254 and then 16-bit versions. @p has_tls13 is set when
 * 0x0304 is among them, and @p has_tls12 (when not NULL) when 0x0303 is.
 * Odd lengths, empty lists and trailing bytes are ::GTLS_ERR_CORRUPT.
 */
GTLS_Result gtls_msg_parse_ch_versions(const GTLS_Ext * e, int * has_tls13,
    int * has_tls12);

/**
 * A u16-length-prefixed list of 16-bit values: supported_groups (section
 * 4.2.7) or signature_algorithms (section 4.2.3). At most @p cap values are
 * stored; more than ::GTLS_CH_LIST_MAX is ::GTLS_ERR_LIMIT, an odd length or
 * an empty list ::GTLS_ERR_CORRUPT.
 */
GTLS_Result gtls_msg_parse_ch_u16_list(const GTLS_Ext * e, uint16_t * out,
    size_t cap, size_t * count);

/**
 * key_share in a ClientHello (section 4.2.8): a list of (group, key
 * exchange). More than ::GTLS_CH_SHARES_MAX entries is ::GTLS_ERR_LIMIT; two
 * for one group is ::GTLS_ERR_PROTOCOL (illegal_parameter). The list may be
 * empty: the client is then asking for a HelloRetryRequest.
 */
GTLS_Result gtls_msg_parse_ch_key_shares(const GTLS_Ext * e,
    GTLS_ClientShare * out, size_t * count);

/**
 * ALPN in a ClientHello (RFC 7301): a list of one-byte-length names, each
 * 1 to 255 bytes. More than ::GTLS_CH_NAMES_MAX is ::GTLS_ERR_LIMIT; an empty
 * list or an empty name is ::GTLS_ERR_CORRUPT.
 */
GTLS_Result gtls_msg_parse_ch_alpn(const GTLS_Ext * e, GTLS_Name * out,
    size_t * count);

/**
 * server_name in a ClientHello (RFC 6066 section 3): the first host_name
 * entry, or none when the list carries only other types. A second host_name
 * is ::GTLS_ERR_PROTOCOL (the RFC allows one of each type). @p host is empty
 * (length 0) when there is no host_name. An empty host name is
 * ::GTLS_ERR_CORRUPT.
 */
GTLS_Result gtls_msg_parse_ch_server_name(const GTLS_Ext * e, GTLS_Name * host);

/** cookie (section 4.2.2): a u16-length-prefixed opaque of 1 to 65535 bytes. */
GTLS_Result gtls_msg_parse_ch_cookie(const GTLS_Ext * e, GTLS_Name * cookie);

/**
 * psk_key_exchange_modes (section 4.2.9): a one-byte-length list of 1 to 255
 * one-byte modes. @p has_dhe_ke is set when psk_dhe_ke (1) is in it.
 */
GTLS_Result gtls_msg_parse_ch_psk_modes(const GTLS_Ext * e, int * has_dhe_ke);

/** Most identities of one offer whose views are kept; the rest are counted and not looked at. */
#define GTLS_PSK_MAX 16u

/** One identity of a PSK offer and its binder, views into the message. */
typedef struct GTLS_PskEntry {
  const unsigned char * identity;
  size_t identity_len;
  uint32_t age;                     /* obfuscated_ticket_age */
  const unsigned char * binder;
  size_t binder_len;
} GTLS_PskEntry;

/** A parsed pre_shared_key offer. */
typedef struct GTLS_PskOffer {
  size_t count;                     /* identities in the offer */
  size_t stored;                    /* entries[] filled: count, at most ::GTLS_PSK_MAX */
  GTLS_PskEntry entries[GTLS_PSK_MAX];
  /** Offset in the extension's data of the binders list (its length field), so the message is truncated there. */
  size_t binders_off;
} GTLS_PskOffer;

/**
 * A ClientHello's pre_shared_key (section 4.2.11): the identities (each 1 to
 * 65535 bytes, with a 4-byte age) and the binders (each 32 to 255 bytes).
 * Nothing is checked against a key; the shape is.
 *
 * @return ::GTLS_ERR_CORRUPT for a list that does not parse or has bytes
 *   left over; ::GTLS_ERR_PROTOCOL when the two lists differ in length;
 *   ::GTLS_ERR_LIMIT for more identities than ::GTLS_Limits::max_tickets.
 *   An identity longer than ::GTLS_Limits::max_ticket_bytes is returned like
 *   any other: the server passes it over as not its own.
 */
GTLS_Result gtls_msg_parse_ch_psk_offer(const GTLS_Ext * e,
    const GTLS_Limits * limits, GTLS_PskOffer * out);

/**
 * Walk the identities of a pre_shared_key that ::gtls_msg_parse_ch_psk_offer
 * accepted, all of them, not only the ::GTLS_PSK_MAX it keeps views of. Start
 * with @p *off at 0; each call that returns 1 sets @p id and @p id_len to the
 * next identity and moves @p *off past it and its age. 0 when none is left.
 * Only for an extension the parser accepted: nothing is checked again.
 */
int gtls_msg_psk_identity_next(const GTLS_Ext * e, size_t * off,
    const unsigned char ** id, size_t * id_len);

/** early_data in a ClientHello (section 4.2.10): an empty body, else ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_ch_early_data(const GTLS_Ext * e);

/** post_handshake_auth in a ClientHello (section 4.2.6): an empty body, else ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_ch_post_handshake_auth(const GTLS_Ext * e);

/** Most ResponderIDs read out of a ClientHello's status_request; more is ::GTLS_ERR_LIMIT. A client asking for a staple sends none (RFC 6066 section 8: the responders are known by prior arrangement), so this is room, not a need. */
#define GTLS_CH_STATUS_RESPONDERS_MAX 16u

/**
 * A ClientHello's status_request (RFC 6066 section 8), as views into the
 * message. @p ocsp is set when status_type is ocsp(1), and only then are
 * @p responders (each a ResponderID as sent, 1 to 65535 bytes) and
 * @p request_extensions (DER Extensions, empty for none) read. Any other
 * status_type is not an error: @p ocsp is 0 and the rest is left unread, so
 * that a server treats the extension as absent.
 */
typedef struct GTLS_StatusRequest {
  unsigned status_type;
  int ocsp;
  GTLS_Name responders[GTLS_CH_STATUS_RESPONDERS_MAX];
  size_t responder_count;
  const unsigned char * request_extensions;
  size_t request_extensions_len;
} GTLS_StatusRequest;

/**
 * Parse a ClientHello's status_request. For ocsp: responder_id_list<0..2^16-1>
 * of ResponderID<1..2^16-1> and request_extensions<0..2^16-1>, which when not
 * empty is one non-empty DER SEQUENCE and nothing after it (RFC 6066 section
 * 8: none is a zero-length field, never an empty SEQUENCE). An empty body, an empty
 * ResponderID, request_extensions that are not such a SEQUENCE, a length that
 * does not add up or trailing bytes is ::GTLS_ERR_CORRUPT; more than
 * ::GTLS_CH_STATUS_RESPONDERS_MAX responders in an extension that is
 * otherwise well formed (the whole of it is read first) is ::GTLS_ERR_LIMIT.
 * A client reading its own is `decode_error` for both; a server, which reads
 * none of the list, takes LIMIT as an ocsp request. @p out is written only
 * on success.
 */
GTLS_Result gtls_msg_parse_ch_status_request(const GTLS_Ext * e,
    GTLS_StatusRequest * out);

/**
 * Write the extension_data of a ClientHello's status_request (RFC 6066
 * section 8) into @p out: status_type ocsp, @p responder_count ResponderIDs
 * (NULL with 0 for none, which is what a client sends) and
 * @p request_extensions (NULL with 0 for none). ::GTLS_ERR_INVALID: a
 * missing argument, an empty or over-long ResponderID, or request extensions
 * that are not one non-empty DER SEQUENCE; ::GTLS_ERR_LIMIT: more than
 * ::GTLS_CH_STATUS_RESPONDERS_MAX responders (more than the parser reads), or
 * more than a 16-bit length can say.
 */
GTLS_Result gtls_msg_build_status_request(const GTLS_Name * responders,
    size_t responder_count, const unsigned char * request_extensions,
    size_t request_extensions_len, GTLS_Buf * out);

/** TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746 section 3.3), a suite value that is a signal. */
#define GTLS_SCSV_RENEGOTIATION 0x00ffu

/**
 * renegotiation_info (RFC 5746 section 3.2): a one-byte-length
 * renegotiated_connection and nothing after it, else ::GTLS_ERR_CORRUPT.
 * @p connection_len receives its length (0 on a first handshake).
 */
GTLS_Result gtls_msg_parse_renegotiation_info(const unsigned char * data, size_t len,
    size_t * connection_len);

/**
 * What a ClientHello says to a TLS 1.2 server (RFC 5246 section 7.4.1.2 under
 * RFC 9325), read and not judged: whether to refuse is the server's to say.
 */
typedef struct GTLS_ClientHello12 {
  int null_compression;             /* 0 (null) is among the compression methods */
  int renegotiation_scsv;           /* TLS_EMPTY_RENEGOTIATION_INFO_SCSV is among the suites */
  int ems;                          /* extended_master_secret is present (and empty) */
  int renegotiation;                /* renegotiation_info is present */
  size_t renegotiation_len;         /* ... and its renegotiated_connection's length */
  int point_formats;                /* ec_point_formats is present */
  int point_uncompressed;           /* ... and lists uncompressed (0) */
  int session_ticket;               /* session_ticket (RFC 5077) is present */
  const unsigned char * ticket;     /* ... and holds this ticket, a view into the message (empty: none) */
  size_t ticket_len;
} GTLS_ClientHello12;

/**
 * Read the TLS 1.2 parts of a parsed ClientHello. An extended_master_secret
 * with a body (RFC 7627 section 5.1), a renegotiation_info or ec_point_formats
 * that does not parse, is ::GTLS_ERR_CORRUPT. @p out is written only on success.
 */
GTLS_Result gtls_msg_parse_ch_tls12(const GTLS_ClientHello * ch, GTLS_ClientHello12 * out);

/* ------------------------------------------------------ CertificateRequest */

/**
 * A CertificateRequest of either version, as views into the message, so that
 * a client chooses its answer while the message is at hand.
 *
 * - TLS 1.3 (RFC 8446 section 4.3.2): @p context, the two signature lists
 *   (@p has_sig_algs_cert says whether signature_algorithms_cert was there),
 *   @p authorities when certificate_authorities was there
 *   (@p has_authorities), @p filters when oid_filters was there
 *   (@p has_filters), and @p has_status_request when an empty
 *   status_request was. @p cert_types is empty.
 * - TLS 1.2 (RFC 5246 section 7.4.4): @p cert_types, @p sig_algs
 *   (supported_signature_algorithms) and @p authorities (possibly empty;
 *   @p has_authorities is set). No context, filters or
 *   signature_algorithms_cert.
 *
 * @p authorities and @p filters are the lists' contents, read with
 * ::gtls_msg_cr_authority_next and ::gtls_msg_cr_filter_next. Unknown
 * signature schemes and certificate types are kept: which one fits is the
 * client's to say.
 */
typedef struct GTLS_CertRequest {
  int tls12;
  const unsigned char * context;    /* certificate_request_context, 0 to 255 bytes */
  size_t context_len;
  const unsigned char * cert_types; /* ClientCertificateType, one byte each */
  size_t cert_type_count;
  uint16_t sig_algs[GTLS_CH_LIST_MAX];
  size_t sig_alg_count;             /* at least 1 */
  int has_sig_algs_cert;
  uint16_t sig_algs_cert[GTLS_CH_LIST_MAX];
  size_t sig_alg_cert_count;
  int has_authorities;
  const unsigned char * authorities; /* DistinguishedName entries, each a u16 length and a DER Name */
  size_t authorities_len;
  size_t authority_count;
  int has_filters;
  const unsigned char * filters;    /* OIDFilter entries */
  size_t filters_len;
  size_t filter_count;
  int has_status_request;           /* 1.3: status_request was there (empty: the client may staple) */
} GTLS_CertRequest;

/** ClientCertificateType values (RFC 5246 section 7.4.4, RFC 8422 section 5.5). */
#define GTLS_CERT_TYPE_RSA_SIGN 1u
#define GTLS_CERT_TYPE_ECDSA_SIGN 64u

/**
 * Parse a TLS 1.3 CertificateRequest body.
 *
 * Refused, with the alert RFC 8446 names written to @p alert (when not NULL)
 * and nothing written to @p out:
 *
 * - ::GTLS_ERR_CORRUPT, `decode_error`: a length that does not add up,
 *   trailing bytes, an empty extension block, a signature list that is empty
 *   or odd, an empty certificate_authorities list, an empty or malformed
 *   distinguished name (not a DER Name), an empty filter OID, a
 *   status_request with a body (RFC 8446 section 4.4.2.1: it is empty in a
 *   CertificateRequest), or an extension's body with bytes after its
 *   contents;
 * - ::GTLS_ERR_LIMIT, `decode_error`: more extensions than
 *   ::GTLS_Limits::max_extensions, more than ::GTLS_CH_LIST_MAX schemes in a
 *   list, more names than ::GTLS_Limits::max_ca_names or one longer than
 *   ::GTLS_Limits::max_ca_name_bytes, more filters than
 *   ::GTLS_Limits::max_oid_filters;
 * - ::GTLS_ERR_PROTOCOL, `illegal_parameter`: two extensions of one type, or
 *   an extension this library names that RFC 8446 section 4.2 does not allow
 *   in a CertificateRequest (only signature_algorithms,
 *   signature_algorithms_cert, certificate_authorities, oid_filters,
 *   status_request and signed_certificate_timestamp are);
 * - reported: status_request, empty, in @p has_status_request (the server
 *   would take an OCSP response in the client's CertificateEntry);
 * - passed over, not read: signed_certificate_timestamp, which asks for SCTs
 *   this library's client does not send, so its body decides nothing; and
 *   every type this library does not name, which section 4.3.2 says to
 *   ignore.
 *
 * The context is not judged here: whether it must be empty (during the
 * handshake) or new (after it) is the connection's to check (section 4.3.2).
 * - ::GTLS_ERR_PROTOCOL, `missing_extension`: no signature_algorithms
 *   (section 4.3.2: it MUST be specified).
 */
GTLS_Result gtls_msg_parse_certificate_request(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertRequest * out, unsigned * alert);

/**
 * Parse a TLS 1.2 CertificateRequest body: certificate_types<1..2^8-1>,
 * supported_signature_algorithms<2..2^16-2> and
 * certificate_authorities<0..2^16-1>. An empty type list or an empty
 * signature list (which nothing could answer), an odd signature list, an
 * empty or malformed name, a length that does not add up or trailing bytes is
 * ::GTLS_ERR_CORRUPT; more schemes than ::GTLS_CH_LIST_MAX, or names past
 * ::GTLS_Limits::max_ca_names or ::GTLS_Limits::max_ca_name_bytes, is
 * ::GTLS_ERR_LIMIT. Both are `decode_error` in @p alert.
 */
GTLS_Result gtls_msg_parse_certificate_request12(const void * body, size_t len,
    const GTLS_Limits * limits, GTLS_CertRequest * out, unsigned * alert);

/**
 * Walk the distinguished names of a request the parser accepted. Start with
 * @p *off at 0; each call that returns 1 sets @p dn and @p dn_len to the
 * next DER Name and moves @p *off past it. 0 when none is left, and 0, never
 * a view past the list, for an entry that does not fit in what is left.
 */
int gtls_msg_cr_authority_next(const GTLS_CertRequest * cr, size_t * off,
    const unsigned char ** dn, size_t * dn_len);

/**
 * Walk the oid_filters of a request the parser accepted, as
 * ::gtls_msg_cr_authority_next does: @p oid (1 to 255 bytes, as sent) and
 * @p values (certificate_extension_values, possibly empty).
 */
int gtls_msg_cr_filter_next(const GTLS_CertRequest * cr, size_t * off,
    const unsigned char ** oid, size_t * oid_len,
    const unsigned char ** values, size_t * values_len);

/**
 * Everything a CertificateRequest is built from. TLS 1.3 uses @p context,
 * the two signature lists (signature_algorithms_cert written when
 * @p sig_alg_cert_count is not 0), the names (certificate_authorities
 * written when @p authority_count is not 0) and @p status_request (an empty
 * status_request written when set, RFC 8446 section 4.4.2.1); oid_filters is
 * never sent. TLS 1.2 uses @p cert_types, @p sig_algs and the names (the list
 * written even when empty), and has no extensions to set @p status_request in.
 */
typedef struct GTLS_CertRequestParams {
  const unsigned char * context;    /* 1.3: NULL with 0 for an empty one */
  size_t context_len;               /* at most 255 */
  const unsigned char * cert_types; /* 1.2: 1 to 255 */
  size_t cert_type_count;
  const GCERT_SigScheme * sig_algs; /* 1 to GTLS_CH_LIST_MAX */
  size_t sig_alg_count;
  const GCERT_SigScheme * sig_algs_cert; /* 1.3, at most GTLS_CH_LIST_MAX; NULL with 0: not sent */
  size_t sig_alg_cert_count;
  const unsigned char * const * authorities; /* DER Names, each well formed; NULL with 0: none */
  const size_t * authority_lens;
  size_t authority_count;
  int status_request;               /* 1.3: write an empty status_request */
} GTLS_CertRequestParams;

/**
 * Build a whole TLS 1.3 CertificateRequest. ::GTLS_ERR_INVALID: a missing or
 * empty argument the message needs, a name that is not a well-formed DER
 * Name, or a field of the other version (@p cert_types here, @p context,
 * @p sig_algs_cert or @p status_request for TLS 1.2). ::GTLS_ERR_LIMIT, never a list cut short: a
 * signature list of more than ::GTLS_CH_LIST_MAX schemes (more than either
 * parser here reads), or names past what their length field can say.
 *
 * The caller decides the context: RFC 8446 section 4.3.2 makes it empty
 * during the handshake and unique within the connection after it. And a
 * client's own caps are its own: a peer on this library's defaults refuses
 * more than 1024 names or a name over 4096 bytes
 * (::GTLS_Limits::max_ca_names, ::GTLS_Limits::max_ca_name_bytes).
 */
GTLS_Result gtls_msg_build_certificate_request(const GTLS_CertRequestParams * p,
    GTLS_Buf * out);

/** Build a whole TLS 1.2 CertificateRequest, with the same refusals and caveats. */
GTLS_Result gtls_msg_build_certificate_request12(const GTLS_CertRequestParams * p,
    GTLS_Buf * out);

/* ---------------------------------------------------- the raw transcript */

/**
 * The handshake messages themselves, kept for a TLS 1.2 CertificateVerify,
 * which signs them under its own scheme's hash, or none for Ed25519 (RFC 5246
 * section 7.4.8, RFC 8422): a running hash of the PRF's cannot serve.
 *
 * Held only from ::gtls_raw_transcript_start to ::gtls_raw_transcript_end;
 * ::gtls_raw_transcript_append is a no-op while it is not held, so it can be
 * called beside every transcript update. The bytes never pass @p max (past it
 * is ::GTLS_ERR_LIMIT). The first failure, a limit or an allocation, is kept
 * and every later append returns it, with what was held still held and still
 * wiped by ::gtls_raw_transcript_end. Every block let go of, by a growth or
 * at the end, is wiped first.
 */
typedef struct GTLS_RawTranscript {
  int held;
  GTLS_Buf buf;
} GTLS_RawTranscript;

/** Zero @p t: not held, nothing allocated. */
void gtls_raw_transcript_init(GTLS_RawTranscript * t);

/** Hold @p t, empty, with a ceiling of @p max bytes. An already held one is ::GTLS_ERR_INVALID. */
GTLS_Result gtls_raw_transcript_start(GTLS_RawTranscript * t,
    const GTLS_Allocator * allocator, size_t max);

/**
 * Append @p len bytes of the transcript (the caller passes each handshake
 * message whole, header included, in order). One not held takes nothing and
 * is ::GTLS_OK; a NULL @p t is ::GTLS_ERR_INVALID.
 */
GTLS_Result gtls_raw_transcript_append(GTLS_RawTranscript * t,
    const void * data, size_t len);

/** Wipe, free and let go. Safe on one never held, or ended already. */
void gtls_raw_transcript_end(GTLS_RawTranscript * t);

/* ----------------------------------------------- what a server sends */

/** Everything a ServerHello or a HelloRetryRequest is built from. */
typedef struct GTLS_ServerHelloParams {
  int is_hrr;                       /* build a HelloRetryRequest */
  unsigned char random[32];         /* ignored for an HRR, which has a fixed one */
  const unsigned char * session_id; /* echoed from the ClientHello */
  size_t session_id_len;
  unsigned suite;
  unsigned group;                   /* the key_share group */
  const unsigned char * key_exchange; /* the server's share; unused in an HRR */
  size_t key_exchange_len;
  const unsigned char * cookie;     /* HRR only; NULL for none */
  size_t cookie_len;
  int psk;                          /* a ServerHello that resumes: select pre_shared_key identity @p psk_identity */
  unsigned psk_identity;
} GTLS_ServerHelloParams;

/** Build a whole ServerHello or HelloRetryRequest, header included. */
GTLS_Result gtls_msg_build_server_hello(const GTLS_ServerHelloParams * params,
    GTLS_Buf * out);

/**
 * Everything a TLS 1.2 ServerHello is built from (RFC 5246 section 7.4.1.3).
 * It always carries an empty renegotiation_info (RFC 5746 section 3.6) and an
 * empty extended_master_secret (RFC 7627 section 5.2), then ec_point_formats
 * {uncompressed} when @p point_formats is set (RFC 8422 section 5.2), ALPN
 * when a protocol is given, an empty server_name when @p ack_server_name
 * is set (RFC 6066 section 3), an empty session_ticket when
 * @p ack_session_ticket is set (RFC 5077 section 3.2: a NewSessionTicket
 * follows), and an empty status_request when @p ack_status_request is set
 * (RFC 6066 section 8: a CertificateStatus follows the Certificate).
 * Compression is null.
 */
typedef struct GTLS_ServerHello12Params {
  unsigned char random[32];
  const unsigned char * session_id; /* NULL with 0: an empty one */
  size_t session_id_len;
  unsigned suite;
  int point_formats;
  const unsigned char * alpn;       /* the protocol selected; NULL for none */
  size_t alpn_len;
  int ack_server_name;
  int ack_session_ticket;
  int ack_status_request;
} GTLS_ServerHello12Params;

/** Build a whole TLS 1.2 ServerHello, header included. */
GTLS_Result gtls_msg_build_server_hello12(const GTLS_ServerHello12Params * params,
    GTLS_Buf * out);

/** What an EncryptedExtensions message carries. */
typedef struct GTLS_EeParams {
  const unsigned char * prefix;     /* whole extensions to put first (test seam); NULL for none */
  size_t prefix_len;
  int ack_server_name;              /* an empty server_name extension */
  int early_data;                   /* an empty early_data extension: early data is accepted */
  const unsigned char * alpn;       /* the one protocol chosen; NULL for none */
  size_t alpn_len;
} GTLS_EeParams;

GTLS_Result gtls_msg_build_encrypted_extensions(const GTLS_EeParams * params,
    GTLS_Buf * out);

/** A Certificate with an empty request context and no entry extensions, 1 to ::GTLS_CERT_MAX certificates. */
GTLS_Result gtls_msg_build_certificate(const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out);

/**
 * A TLS 1.3 Certificate (RFC 8446 section 4.4.2) that echoes
 * @p context (0 to 255 bytes; NULL with 0 for an empty one) and carries
 * @p count certificates, 0 to ::GTLS_CERT_MAX, with no entry extensions. A
 * count of 0 is the empty Certificate a client without a fitting
 * certificate answers a request with (section 4.4.2.4); @p der and
 * @p der_len may then be NULL.
 */
GTLS_Result gtls_msg_build_certificate_ctx(const unsigned char * context,
    size_t context_len, const unsigned char * const * der,
    const size_t * der_len, size_t count, GTLS_Buf * out);

/**
 * As ::gtls_msg_build_certificate_ctx, with an OCSP response stapled to each
 * entry that has one (RFC 8446 section 4.4.2.1): @p staples[i] with
 * @p staple_lens[i] bytes goes in entry i's status_request, and a NULL entry
 * with a length of 0 (or NULL @p staples) staples nothing. A staple is 1 to
 * 65527 bytes, what an entry's 16-bit extension block can hold around it: an
 * empty one, or a length with a NULL staple, is ::GTLS_ERR_INVALID; a longer
 * one ::GTLS_ERR_LIMIT.
 */
GTLS_Result gtls_msg_build_certificate_staples(const unsigned char * context,
    size_t context_len, const unsigned char * const * der,
    const size_t * der_len, const unsigned char * const * staples,
    const size_t * staple_lens, size_t count, GTLS_Buf * out);

GTLS_Result gtls_msg_build_certificate_verify(unsigned scheme,
    const void * signature, size_t signature_len, GTLS_Buf * out);

GTLS_Result gtls_msg_build_finished(const void * verify_data, size_t len,
    GTLS_Buf * out);

/** EndOfEarlyData (section 4.5): the four bytes of a message with no body. */
GTLS_Result gtls_msg_build_end_of_early_data(GTLS_Buf * out);

/** The body of an EndOfEarlyData: empty, else ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_end_of_early_data(const void * body, size_t len);

/** KeyUpdate (section 4.6.3): @p request is 0 or 1. */
GTLS_Result gtls_msg_build_key_update(unsigned request, GTLS_Buf * out);

/** Parse a KeyUpdate body: one byte, 0 or 1, else ::GTLS_ERR_PROTOCOL; wrong length ::GTLS_ERR_CORRUPT. */
GTLS_Result gtls_msg_parse_key_update(const void * body, size_t len,
    unsigned * request);

/**
 * Parse a Finished body: exactly @p hash_len bytes of verify_data, else
 * ::GTLS_ERR_CORRUPT (the peer sent the wrong length: decode_error).
 */
GTLS_Result gtls_msg_parse_finished(const void * body, size_t len,
    size_t hash_len, const unsigned char ** verify_data);

#endif /* GHOTI_IO_GTLS_SRC_MSG_MSG_INTERNAL_H */
