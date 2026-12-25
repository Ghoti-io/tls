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
 * @file session_internal.h
 *
 * The session object, and the ticket a server seals its state into.
 *
 * A ticket is `name || nonce || ciphertext || tag`: the 16-byte name of the
 * key that sealed it, a random 12-byte nonce, and the AES-256-GCM sealing of
 * the state below, with a label, the name and the nonce as additional data,
 * so that nothing in the ticket but the ciphertext is unauthenticated. The
 * state holds what resuming needs and nothing else.
 */

#ifndef GHOTI_IO_GTLS_SRC_SESSION_SESSION_INTERNAL_H
#define GHOTI_IO_GTLS_SRC_SESSION_SESSION_INTERNAL_H

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/session.h>

#include "../schedule/schedule_internal.h"

#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

/**
 * Versions of the sealed state. 1 is the state of a TLS 1.3 ticket that
 * permits no early data; 2 is the same with the early-data allowance (a u32)
 * after the lifetime. A 1.3 ticket is sealed as 1 when its allowance is 0, so
 * a server that sends no early data seals what it always did; both are opened.
 *
 * 3 is a TLS 1.2 ticket (RFC 5077): the protocol version (0x0303), the suite,
 * the 48-byte master secret, the extended-master-secret flag (0 or 1), the
 * time it was issued, its lifetime, and the ALPN protocol and server name it
 * was issued under. A ticket of one protocol version is never opened as the
 * other's (gtls_ticket_open's @p version).
 *
 * 4 and 5 are the states of a session whose client was authenticated: 4 is
 * state 2 (the allowance always there, 0 or not) and 5 is state 3, each
 * followed by the client's identity: the earliest notAfter on the path that
 * validated it (i64), the fingerprint of the server's client-authentication
 * configuration (32 bytes), a flags byte (GTLS_TICKET_POLICY_ANY,
 * GTLS_TICKET_POLICY_EXPLICIT), the number of policies in the valid policy
 * set (at most GCERT_X509_POLICY_SET_MAX) and each policy's OID as a u16
 * length and its content octets, and last the client's certificate, which is
 * the rest of the state and never empty. States 1 to 3 carry no identity:
 * they are what a session whose client was not authenticated seals.
 *
 * 6 and 7 are 4 and 5 sealed by a server whose revocation check is
 * configured (context.h): after the policies and before the certificate,
 * the revocation bound (i64, the last second the session may resume
 * without a full handshake checking again), the number of identifiers (u8,
 * 1 to GTLS_REV_IDS_MAX) and each identifier (GCERT_RevocationId, its 105
 * octets as they are), one for each certificate of the path but the anchor,
 * the client's own first. 4 and 5 are what a server without that
 * configuration seals, and what one with it passes over.
 */
#define GTLS_TICKET_STATE_VERSION 1u
#define GTLS_TICKET_STATE_VERSION_EARLY 2u
#define GTLS_TICKET_STATE_VERSION_TLS12 3u
#define GTLS_TICKET_STATE_VERSION_ID13 4u
#define GTLS_TICKET_STATE_VERSION_ID12 5u
#define GTLS_TICKET_STATE_VERSION_REV13 6u
#define GTLS_TICKET_STATE_VERSION_REV12 7u
/**
 * The most certificate identifiers a ticket or a session carries: one for
 * each certificate of a validated path but the anchor, the leaf and at most
 * GCERT_X509_CHAIN_MAX intermediates.
 */
#define GTLS_REV_IDS_MAX (GCERT_X509_CHAIN_MAX + 1u)
/** The bytes of one identifier as a ticket or a session carries it. */
#define GTLS_REV_ID_LEN 105u
/** The identity's flags byte. */
#define GTLS_TICKET_POLICY_ANY 0x01u
#define GTLS_TICKET_POLICY_EXPLICIT 0x02u
/** The identity's fixed part: notAfter, the fingerprint, the flags and the policy count. */
#define GTLS_TICKET_ID_FIXED (8u + 32u + 1u + 1u)
/** The configuration fingerprint's length (SHA-256). */
#define GTLS_TICKET_FP_LEN 32u
/**
 * The longest ticket of any state: a NewSessionTicket's ticket is at most
 * 2^16-1 bytes in either version (RFC 8446 section 4.6.1, RFC 5077 section
 * 3.3), and a ticket with an identity is bounded only by that and by
 * GTLS_Limits::max_ticket_bytes.
 */
#define GTLS_TICKET_WIRE_MAX 65535u
/** Largest 1.3 state: version, suite, PSK, age_add, issued, lifetime, allowance, ALPN, SNI. */
#define GTLS_TICKET_PLAIN13_MAX (1u + 2u + 1u + GTLS_HASH_MAX + 4u + 8u + 4u + 4u + 1u + 255u + 1u + 255u)
/** Largest 1.2 state: version, protocol version, suite, master secret, EMS, issued, lifetime, ALPN, SNI. */
#define GTLS_TICKET_PLAIN12_MAX (1u + 2u + 2u + GTLS_TLS12_MASTER_LEN + 1u + 8u + 4u + 1u + 255u + 1u + 255u)
/** Largest state of either kind. */
#define GTLS_TICKET_PLAIN_MAX (GTLS_TICKET_PLAIN13_MAX > GTLS_TICKET_PLAIN12_MAX ? GTLS_TICKET_PLAIN13_MAX : GTLS_TICKET_PLAIN12_MAX)
#define GTLS_TICKET_NONCE_LEN 12u
#define GTLS_TICKET_TAG_LEN 16u
/** Largest ticket this library seals for a session without a client identity. */
#define GTLS_TICKET_MAX (GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN + GTLS_TICKET_PLAIN_MAX + GTLS_TICKET_TAG_LEN)
/** Smallest 1.3 state: SHA-256, no ALPN, no name. */
#define GTLS_TICKET_PLAIN13_MIN (1u + 2u + 1u + 32u + 4u + 8u + 4u + 1u + 1u)
/** Smallest 1.2 state: no ALPN, no name. */
#define GTLS_TICKET_PLAIN12_MIN (1u + 2u + 2u + GTLS_TLS12_MASTER_LEN + 1u + 8u + 4u + 1u + 1u)
/** Smallest ticket this library could have sealed: anything shorter is not one. */
#define GTLS_TICKET_MIN (GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN + \
    (GTLS_TICKET_PLAIN13_MIN < GTLS_TICKET_PLAIN12_MIN ? GTLS_TICKET_PLAIN13_MIN : GTLS_TICKET_PLAIN12_MIN) + \
    GTLS_TICKET_TAG_LEN)

/** Work area for sealing and opening a ticket; the caller owns it so a test can see it is left zero. */
#define GTLS_TICKET_AAD_MAX (22u + GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN)

/** What a ticket holds. */
typedef struct GTLS_TicketPlain {
  uint16_t version;                 /* 0x0304 or 0x0303: the protocol version it resumes */
  uint32_t suite;                   /* a TLS 1.3 suite, or a TLS 1.2 one */
  unsigned char psk[GTLS_HASH_MAX]; /* TLS 1.3 */
  size_t psk_len;
  unsigned char master[GTLS_TLS12_MASTER_LEN]; /* TLS 1.2: the master secret */
  int ems;                          /* TLS 1.2: the session used extended_master_secret (0 or 1) */
  uint32_t age_add;                 /* TLS 1.3 */
  int64_t issued;                   /* Unix second */
  uint32_t lifetime;                /* seconds */
  uint32_t max_early_data;          /* TLS 1.3: early-data allowance in bytes; 0: none */
  unsigned char alpn[255];
  size_t alpn_len;
  unsigned char sni[255];
  size_t sni_len;
  /* The client's identity (states 4 and 5); all zero when @p identity is 0. */
  int identity;                     /* 1: the session's client was authenticated */
  int64_t not_after;                /* the earliest notAfter on the path that validated it */
  unsigned char fingerprint[GTLS_TICKET_FP_LEN]; /* the server's client-authentication configuration */
  GCERT_PolicySet policies;         /* the valid policy set; its OIDs point into @p id_block once opened */
  const unsigned char * leaf;       /* the client's certificate: borrowed to seal, into @p id_block once opened */
  size_t leaf_len;
  /* Its revocation (states 6 and 7); all zero when @p rev is 0. */
  int rev;                          /* 1: sealed by a server whose revocation check is configured */
  int64_t rev_bound;                /* the last second it resumes without a full handshake */
  const GCERT_RevocationId * rev_ids; /* the path's identifiers but the anchor's: borrowed to seal, into @p id_block once opened */
  size_t rev_id_count;              /* 1 to GTLS_REV_IDS_MAX with @p rev */
  unsigned char * id_block;         /* opened: the leaf, each policy OID, then the identifiers, owned (gtls_ticket_plain_release) */
  size_t id_block_len;              /* all of @p id_block, which is wiped whole */
} GTLS_TicketPlain;

/**
 * The temporaries of ::gtls_ticket_seal and ::gtls_ticket_open: the state in
 * the clear, the additional data, and the state as it is decoded. The state is
 * @c GTLS_TICKET_PLAIN_MAX bytes and a ticket's tail is read up to 256 bytes
 * past its end by the decoder, so the array carries that much slack and is
 * zero beyond what was decrypted (it is zero between calls).
 */
typedef struct GTLS_TicketScratch {
  unsigned char plain[GTLS_TICKET_PLAIN_MAX + 256u];
  unsigned char aad[GTLS_TICKET_AAD_MAX];
  GTLS_TicketPlain decoded;
} GTLS_TicketScratch;

/**
 * The key that seals at @p now: of the keys valid then, the one whose window
 * began last (the first listed among equals). NULL when none is valid.
 */
const GTLS_TicketKey * gtls_ticket_sealing_key(const GTLS_TicketKey * keys,
    size_t count, int64_t now);

/**
 * The length of the ticket ::gtls_ticket_seal would make of @p p, which it
 * must be able to encode. A state with an identity can be longer than
 * ::GTLS_TICKET_MAX; the caller holds it to its limit before sealing.
 */
size_t gtls_ticket_sealed_len(const GTLS_TicketPlain * p);

/**
 * Seal @p p under the sealing key at @p now. @p nonce is 12 bytes, fresh
 * (the caller draws them: this function is deterministic). @p out receives
 * the ticket, at most @p cap bytes: the state is written into it and
 * encrypted where it lies, so nothing of it is left in the clear on any path.
 * @p p->version says which state is written: 0x0304 a 1.3 one (the PSK,
 * age_add and allowance), 0x0303 a 1.2 one (the master secret and the EMS
 * flag); with @p p->identity, the client's identity follows (states 4 and 5),
 * and with @p p->rev also the revocation bound and identifiers, between the
 * policies and the certificate (states 6 and 7; @p p->rev is not read
 * without @p p->identity). The identifiers count
 * toward @p cap and ::GTLS_TICKET_WIRE_MAX like the rest: a state they do
 * not fit is refused whole, never sealed without them.
 *
 * @return ::GTLS_OK; ::GTLS_ERR_INVALID without a key or for a state that
 *   cannot be encoded (an identity with no certificate, more than
 *   GCERT_X509_POLICY_SET_MAX policies, a policy with no OID or with one
 *   beside any-policy, or with @p p->rev no identifiers, more than
 *   GTLS_REV_IDS_MAX, or one with a serial of no octets or more than 20);
 *   ::GTLS_ERR_LIMIT when @p cap is too small or the
 *   ticket would be longer than ::GTLS_TICKET_WIRE_MAX.
 */
GTLS_Result gtls_ticket_seal(const GTLS_TicketKey * keys, size_t count,
    int64_t now, const unsigned char * nonce, const GTLS_TicketPlain * p,
    unsigned char * out, size_t cap, size_t * out_len, GTLS_TicketScratch * w);

/**
 * Open a ticket: find the key by its name among those not expired at
 * @p now, verify and decrypt, and decode the state strictly. Only a state of
 * the protocol @p version (0x0304 or 0x0303) is returned: a 1.2 ticket where
 * a 1.3 PSK is expected, or the reverse, is not one. A state too long for
 * @p w's work area (one with an identity) is decrypted into a block from
 * @p allocator, wiped and freed before this returns. A state with an identity
 * gives @p out an owned block (the leaf and the policy OIDs, which
 * @p out->leaf and @p out->policies point into) that the caller releases with
 * ::gtls_ticket_plain_release before it wipes or drops @p out.
 *
 * @return ::GTLS_OK; ::GTLS_ERR_OOM (nothing is in @p out); or
 *   ::GTLS_ERR_MISMATCH for anything that is not a good ticket under a key
 *   this server holds: too short or too long, an unknown or expired key, a
 *   tag that fails, a state that does not decode, a state of the other
 *   protocol version. The caller falls back to a full handshake on a
 *   mismatch; nothing there is an attack on the connection.
 */
GTLS_Result gtls_ticket_open(const GTLS_TicketKey * keys, size_t count,
    int64_t now, uint16_t version, const unsigned char * ticket, size_t len,
    GTLS_TicketPlain * out, GTLS_TicketScratch * w, const GTLS_Allocator * allocator);

/** Wipe and free the identity block an opened state owns, if any, and clear its pointers. */
void gtls_ticket_plain_release(const GTLS_Allocator * allocator, GTLS_TicketPlain * p);

/**
 * 1 when a ticket issued at @p p->issued, presented at @p now with the
 * obfuscated age @p obfuscated_age, is live and its age is the one the
 * server computes, to within @p window_ms milliseconds. All arithmetic is in
 * 64 bits on values already bounded: nothing here can overflow.
 */
int gtls_ticket_fresh(const GTLS_TicketPlain * p, int64_t now,
    uint32_t obfuscated_age, uint32_t window_ms);

/**
 * The session a client holds. A TLS 1.3 one is a PSK and its ticket. A TLS
 * 1.2 one is a master secret and either a ticket (RFC 5077) or the server's
 * session id (RFC 5246), never both: ticket_len is 0 for an id session.
 */
struct GTLS_Session {
  const GTLS_Allocator * allocator;
  uint16_t version;                 /* 0x0304 or 0x0303 */
  uint32_t suite;                   /* a suite of that version */
  uint32_t lifetime;
  uint32_t age_add;                 /* TLS 1.3 */
  uint32_t max_early_data;          /* TLS 1.3 */
  int64_t received;
  unsigned char host[255];
  size_t host_len;
  unsigned char alpn[255];
  size_t alpn_len;
  unsigned char psk[GTLS_HASH_MAX]; /* TLS 1.3 */
  size_t psk_len;
  unsigned char master12[GTLS_TLS12_MASTER_LEN]; /* TLS 1.2: the master secret */
  int ems;                          /* TLS 1.2: always 1 (this library requires extended_master_secret) */
  unsigned char sid[32];            /* TLS 1.2: the server's session id, for an id session */
  size_t sid_len;
  unsigned char * ticket;
  size_t ticket_len;
  int client_auth;                  /* 1: the handshake it came from authenticated this client */
  unsigned char client_leaf[32];    /* SHA-256 of the certificate it sent; zero without client_auth */
  /* What the handshake it came from found of the server's path. */
  int64_t server_not_after;         /* the earliest notAfter on the path; INT64_MAX when not known (a test's verdict) */
  unsigned char rev_fp[GTLS_TICKET_FP_LEN]; /* the client's revocation configuration (GTLS_Context::rev_fp) */
  int rev;                          /* 1: the check was configured, and @p rev_bound and the identifiers hold */
  int64_t rev_bound;                /* the last second it is offered without a full handshake */
  GCERT_RevocationId rev_ids[GTLS_REV_IDS_MAX]; /* the path's but the anchor's, the leaf's first */
  size_t rev_id_count;
};

/** A zeroed session with room for a ticket of @p ticket_len bytes, or NULL. */
GTLS_Session * gtls_session_alloc(const GTLS_Allocator * allocator, size_t ticket_len);
/** A copy of @p from, or NULL. */
GTLS_Session * gtls_session_copy(const GTLS_Allocator * allocator, const GTLS_Session * from);

#endif /* GHOTI_IO_GTLS_SRC_SESSION_SESSION_INTERNAL_H */
