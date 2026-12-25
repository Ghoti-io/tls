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
 * @file client_internal.h
 *
 * The context and connection objects, and the seams tests use.
 *
 * The seams are declared here and nowhere in include/, so the shipped
 * library neither exports them nor lets a caller set them. They exist for
 * two reasons. RFC 8448's server certificate is a 1024-bit RSA key in a
 * certificate that says it is not a CA, which a real chain check rightly
 * refuses, so the known-answer test has to supply its own verdict on the
 * chain; and the trace's ClientHello is not the one this library builds, so
 * the test hands over those bytes and the keys that go with them. Everything
 * after those two substitutions is the code that ships. A test that wants
 * the real chain check does not set the seam, and the default is the only
 * one a caller can reach.
 *
 * The random seam covers what this library draws: randoms, ECDH scalars,
 * ticket nonces. The ML-KEM key pair and encapsulation of a hybrid group
 * draw inside security, from the kernel generator, which this library cannot
 * replace; a handshake in a hybrid group is therefore never reproducible, and
 * a test that needs one to be sets the ECDH groups.
 */

#ifndef GHOTI_IO_GTLS_SRC_CLIENT_CLIENT_INTERNAL_H
#define GHOTI_IO_GTLS_SRC_CLIENT_CLIENT_INTERNAL_H

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/conn.h>
#include <ghoti.io/tls/context.h>
#include <ghoti.io/tls/record.h>
#include <ghoti.io/tls/status.h>

#include <ghoti.io/security/slhdsa.h>
#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem768.h>

#include "../msg/msg_internal.h"
#include "../record/record_internal.h"
#include "../schedule/schedule_internal.h"
#include "../session/session_internal.h"

/** The most key shares a client's ClientHello carries: a hybrid and an ECDH group. */
#define GTLS_CLIENT_SHARES_MAX 2u

/** The most groups a context lists: the three hybrids and the three ECDH groups. */
#define GTLS_GROUPS_MAX 6u
/** The groups of the default list: every one but SecP384r1MLKEM1024, which a caller lists. */
#define GTLS_DEFAULT_GROUPS 5u

/** The most a ClientHello can come to, header included, and so the most a server accepts. */
#define GTLS_HELLO_MAX 65540u
#define GTLS_ALPN_WIRE_MAX 1024u
/** Longest signature list a context takes: room for every scheme this library
 * knows (25) at once. */
#define GTLS_SIG_ALGS_MAX 32u
/** The TLS 1.2 suites built, and so the most a context lists. */
#define GTLS_TLS12_SUITES_MAX 6u

/**
 * One identity an endpoint presents: a chain it owns a copy of, the key that
 * signs for it (borrowed from the caller, who keeps it alive), and the names
 * a server's is chosen for (a client's has none).
 */
typedef struct GTLS_ServerIdentity {
  unsigned char * chain;          /* the DER certificates, back to back */
  size_t * chain_len;             /* chain_count entries */
  size_t chain_count;
  size_t chain_bytes;
  const GCERT_Key * key;
  uint32_t key_kind;
  /* For an RSA key, emLen as RFC 8017 section 9.1.1 has it, the bytes of a
   * PSS encoding: ceil((modBits - 1) / 8). 0 for other keys. */
  size_t rsa_em_len;
  unsigned char * names;          /* the names, back to back, lower-cased */
  size_t * name_len;              /* name_count entries */
  size_t name_count;
  size_t names_bytes;             /* all of names */
  /* The scheme each signature on the chain below its anchor maps to, as TLS
   * 1.2 and TLS 1.3 read it (gtls_cert_signature_scheme), worked out once
   * when the context is made so that no ClientHello pays for parsing the
   * chains. schemes_known is 0 when a certificate did not parse: then no
   * list admits the chain. */
  uint16_t schemes12[GTLS_CERT_MAX];
  uint16_t schemes13[GTLS_CERT_MAX];
  size_t scheme_count;
  int schemes_known;
  /* Where each certificate's issuer Name is in @p chain, for a client to
   * match a CertificateRequest's certificate_authorities; issuer_len 0 for a
   * certificate that did not parse. */
  size_t issuer_off[GTLS_CERT_MAX];
  size_t issuer_len[GTLS_CERT_MAX];
  /* 1 when the leaf's TLS feature extension lists status_request (RFC 7633
   * must-staple), read once when the context is made. */
  int must_staple;
} GTLS_ServerIdentity;

struct GTLS_Context {
  const GTLS_Allocator * allocator;
  GTLS_Role role;
  unsigned versions;
  const GCERT_TrustStore * trust;
  GTLS_ServerIdentity * identities;
  size_t identity_count;
  size_t default_identity;
  int strict_server_name;           /* refuse a server_name no identity's names serve (unrecognized_name) */
  int require_server_name;          /* refuse a ClientHello without server_name */
  GTLS_Suite suites[3];
  size_t suite_count;
  GTLS_Group groups[GTLS_GROUPS_MAX];
  size_t group_count;
  GCERT_SigScheme sig_algs[GTLS_SIG_ALGS_MAX];
  size_t sig_alg_count;
  /* What this end asks the peer to sign with (a client's signature_algorithms,
   * a server's CertificateRequest): sig_algs without the schemes none of whose
   * signatures fits max_signature_bytes. sig_algs itself also says what this
   * end signs with, which that limit has nothing to do with. */
  GCERT_SigScheme accept_algs[GTLS_SIG_ALGS_MAX];
  size_t accept_alg_count;
  GCERT_SigScheme sig_algs_cert[GTLS_SIG_ALGS_MAX]; /* signature_algorithms_cert; 0 entries: not sent */
  size_t sig_alg_cert_count;
  GTLS_Tls12Suite tls12_suites[GTLS_TLS12_SUITES_MAX];
  size_t tls12_suite_count;
  unsigned char alpn[GTLS_ALPN_WIRE_MAX];
  size_t alpn_len;
  /* A server's list under TLS 1.2: alpn without the names that are selected
   * only under TLS 1.3. Filled when there are any such names. */
  unsigned char alpn12[GTLS_ALPN_WIRE_MAX];
  size_t alpn12_len;
  int alpn12_differs;
  int middlebox_compat;
  GTLS_Limits limits;
  /* A server's tickets. */
  GTLS_TicketKey ticket_keys[GTLS_TICKET_KEYS_MAX];
  size_t ticket_key_count;
  unsigned ticket_count;            /* sent after each handshake; 0 sends none */
  uint32_t ticket_lifetime;         /* seconds */
  uint32_t ticket_age_window;       /* seconds */
  /* Early data: a server's allowance and replay decision, a client's offer cap. */
  uint32_t max_early_data;
  GTLS_AntiReplayFn anti_replay;
  void * anti_replay_user;
  int omit_end_of_early_data;       /* QUIC: no EndOfEarlyData is sent, hashed or waited for */
  /* Client authentication. A client's identities are in identities above. */
  GTLS_ClientAuthMode client_auth;  /* a server's mode */
  int post_handshake_auth;          /* a client offers post_handshake_auth; a server may request after the handshake */
  /* A server's CertificateRequest, whole: it is the same for every full
   * handshake (an empty context, the lists, the hints and an empty
   * status_request), so it is built, and its size checked, once when the
   * context is made. */
  unsigned char * cr_msg;
  size_t cr_len;
  /* The TLS 1.3 request a server sends after the handshake, built the same
   * way without status_request (a client's staple there is not asked for
   * yet), when the context allows post-handshake requests. */
  unsigned char * pha_cr_msg;
  size_t pha_cr_len;
  /* The TLS 1.2 request (RFC 5246 section 7.4.4), built the same way when
   * TLS 1.2 is enabled: certificate_types from sig_algs, the same list and
   * the same hints. */
  unsigned char * cr12_msg;
  size_t cr12_len;
  size_t hint_count;                /* names in its certificate_authorities */
  unsigned char policy_oids[GTLS_REQUIRED_POLICIES_MAX][255]; /* the required policies, copied */
  const unsigned char * policy_ptr[GTLS_REQUIRED_POLICIES_MAX];
  size_t policy_len[GTLS_REQUIRED_POLICIES_MAX];
  size_t policy_count;
  GTLS_ClientIdentityFn select_identity;
  void * select_identity_user;
  GTLS_PeerPolicyFn peer_policy;
  void * peer_policy_user;
  /* The revocation check of the peer's path (context.h): a client's of the
   * server's, a server's of the client's. The store and the responders are
   * borrowed; the policy is a copy, its soft_fail set from the mode when the
   * check runs. */
  GTLS_RevocationMode revocation_mode;
  GTLS_RevocationScope revocation_scope;
  GTLS_RevocationFetch revocation_fetch;
  GCERT_RevocationPolicy revocation_policy;
  GCERT_Limits revocation_limits;   /* GTLS_ContextConfig::revocation_limits, copied */
  int has_revocation_limits;
  GCERT_RevocationStore * revocation_store;
  const GCERT_OcspLocalResponder * revocation_responders;
  size_t revocation_responder_count;
  /* GTLS_ContextConfig::revocation_crl_issuers, one copy: each certificate
   * parsed, and the same bytes as the arrays the check takes. */
  unsigned char * crl_issuer_der;
  GCERT_X509 * crl_issuers;
  const void ** crl_issuer_ptr;
  size_t * crl_issuer_len;
  size_t crl_issuer_count;
  /* Resumption (context.h): whether any revocation setting is not its
   * default, which makes tickets and sessions always carry a revocation
   * bound and the path's identifiers (one whose check decided anything from
   * a staple carries them too); the interval a soft verdict that left a
   * certificate unchecked stays resumable for (a server's held to its
   * ticket lifetime), and that interval as configured, which the
   * fingerprint covers; and the fingerprint of every revocation setting,
   * which a client's sessions carry and a server's identity fingerprint
   * covers. */
  int rev_configured;
  uint32_t rev_recheck;
  uint32_t rev_recheck_given;
  unsigned char rev_fp[GTLS_TICKET_FP_LEN];
  /* What this end staples for its own certificates (status.h); borrowed. */
  GTLS_StatusStore * status_store;
  /* A server with a mode: the fingerprint its tickets with a client's
   * identity are bound to (the anchors, sig_algs, sig_algs_cert and the
   * required policies, as they were when the context was made). */
  unsigned char cauth_fp[GTLS_TICKET_FP_LEN];
};

/**
 * The states of the client's table, RFC 8446 appendix A.1. The denominator of
 * the state-machine fuzzer is this list.
 */
typedef enum GTLS_State {
  GTLS_STATE_NEW = 0,       /* made, ClientHello not yet built */
  GTLS_STATE_WAIT_SH,       /* ClientHello sent; wants ServerHello or HRR */
  GTLS_STATE_WAIT_SH2,      /* HelloRetryRequest answered; wants ServerHello */
  GTLS_STATE_WAIT_EE,       /* wants EncryptedExtensions */
  GTLS_STATE_WAIT_CERT,     /* wants Certificate */
  GTLS_STATE_WAIT_CV,       /* wants CertificateVerify */
  GTLS_STATE_WAIT_FIN,      /* wants the server's Finished */
  GTLS_STATE_CONNECTED,     /* handshake complete; NewSessionTicket only */
  GTLS_STATE_FAILED,        /* terminal */
  /* The server's side of the same table, RFC 8446 appendix A.2. */
  GTLS_STATE_S_WAIT_CH,     /* started; wants the first ClientHello */
  GTLS_STATE_S_WAIT_CH2,    /* HelloRetryRequest sent; wants the second ClientHello */
  GTLS_STATE_S_WAIT_FIN,    /* flight sent; wants the client's Finished */
  GTLS_STATE_S_WAIT_EOED,   /* flight sent with early data accepted; wants early records and EndOfEarlyData */
  /* A TLS 1.2 client's states (RFC 5246 section 7.3), entered from WAIT_SH by
   * a ServerHello that chose 1.2; they end in CONNECTED or FAILED as above. */
  GTLS_STATE_WAIT_CERT12,   /* wants Certificate */
  GTLS_STATE_WAIT_SKE,      /* wants ServerKeyExchange */
  GTLS_STATE_WAIT_SHD,      /* wants ServerHelloDone */
  GTLS_STATE_WAIT_CCS12,    /* ClientKeyExchange and Finished queued, or a resumption accepted; wants the server's ChangeCipherSpec */
  GTLS_STATE_WAIT_FIN12,    /* reading under the server's keys; wants its Finished */
  GTLS_STATE_WAIT_NST12,    /* session_ticket acknowledged; wants NewSessionTicket (RFC 5077 section 3.3) ahead of the ChangeCipherSpec */
  /* A TLS 1.2 server's states, entered from S_WAIT_CH by a ClientHello that
   * settled on 1.2; they end in CONNECTED or FAILED. */
  GTLS_STATE_S_WAIT_CKE,    /* flight through ServerHelloDone sent; wants ClientKeyExchange */
  GTLS_STATE_S_WAIT_CCS12,  /* keys made; wants the client's ChangeCipherSpec */
  GTLS_STATE_S_WAIT_FIN12,  /* reading under the client's keys; wants its Finished */
  /* A TLS 1.3 server that sent a CertificateRequest: after its flight it
   * wants the client's Certificate, then (for a non-empty one) its
   * CertificateVerify, then S_WAIT_FIN. */
  GTLS_STATE_S_WAIT_CERT,   /* wants the client's Certificate */
  GTLS_STATE_S_WAIT_CV,     /* wants the client's CertificateVerify */
  /* TLS 1.2 client authentication, on a server that sent a CertificateRequest. */
  GTLS_STATE_S_WAIT_CERT12, /* flight through ServerHelloDone sent; wants the client's Certificate */
  GTLS_STATE_S_WAIT_CV12,   /* ClientKeyExchange in after a chain; wants the client's CertificateVerify */
  GTLS_STATE_COUNT
} GTLS_State;

/** Everything secret a connection holds, in one place so one call wipes it. */
typedef struct GTLS_Secrets {
  GTLS_Transcript transcript;
  GTLS_Schedule schedule;
  unsigned char x25519[32];
  unsigned char p256[32];
  unsigned char p384[48];
  /* The record layer's keys and the traffic secrets they came from (the
   * latter are what a key update advances). */
  GTLS_RecordKeys rd;
  GTLS_RecordKeys wr;
  unsigned char rd_secret[GTLS_HASH_MAX];
  unsigned char wr_secret[GTLS_HASH_MAX];
  /* TLS 1.2: the premaster secret, from the ServerKeyExchange until the
   * client's flight; and the master secret, until the server's Finished. */
  unsigned char pms12[GTLS_KX_MAX];
  size_t pms12_len;
  unsigned char master12[GTLS_TLS12_MASTER_LEN];
  /* Post-handshake authentication: the transcript of one request and its
   * answer, a copy of @p transcript (which stays as it was at the client's
   * Finished) with the CertificateRequest and the answer added. A server
   * holds it while its request is outstanding, a client while it answers. */
  GTLS_Transcript pha_transcript;
} GTLS_Secrets;

/** The bytes CertificateVerify signs fit this: 64 spaces, a context string, a zero byte and a hash. */
#define GTLS_CV_CONTENT_MAX (64u + 34u + 1u + GTLS_HASH_MAX)

/** What a good ticket gave a server: the state it held and which identity of the offer it was. */
typedef struct GTLS_Resume {
  int active;
  size_t index;
  GTLS_TicketPlain plain;
} GTLS_Resume;

/**
 * The room kept in a connection's output beside a Certificate for the rest
 * of the flight it is part of: build_identity and the CertificateRequest
 * check it when the context is made, and the staple choosers leave it when
 * they take room for staples. It covers the largest CertificateVerify and
 * Finished (TLS 1.3, either role), and the largest ServerKeyExchange and the
 * ServerHelloDone (TLS 1.2).
 */
#define GTLS_FLIGHT_RESERVE 1024u /* asserted against those messages in staple.c */

/** The longest RSA, ECDSA or Ed25519 signature: a 4096-bit RSA modulus. */
#define GTLS_SIG_CLASSICAL_MAX 512u

/** 1 for a key of any SLH-DSA set, pure or HashSLH-DSA. */
static inline int gtls_key_kind_is_slhdsa(uint32_t kind) {
  return kind >= GCERT_X509_SLHDSA_SHA2_128S && kind <= GCERT_X509_HASH_SLHDSA_SHAKE_256F;
}

/** 1 for an SLH-DSA SignatureScheme (draft-reddy-tls-slhdsa), 0x0911 to
 * 0x091C: the pure sets in the draft's order (also their OIDs'), the six SHA2
 * sets and then the six SHAKE sets. */
static inline int gtls_scheme_is_slhdsa(unsigned scheme) {
  return scheme >= GCERT_SIG_SLHDSA_SHA2_128S && scheme <= GCERT_SIG_SLHDSA_SHAKE_256F;
}

/** The one length of a signature under the SLH-DSA scheme @p scheme. */
static inline size_t gtls_slhdsa_scheme_len(unsigned scheme) {
  return gsec_slhdsa_signature_len(GSEC_SLHDSA_SHA2_128S + (scheme - GCERT_SIG_SLHDSA_SHA2_128S));
}

/**
 * ::GTLS_FLIGHT_RESERVE for a flight signed by a key of kind @p key_kind
 * (::GCERT_X509_RSA and the like, 0 for none). An ML-DSA signature is
 * several times the longest classical one, and an SLH-DSA one more than that,
 * and the reserve grows by the difference; for any other key it is
 * ::GTLS_FLIGHT_RESERVE.
 */
static inline size_t gtls_flight_reserve(uint32_t key_kind) {
  size_t sig = key_kind == GCERT_X509_MLDSA44 ? 2420u
      : key_kind == GCERT_X509_MLDSA65 ? 3309u
      : key_kind == GCERT_X509_MLDSA87 ? 4627u : GTLS_SIG_CLASSICAL_MAX;

  /* A HashSLH-DSA key signs no handshake, so it needs no more room. */
  if (key_kind >= GCERT_X509_SLHDSA_SHA2_128S && key_kind <= GCERT_X509_SLHDSA_SHAKE_256F) {
    sig = gsec_slhdsa_signature_len(
        GSEC_SLHDSA_SHA2_128S + (key_kind - GCERT_X509_SLHDSA_SHA2_128S));
  }
  return GTLS_FLIGHT_RESERVE + (sig - GTLS_SIG_CLASSICAL_MAX);
}

/** 1 for an ML-DSA SignatureScheme, which only TLS 1.3 has (draft-ietf-tls-mldsa). */
static inline int gtls_scheme_is_mldsa(unsigned scheme) {
  return scheme == GCERT_SIG_MLDSA44 || scheme == GCERT_SIG_MLDSA65 ||
      scheme == GCERT_SIG_MLDSA87;
}

/** 1 for a scheme only TLS 1.3 has: ML-DSA's and SLH-DSA's. */
static inline int gtls_scheme_is_tls13_only(unsigned scheme) {
  return gtls_scheme_is_mldsa(scheme) || gtls_scheme_is_slhdsa(scheme);
}

/**
 * The room for a signature of @p key: ::GCERT_SIG_MAX, which callers hold on
 * the stack or in the connection, or the key's own when it is longer
 * (SLH-DSA), which they allocate.
 */
static inline size_t gtls_sig_cap(const GCERT_Key * key) {
  size_t n = gcert_key_signature_max(key);

  return n > GCERT_SIG_MAX ? n : GCERT_SIG_MAX;
}

/** A CertificateVerify or ServerKeyExchange around a signature of @p sig_len
 * bytes: its header, the scheme and the length. */
#define GTLS_CV_MSG_LEN(sig_len) (4u + 2u + 2u + (sig_len))

/** The longest CertificateVerify message a signature of at most
 * ::GCERT_SIG_MAX bytes makes: its header, the scheme, the length and the
 * signature. */
#define GTLS_CV_MSG_MAX (4u + 2u + 2u + GCERT_SIG_MAX)

/** The longest ServerKeyExchange: a CertificateVerify's parts after the ECDH
 * parameters. An application's signer may fill the whole signature. */
#define GTLS_SKE_MSG_MAX (GTLS_CV_MSG_MAX + 4u + GTLS_KX_MAX)

/**
 * The bound on a TLS 1.2 ServerHello this library builds: the buffer it is
 * built in, so a larger one fails to build rather than overrun the room the
 * staple chooser left for it.
 */
#define GTLS_SERVER_HELLO12_MAX 4096u

/** The staples this end sends with a chain: held under a reference until released. */
typedef struct GTLS_StapleSet {
  struct GTLS_StatusEntry * held[GTLS_CERT_MAX];
  const unsigned char * der[GTLS_CERT_MAX];  /* NULL: none sent for that position */
  size_t len[GTLS_CERT_MAX];
  size_t count;                              /* the chain's length */
  size_t sent;                               /* positions with a staple */
  GTLS_StapleReport report;                  /* what the connection reports once the flight is out */
} GTLS_StapleSet;

/** Everything the server's flight derives that must not outlive it. */
typedef struct GTLS_FlightScratch {
  unsigned char ecdhe[GTLS_KX_MAX];
  unsigned char th[GTLS_HASH_MAX];
  unsigned char verify[GTLS_HASH_MAX];
  unsigned char content[GTLS_CV_CONTENT_MAX];
  unsigned char sig[GCERT_SIG_MAX];
  unsigned char th_ch[GTLS_HASH_MAX];   /* the transcript through the ClientHello, for the early secret */
  GTLS_StapleSet staples;               /* the staples taken for the Certificate, released by the flight */
} GTLS_FlightScratch;

/**
 * The temporaries that hold or derive a secret, kept in the connection instead
 * of on the stack. A secret on the stack cannot be looked at once the function
 * has returned (what a scan of the stack finds is mostly the callees' own
 * copies), so a wipe of one could be removed and no test would notice. These
 * can: every function that uses a member wipes it on every path out of it, and
 * the tests ask ::gtls_conn_scratch_is_wiped after every call into a connection,
 * a failing one included. ::gtls_conn_fail does not wipe them for the
 * function: a wipe that only a failure's blanket would have made is not seen.
 *
 * What remains on the stack is public (hello parameters, key shares, a
 * hash of nothing), a hash state over handshake bytes, or inside a primitive
 * of `security`; design.md section "What is wiped, and what can be seen" lists them.
 */
typedef struct GTLS_Scratch {
  unsigned char th[GTLS_HASH_MAX];            /* a transcript hash */
  unsigned char binder[GTLS_HASH_MAX];        /* a binder this end computed */
  unsigned char verify[GTLS_HASH_MAX];        /* a Finished this end computed */
  unsigned char fin[4 + GTLS_HASH_MAX];       /* ... as the message */
  unsigned char ecdhe[GTLS_KX_MAX];           /* the (EC)DHE shared secret */
  unsigned char content[GTLS_CV_CONTENT_MAX]; /* what CertificateVerify covers */
  unsigned char next[GTLS_HASH_MAX];          /* the traffic secret a key update is making */
  unsigned char secret[GTLS_HASH_MAX];        /* a traffic secret copied to derive keys for one look */
  GTLS_RecordKeys keys;                       /* ... and the keys they gave */
  GTLS_MacScratch mac;                        /* finished and binder keys, the expected MAC */
  GTLS_TicketScratch ticket;                  /* sealing and opening a ticket */
  GTLS_Resume resume;                         /* server: what the offered tickets gave */
  GTLS_TicketPlain opened;                    /* server: one ticket, opened */
  GTLS_TicketPlain issue;                     /* server: the state of a ticket being issued */
  unsigned char ticket_wire[GTLS_TICKET_MAX]; /* ... and the ticket made */
  unsigned char iv[GTLS_TICKET_NONCE_LEN];    /* ... its nonce */
  unsigned char age[4];                       /* ... its age_add, as drawn */
  GTLS_FlightScratch flight;                  /* server: the flight */
  GTLS_Tls12Keys keys12;                      /* TLS 1.2: the key block, split */
  GTLS_Prf12Scratch prf12;                    /* TLS 1.2: the PRF's temporaries */
} GTLS_Scratch;

typedef GTLS_Result (*GTLS_RandomFn)(void * user, void * out, size_t n);
typedef GTLS_Result (*GTLS_ChainFn)(void * user, const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, int64_t unix_time);
/**
 * A server's handshake signature, in place of the identity's key, with
 * @p scheme over @p content into @p out (at most @p cap bytes, the length in
 * @p out_len). Which signature it is, it reads from ::gtls_conn_version(conn),
 * which is settled before the server signs:
 *
 * - 0x0304: a TLS 1.3 CertificateVerify. @p content is what RFC 8446 section
 *   4.4.3 signs (the padding, the server's context string, the transcript
 *   hash), and @p scheme is read as TLS 1.3 reads it (::gcert_key_sign).
 * - 0x0303: a TLS 1.2 ServerKeyExchange. @p content is ClientHello.random,
 *   ServerHello.random and the ServerECDHParams (RFC 5246 section 7.4.3, RFC
 *   8422 section 5.4), and @p scheme is read as TLS 1.2 reads it: an ECDSA
 *   code names the hash and the key's own curve signs
 *   (::gcert_key_sign_tls12).
 */
typedef GTLS_Result (*GTLS_SignFn)(void * user, const GTLS_Conn * conn,
    unsigned scheme, const unsigned char * content, size_t content_len,
    unsigned char * out, size_t cap, size_t * out_len);

/** The bytes of the context a server's post-handshake CertificateRequest carries. */
#define GTLS_PHA_CONTEXT_LEN 32u

/**
 * Where a server is in the client's answer to its post-handshake
 * CertificateRequest (RFC 8446 section 4.6.2). The connection stays
 * CONNECTED throughout: application data and KeyUpdates may come before the
 * answer, nothing may come inside it.
 */
typedef enum GTLS_PhaState {
  GTLS_PHA_NONE = 0,      /* no request outstanding */
  GTLS_PHA_WAIT_CERT,     /* request sent; wants the client's Certificate */
  GTLS_PHA_WAIT_CV,       /* a chain came; wants its CertificateVerify */
  GTLS_PHA_WAIT_FIN,      /* wants the client's Finished */
  GTLS_PHA_WAIT_REVOCATION /* the answer is whole; its chain's revocation check is suspended for evidence the caller fetches */
} GTLS_PhaState;

/** Which interface a connection is driven through; the first call decides. */
typedef enum GTLS_Mode {
  GTLS_MODE_NONE = 0,
  GTLS_MODE_MESSAGE = 1,  /* gtls_conn_feed / pending_output: handshake messages by epoch */
  GTLS_MODE_STREAM = 2    /* gtls_conn_stream_*: records over a byte stream */
} GTLS_Mode;

struct GTLS_Conn {
  const GTLS_Context * context;
  const GTLS_Allocator * allocator;
  GTLS_State state;
  GTLS_Result failure;
  unsigned alert;
  unsigned char * host;
  size_t host_len;
  int host_is_ip;

  GTLS_RandomFn random_fn;
  void * random_user;
  GTLS_ChainFn chain_fn;
  void * chain_user;
  /* Server-side test seams, see gtls_conn_set_server_hooks. */
  GTLS_SignFn sign_fn;
  void * sign_user;
  const unsigned char * seam_ee_prefix;
  size_t seam_ee_prefix_len;
  const unsigned char * const * seam_chain;
  const size_t * seam_chain_len;
  size_t seam_chain_count;
  unsigned seam_scheme;
  int seam_no_not_after;       /* a test's: the client path's notAfter cannot be read, as when a certificate on it no longer parses */

  uint16_t version;            /* 0x0304 or 0x0303 once the ServerHello is accepted or built; 0 before */
  GTLS_Suite suite;           /* TLS 1.3 */
  GTLS_Tls12Suite suite12;    /* TLS 1.2 */
  GTLS_Group group;           /* the group the server's share is in (TLS 1.2: the ServerKeyExchange's curve) */
  GTLS_Group share_groups[GTLS_CLIENT_SHARES_MAX]; /* the groups of the shares last sent */
  size_t share_count;
  GTLS_Group hrr_group;
  int retried;
  int ems12;                  /* TLS 1.2: both hellos carried extended_master_secret (RFC 7627) */

  GTLS_Buf in;                /* the message being assembled, header included */
  GTLS_Buf out[GTLS_EPOCH_COUNT];
  GTLS_Buf hello;             /* the first ClientHello, whole message */
  unsigned char session_id[32];
  size_t session_id_len;
  size_t hs_total;
  unsigned tickets;

  GTLS_Secrets sec;
  /* A client's ML-KEM decapsulation key, mlkem_dk_len bytes (its set's), for
   * the hybrid share it sent: allocated when that share is made, and wiped
   * and freed wherever the ECDH keys are wiped (gtls_conn_wipe_kx), so a
   * server, and a client that offers no hybrid, never holds one. */
  unsigned char * mlkem_dk;
  size_t mlkem_dk_len;
  GTLS_Scratch scratch;       /* see GTLS_Scratch; zero between calls */
  unsigned char * rec_scratch; /* stream: a record's plaintext, GTLS_RECORD_CIPHERTEXT_MAX bytes, allocated when first needed and zero between records */

  unsigned char alpn_selected[255];
  size_t alpn_selected_len;
  int sni_acknowledged;
  unsigned char * leaf;
  size_t leaf_len;
  GTLS_Limits limits;

  /* The server's choices. */
  GTLS_Role role;
  size_t identity_index;
  unsigned scheme;                  /* the CertificateVerify scheme chosen */
  int sni_matched;
  unsigned char * client_sni;       /* the host_name the client sent */
  size_t client_sni_len;

  /* The record layer. */
  GTLS_Mode mode;
  GTLS_Buf rbuf;                    /* the record being assembled, header included */
  GTLS_Buf wire;                    /* records waiting to be sent */
  GTLS_Buf app_in;                  /* decrypted application data not yet read */
  GTLS_Epoch rd_epoch;              /* the epoch of the installed read keys */
  GTLS_Epoch wr_epoch;              /* the epoch of the installed write keys */
  int ccs_sent;
  unsigned ccs_seen;
  int early_skip;             /* server: the first ClientHello offered early_data, which is not accepted, so the records that do not decrypt are skipped */
  size_t early_skipped;       /* server: bytes of records skipped so far */
  int hello_flushed;                /* the first ClientHello has gone out */
  int server_finished_read;         /* a TLS 1.3 client verified the server's Finished: its send key is
                                     * the handshake one from here (RFC 8446 appendix A.1), whether or
                                     * not its own flight, which installs that key, has gone */
  int peer_closed;                  /* close_notify received */
  int local_closed;                 /* close_notify sent */
  unsigned peer_alert;
  unsigned key_updates;             /* KeyUpdates received, in all */
  unsigned ku_run;                  /* ... since application data with content last arrived */
  unsigned empty_run;               /* empty application-data records since one with content */
  unsigned warnings;                /* warning alerts ignored, in all */
  unsigned ku_queued;               /* KeyUpdate messages queued, not yet sealed */
  int ku_answer_queued;             /* ... one of them asking for nothing back (an answer) */

  /* Resumption. */
  int resumed;                      /* the handshake is an abbreviated one */
  int tickets_wanted;               /* server: the ClientHello listed psk_dhe_ke, without which no TLS 1.3 ticket is sent (RFC 8446 section 4.2.9) */
  GTLS_Session * offer;             /* client: the session on offer in the ClientHello in flight, until the ServerHello decides (NULL: none is) */
  int64_t offer_time;               /* client: the second it was handed over */
  size_t offer_identity;            /* client: the identity an authenticated offer was established with */
  GTLS_Session ** sessions;         /* client: the sessions the server has sent */
  size_t session_count;
  size_t session_cap;

  /* TLS 1.2. */
  unsigned char server_random[GTLS_TLS12_RANDOM_LEN];
  unsigned char client_random[GTLS_TLS12_RANDOM_LEN]; /* server: the ClientHello's, for the key block and the signature */
  unsigned char sid12[32];          /* the session id the server gave, which a session-ID session resumes with */
  size_t sid12_len;
  GTLS_Session * pending12;         /* client: the session a NewSessionTicket made, kept once the server's Finished verifies */
  int ticket12_acked;               /* the ServerHello acknowledged session_ticket: a client waits for NewSessionTicket, a server sends one */
  unsigned char kx12_pub[GTLS_KX_MAX]; /* the client's ECDHE public key, for its ClientKeyExchange */
  size_t kx12_pub_len;
  unsigned renegotiations;          /* renegotiation attempts refused, after the handshake: a client's HelloRequests, a server's ClientHellos */
  unsigned hello_requests_ignored;  /* HelloRequests a client ignored during its 1.2 handshake, under the same cap */
  unsigned noreneg_owed;            /* warnings no_renegotiation owed, waiting for room in the output */

  /* Early data. */
  GTLS_EarlyStatus early_status;    /* none; client: offered, not yet answered; accepted; rejected */
  uint32_t early_max;               /* client: the most it may send; server: the most it takes */
  int decline_early;                /* client: gtls_conn_offer_early_data said not on this connection */
  uint32_t early_used;              /* client: bytes sent; server: bytes taken (an empty record counts one) */
  GTLS_Buf early_in;                /* server: early data received, until read */
  GTLS_Buf early_sent;              /* client: early data sent, until the answer is known; handed back if rejected */
  GTLS_Suite early_suite;           /* client: the suite of the session, whose PSK keys the early records */
  unsigned char early_alpn[255];    /* client: the ALPN protocol of the session */
  size_t early_alpn_len;

  /* The peer's chain as it was received (either role, either version), kept
   * for gtls_conn_peer_chain and the policy callback: the policy set points
   * into it. The leaf is also in @p leaf above. */
  unsigned char * peer;             /* the DER certificates, back to back */
  size_t peer_block_len;            /* all of @p peer: from a ticket it holds more than the certificate */
  size_t peer_len[GTLS_CERT_MAX];
  size_t peer_count;
  GCERT_Chain peer_path;            /* the path that validated it, when peer_has_path */
  int peer_has_path;
  GCERT_PolicySet peer_policies;
  int peer_from_ticket;             /* server: @p peer is a resumed identity, the leaf then the policy OIDs, with no path */
  int64_t peer_not_after;           /* the earliest notAfter on the peer's validated path, or the resumed ticket's or session's */
  int peer_not_after_known;         /* @p peer_not_after was read from the validated path, or came with the ticket or session resumed (tickets and sessions need it; revocation does not) */
  /* What a ticket (a server's, carrying its client's identity) or a session
   * (a client's) made on this connection seals of the peer's revocation
   * (revocation.c): set once the check has let the path through, or from
   * the ticket or session resumed. @p rev_seals says whether there is
   * anything to seal: always under a configured check, and under one that
   * is not, when the check decided a certificate from evidence (a staple).
   * Without @p rev_ready a context whose check is configured makes nothing
   * resumable, nor, with @p rev_seals, does @p rev_unidentified (a path
   * certificate ::gcert_revocation_id could not identify). */
  int rev_ready;
  int rev_seals;
  int rev_unidentified;
  int64_t rev_bound;                /* INT64_MAX without @p rev_seals */
  GCERT_RevocationId rev_ids[GTLS_REV_IDS_MAX]; /* the path's but the anchor's, the leaf's first */
  size_t rev_id_count;
  /* The OCSP responses the peer stapled, back to back, by the index of the
   * certificate each came with in @p peer (1.3: each entry's; 1.2, a
   * client's only: the CertificateStatus, for the leaf), and the revocation
   * check's report once it has run (NULL before, and when none runs). */
  unsigned char * staples;
  size_t staples_len;
  size_t staple_len[GTLS_CERT_MAX]; /* 0: none for that certificate */
  int status_echoed;                /* 1.2: the ServerHello acknowledged status_request */
  int status_seen;                  /* 1.2: a CertificateStatus was received */
  GTLS_RevocationReport * revocation;
  /* A handshake suspended for revocation evidence the caller fetches
   * (GTLS_ContextConfig::revocation_fetch): what it waits for and how to go
   * on, NULL when it is not suspended (revocation.c). While it is, what is
   * fed is held: @p held_msg the message interface's feeds, each as its
   * epoch (one byte), its length (four, big-endian) and its bytes; and
   * @p held_rec the stream interface's bytes, as they came. Both are
   * replayed in order once the handshake resumes, all of it (gtls_conn_hold
   * bounds what that can put in the application buffer). @p held_charge is
   * what is held as gtls_conn_hold counts it, and @p held_mark the offset in
   * @p held_rec of the next record header it has not yet counted. */
  struct GTLS_RevWait * rev_wait;
  /* After a refusal for a revocation that rests on evidence that ought to be
   * replaced, what to fetch (gtls_conn_revocation_refresh), kept until the
   * connection is freed; NULL otherwise. Its wants point into the kept chain
   * as a suspension's do. */
  struct GTLS_RevWait * rev_refresh;
  GTLS_Buf held_msg;
  GTLS_Buf held_rec;
  size_t held_charge;
  size_t held_mark;
  /* What this end stapled to the chain it sent (gtls_conn_staple_report),
   * and whether the peer asked: a server's ClientHello offered an ocsp
   * status_request; a client's handshake CertificateRequest carried
   * status_request. A server's own CertificateRequest always asks in the
   * handshake (cr_status_asked), never after it. */
  GTLS_StapleReport staple_report;
  GTLS_StapleReport staple_pending; /* client: its answer's, made the report once its Finished is queued */
  int status_asked;
  int cr_status_asked;              /* server: the outstanding request asked the client for staples */
  int ticket_withheld;              /* server: a ticket was not issued (1.3) or sent empty (1.2), for max_ticket_bytes or an identity that could not be sealed; client: a session was not kept, for a server path that could not be identified */

  /* The handshake messages as sent and received, for a TLS 1.2
   * CertificateVerify (RFC 5246 section 7.4.8), held only while one may be
   * made or checked (gtls_conn_raw_start, gtls_conn_raw_drop). It is not in
   * @p sec: that wipe would lose the block, not free it. */
  GTLS_RawTranscript raw;

  /* Client authentication (both versions). */
  GTLS_ClientAuthStatus cauth;      /* the outcome gtls_conn_client_auth reports */
  size_t cauth_identity;            /* client: the identity sent, with GTLS_CLIENT_AUTH_AUTHENTICATED */
  GTLS_ClientAuthStatus cauth_next; /* what cauth becomes: a client's once its flight is queued, a server's once the client's Finished is in */
  size_t cauth_next_identity;
  unsigned cauth_scheme;            /* client: the CertificateVerify scheme chosen */
  int cert_requested;               /* the handshake carried a CertificateRequest: a client took one, a server sent one */

  /* Post-handshake authentication (TLS 1.3, RFC 8446 section 4.6.2). */
  int pha_offered;                  /* the ClientHello carried post_handshake_auth: a client sent it, a server read it */
  GTLS_PhaState pha_state;          /* server: where the answer to its request is */
  GTLS_ClientAuthMode pha_mode;     /* server: what an empty answer means (request or require) */
  unsigned char pha_ctx[GTLS_PHA_CONTEXT_LEN]; /* server: the outstanding request's context */
  unsigned pha_count;               /* requests sent (server) or answered (client), against max_post_handshake_auth */
  int peer_post_handshake;          /* server: @p peer answered a post-handshake request */
  unsigned tickets_issued;          /* server: TLS 1.3 tickets issued; the next one's nonce */
};

/**
 * 1 for a server context that checks clients' certificates: it has a
 * ::GTLS_ClientAuthMode, or it may ask after the handshake. Its trust store,
 * certificate lists, hints, required policies and ticket fingerprint exist
 * for that.
 */
int gtls_context_checks_clients(const GTLS_Context * x);

/**
 * Whether a name is an IP literal, as gcert_ip_parse reads one, alone or in
 * brackets. A server takes such a host_name as no name (an address is not a
 * HostName, RFC 6066 section 3), and an identity may not answer to one.
 */
int gtls_name_is_ip_literal(const unsigned char * name, size_t len);

/* ------------------------------------------------ shared by the two roles */

/** Fail the connection: record the reason and alert, send the alert, wipe. */
GTLS_Result gtls_conn_fail(GTLS_Conn * c, GTLS_Result result, unsigned alert);
/** Failure of a parser or a buffer, with the alert its result calls for. */
GTLS_Result gtls_conn_fail_parse(GTLS_Conn * c, GTLS_Result result);
GTLS_Result gtls_conn_illegal(GTLS_Conn * c);
GTLS_Result gtls_conn_unexpected(GTLS_Conn * c);
/** Queue handshake bytes at @p epoch; a full queue fails the connection. */
GTLS_Result gtls_conn_queue(GTLS_Conn * c, GTLS_Epoch epoch, const void * data,
    size_t n);
/** Random bytes from the seam or the kernel generator. */
GTLS_Result gtls_conn_draw(GTLS_Conn * c, void * out, size_t n);
/** 1 for a hybrid group of RFC 10024, which only TLS 1.3 negotiates. */
int gtls_group_is_hybrid(unsigned group);
/**
 * A client's key shares, one per group of @p groups (at most
 * ::GTLS_CLIENT_SHARES_MAX, at most one of them a hybrid), the private
 * halves kept in the secrets after the ones held before are wiped. A hybrid
 * share and a share for its ECDH group hold the same ECDH key
 * (RFC 9954 section 3.2 allows it within one
 * ClientHello). Under TLS 1.2 it makes the client's ECDHE key.
 */
GTLS_Result gtls_conn_gen_shares(GTLS_Conn * c, const GTLS_Group * groups,
    size_t count, GTLS_KeyShare * shares);
/** ::gtls_conn_gen_shares for one group. */
GTLS_Result gtls_conn_gen_share(GTLS_Conn * c, GTLS_Group group,
    GTLS_KeyShare * share);
/**
 * A client's shared secret with the server's share in @p group, one of the
 * groups it sent a share for, into @p out (::GTLS_KX_MAX bytes). For a
 * hybrid group it is the concatenation of the two parts in the group's
 * order, each written in place. ::GTLS_ERR_PROTOCOL is the peer's fault
 * (illegal_parameter): a share of the wrong length, which for a hybrid is a
 * ciphertext of the wrong length, a point the curve refuses, or an X25519
 * result of all zeros. Anything else (::GTLS_ERR_INTERNAL for a
 * decapsulation that fails) is internal_error.
 */
GTLS_Result gtls_conn_shared_secret(GTLS_Conn * c, GTLS_Group group,
    const unsigned char * kx, size_t kx_len, unsigned char * out,
    size_t * out_len);
/**
 * A TLS 1.3 server's share in @p group for the client's share @p kx, and
 * the shared secret, as ::gtls_conn_shared_secret writes it. For a hybrid
 * group the ML-KEM part of @p mine is the ciphertext of an encapsulation to
 * the client's key. ::GTLS_ERR_PROTOCOL is the client's fault
 * (illegal_parameter): a share of the wrong length, an encapsulation key
 * that fails FIPS 203 section 7.2's check, a point the curve refuses, or an
 * X25519 result of all zeros; anything else is internal_error.
 */
GTLS_Result gtls_conn_server_share(GTLS_Conn * c, GTLS_Group group,
    const unsigned char * kx, size_t kx_len, GTLS_KeyShare * mine,
    unsigned char * out, size_t * out_len);
/** Wipe the ephemeral private keys, the ML-KEM decapsulation key among them. */
void gtls_conn_wipe_kx(GTLS_Conn * c);
/** The connection's limits with the cap on extensions lifted, for parsing our own messages. */
GTLS_Limits gtls_conn_own_limits(const GTLS_Conn * c);
/** The common part of making a connection. */
GTLS_Result gtls_conn_alloc(const GTLS_Context * context, GTLS_Conn ** out);
/** The epoch the next bytes received must be tagged with, in this state. */
GTLS_Epoch gtls_conn_expected_epoch(GTLS_State state);

/**
 * The bytes CertificateVerify signs (RFC 8446 section 4.4.3): 64 spaces, the
 * context string for @p server (1) or the client (0), a zero byte, and the
 * transcript hash @p th of @p hlen bytes. @p out holds at least
 * ::GTLS_CV_CONTENT_MAX. The client verifies over it and the server signs
 * over it, so the string is written once.
 */
/** 1 for a scheme TLS 1.3 allows in CertificateVerify, which has no PKCS#1 and no SHA-1. */
int gtls_cv_scheme_ok(unsigned scheme);

size_t gtls_cv_content(int server, const void * th, size_t hlen,
    unsigned char * out);

/** The message state machine, for the stream layer: ::gtls_conn_feed without the mode check. */
GTLS_Result gtls_conn_feed_stream(GTLS_Conn * c, GTLS_Epoch epoch,
    const void * data, size_t len, int64_t unix_time);

/** Handle one message in the server's table; see server.c. */
GTLS_Result gtls_server_on_message(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now);
/** Start a server: arm it for the first ClientHello. */
GTLS_Result gtls_server_start(GTLS_Conn * c);
/** Handle a KeyUpdate received in stream mode; see stream.c. */
GTLS_Result gtls_conn_on_key_update(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len);
/** Free the record layer's buffers. */
void gtls_stream_free(GTLS_Conn * c);
/** Turn queued handshake output into records. A failed connection sends nothing more. */
GTLS_Result gtls_stream_flush(GTLS_Conn * c);
/**
 * Install the early write keys while the early secret still exists, for a
 * client about to queue EndOfEarlyData (which is sealed under them, and the
 * secret is wiped as it is queued). A no-op when they are installed.
 */
GTLS_Result gtls_stream_pin_early(GTLS_Conn * c);
/**
 * 1 when a leaf key of kind @p key (::GCERT_X509_RSA and the like) can
 * authenticate TLS 1.2 suite @p suite: ECDSA and EdDSA keys for ECDHE_ECDSA,
 * RSA for ECDHE_RSA. The handshake and the context's checks share it.
 */
int gtls_tls12_key_fits_suite(uint32_t suite, uint32_t key);

/** What a ServerKeyExchange signs: the two randoms and the ServerECDHParams (at most 4 + 255 bytes). */
#define GTLS_SKE_SIGNED_MAX (2u * GTLS_TLS12_RANDOM_LEN + 4u + 255u)

/** Seal and queue @p alert under the keys in use; for failure, best effort. */
GTLS_Result gtls_stream_send_alert(GTLS_Conn * c, unsigned level, unsigned description);
/**
 * TLS 1.2: answer a HelloRequest after the handshake with a warning
 * no_renegotiation, now or, when the output is full, at the next flush; and
 * never under the key's last record number, which is close_notify's.
 */
GTLS_Result gtls_stream_refuse_renegotiation(GTLS_Conn * c);

/** Wipe and free the sessions a connection holds and the one it offered. */
void gtls_conn_drop_sessions(GTLS_Conn * c);

/** The default chain and name check, which is what ships. */
GTLS_Result gtls_verify_chain(void * user, const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, int64_t unix_time);

/**
 * ::gtls_verify_chain, handing back the validated path it built in @p chain,
 * for the checks that read the path after it.
 */
GTLS_Result gtls_verify_chain_path(const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, int64_t unix_time, GCERT_Chain * chain,
    GCERT_PolicySet * policies);

/**
 * The peer's chain, either role: kept in the connection (::GTLS_Conn::peer),
 * checked by the test seam or by ::gtls_verify_chain_path and, when the
 * context has a certificate list, ::gtls_verify_chain_schemes; and the leaf
 * kept. Fails the connection on a refusal, with the alert the role names
 * (a server's: unsupported_certificate for a purpose or key kind it does
 * not take).
 */
GTLS_Result gtls_conn_check_peer_chain(GTLS_Conn * c, const GTLS_CertificateMsg * cert,
    int64_t now);

/** Fill @p out from what the connection kept of the peer's chain (no state checks). */
void gtls_conn_fill_peer_chain(const GTLS_Conn * c, GTLS_PeerChain * out);

/**
 * Run the context's ::GTLS_PeerPolicyFn, if any, over the peer's chain. A
 * refusal fails the connection with ::GTLS_ERR_POLICY and `access_denied`.
 */
GTLS_Result gtls_conn_run_peer_policy(GTLS_Conn * c);

/**
 * Keep the staples of a received chain: @p staples[i] with @p staple_lens[i]
 * bytes (NULL with 0 for none) came with the certificate at index i of the
 * kept chain, @p count of them. Called once per connection; failure fails it.
 */
GTLS_Result gtls_conn_keep_staples(GTLS_Conn * c, const unsigned char * const * staples,
    const size_t * staple_lens, size_t count);

/**
 * A client's revocation check of the server's validated path (context.h),
 * at @p now, once the server has proven possession of its key and before the
 * policy callback: the report is kept for ::gtls_conn_revocation and the
 * callback, and a refusal fails the connection with its result and alert. It
 * does nothing on a server, without a received chain (a resumption), or
 * without a validated path (the test seam's verdict).
 */
GTLS_Result gtls_conn_check_revocation(GTLS_Conn * c, int64_t now, unsigned cont,
    const unsigned char * msg, size_t msg_len);

/**
 * How a handshake suspended for revocation evidence goes on once the caller
 * resumes it (::gtls_conn_check_revocation's @p cont): from the point the
 * check returned to, in the handler that ran it. A TLS 1.3 client's
 * continuation needs the server's Finished (@p msg), which the suspension
 * keeps a copy of.
 */
#define GTLS_REV_CLIENT13 1u
#define GTLS_REV_CLIENT12 2u
#define GTLS_REV_SERVER13 3u
#define GTLS_REV_SERVER12 4u
/* A server's check of the chain answering its post-handshake request
 * (TLS 1.3): the connection is connected, and records keep being processed
 * while it waits (::gtls_conn_suspended is 0 for it). */
#define GTLS_REV_SERVER_PHA 5u

/**
 * The rest of each handler after the revocation check, run by
 * ::gtls_conn_revocation_resume: the policy callback and what follows it,
 * as the handler would have gone on, with the handler's temporaries wiped
 * on every path out. client.c and server.c.
 */
GTLS_Result gtls_client13_after_revocation(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now);
GTLS_Result gtls_client12_after_revocation(GTLS_Conn * c, int64_t now);
GTLS_Result gtls_server13_after_revocation(GTLS_Conn * c, int64_t now);
GTLS_Result gtls_server12_after_revocation(GTLS_Conn * c, int64_t now);
GTLS_Result gtls_server_pha_after_revocation(GTLS_Conn * c, int64_t now);

/**
 * Take what a resumed client session sealed of the server's path (its
 * notAfter, revocation bound and identifiers) into the connection, for the
 * sessions the resumed handshake makes (client.c, at the resumption).
 */
void gtls_client_resumed_revocation(GTLS_Conn * c);

/**
 * 1 when the post-handshake answer's chain is not yet reported: its
 * messages are still coming, or its revocation check waits.
 */
int gtls_conn_pha_unreported(const GTLS_Conn * c);

/**
 * A server's acceptance of its client's chain once the revocation check has
 * passed: the policy callback, and the outcome (clientauth.c). And the
 * outcome of a refusal by the check, which a refusal after a suspension
 * records the same way.
 */
GTLS_Result gtls_server_accept_client(GTLS_Conn * c);
GTLS_Result gtls_server_client_refused(GTLS_Conn * c, GTLS_Result result);

/**
 * 1 when the handshake is suspended for revocation evidence (not a post-
 * handshake check's suspension, under which records keep flowing). While it is,
 * ::gtls_conn_hold keeps what is fed (@p epoch is the message interface's,
 * or GTLS_EPOCH_COUNT for the stream's bytes), counting each message
 * feed's bytes and each record's payload, never less than
 * GTLS_HOLD_CHARGE_MIN for one, and fails the connection with
 * GTLS_ERR_LIMIT and internal_error once that passes
 * ::gtls_conn_hold_bound. ::gtls_conn_hold_room is what the buffers may
 * hold with the framing.
 */
#define GTLS_HOLD_CHARGE_MIN 5u
int gtls_conn_suspended(const GTLS_Conn * c);
GTLS_Result gtls_conn_hold(GTLS_Conn * c, unsigned epoch, const unsigned char * data,
    size_t len);
size_t gtls_conn_hold_bound(const GTLS_Conn * c);
size_t gtls_conn_hold_room(const GTLS_Conn * c);

/**
 * Feed what the stream interface held while the handshake was suspended,
 * all of it, the application buffer's bound lifted while it does: what was
 * held is already bounded (stream.c).
 */
GTLS_Result gtls_stream_replay_held(GTLS_Conn * c, int64_t now);

/**
 * Feed one message-interface entry held while suspended (client.c's feed,
 * with every check it makes).
 */
GTLS_Result gtls_conn_feed_held(GTLS_Conn * c, GTLS_Epoch epoch, const unsigned char * data,
    size_t len, int64_t now);

/** Free the suspension and what was held, wiped. Nothing when there is none. */
void gtls_conn_revocation_drop(GTLS_Conn * c);
/** Free what GTLS_Conn::rev_refresh holds, the same way. */
void gtls_conn_refresh_drop(GTLS_Conn * c);

/**
 * Must-staple (RFC 7633): 1 when @p cert's TLS feature extension lists
 * status_request, 0 when it does not or has none, -1 when the list cannot
 * be read (never, for a certificate the parser accepted: it checks the
 * extension whole). Every caller refuses -1, never reading it as 0: a
 * certificate passed in (an identity, a status store's) as
 * ::GTLS_ERR_INVALID, a peer's validated path as ::GTLS_ERR_INTERNAL.
 */
int gtls_cert_must_staple(const GCERT_X509 * cert);


/**
 * Choose the staples for the chain this end is about to send (@p chain,
 * @p lens, @p count certificates, leaf first), at @p now, from the
 * context's status store: each held response that is fresh is taken, under
 * a reference, while it fits @p room bytes in all (each costs its length
 * plus 8, its framing either way); with @p leaf_only only the leaf's is
 * looked for (TLS 1.2), and the others are reported withheld for the
 * version. Writes the report into @p out, marking a must-staple leaf that
 * goes without (@p must_staple, when the peer asked); nothing reaches the
 * connection's report or the store's counter until ::gtls_staples_commit,
 * once what was chosen has been built and queued. Never fails: a response
 * it cannot send is withheld.
 */
void gtls_staples_choose(GTLS_Conn * c, const unsigned char * const * chain,
    const size_t * lens, size_t count, int must_staple, int leaf_only, size_t room,
    int64_t now, GTLS_StapleSet * out);

/** Release what ::gtls_staples_choose took, and wipe the set. */
void gtls_staples_release(GTLS_Conn * c, GTLS_StapleSet * set);

/**
 * The flight whose staples @p report describes (GTLS_StapleSet::report) has
 * been built and queued: make it the connection's report, and count a
 * must-staple leaf that went without. A flight that fails never calls this,
 * so it reports nothing sent and counts nothing.
 */
void gtls_staples_commit(GTLS_Conn * c, const GTLS_StapleReport * report);
/**
 * 1 when the peer's identity may be reported before the handshake ends: a
 * server whose client is AUTHENTICATED, which a TLS 1.3 resumption makes so
 * before early data, so that the data can be attributed.
 */
int gtls_conn_identity_known(const GTLS_Conn * c);
/**
 * Whether an opened ticket's session may resume as far as the client's
 * identity goes: under ::GTLS_CLIENT_AUTH_REQUIRE only one with an identity;
 * one with an identity only on a server with a mode, until the earliest
 * notAfter on its path, under the configuration fingerprint it was sealed
 * with, and as far as its revocation goes (gtls_revocation_resumable).
 */
int gtls_server_identity_resumable(const GTLS_Conn * c, const GTLS_TicketPlain * t,
    int64_t now);
/**
 * Whether a session that sealed revocation @p rev (a bound and @p count
 * identifiers) may resume under context @p x at @p now, either role: only a
 * session that sealed one under a context whose check is configured, and
 * none otherwise; until the bound; and while @p x's store holds no evidence
 * that one of the certificates may be revoked
 * (::gcert_revstore_may_be_revoked). 0 passes it over for a full handshake.
 */
int gtls_revocation_resumable(const GTLS_Context * x, int rev, int64_t bound,
    const GCERT_RevocationId * ids, size_t count, int64_t now);
/**
 * Take the identity of an opened ticket that resumes as the peer's: its
 * block moves to the connection (the leaf, then the policies), with no path.
 * Nothing for a ticket without one. Fails the connection on no memory.
 */
GTLS_Result gtls_server_resume_identity(GTLS_Conn * c, GTLS_TicketPlain * t);

/**
 * A server's handling of the client's Certificate (S_WAIT_CERT) and
 * CertificateVerify (S_WAIT_CV), and, once the client's Finished has
 * verified, the policy callback and the outcome. clientauth.c.
 */
GTLS_Result gtls_server_on_client_certificate(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now);
GTLS_Result gtls_server_on_client_certificate_verify(GTLS_Conn * c,
    const unsigned char * msg, size_t msg_len);
GTLS_Result gtls_server_finish_client_auth(GTLS_Conn * c, int64_t now, unsigned cont);

/**
 * The TLS 1.2 raw transcript (::GTLS_Conn::raw). Start holds it, bounded by
 * what a handshake can come to (every message received counts against
 * ::GTLS_Limits::max_handshake_total, and what this end sends against its
 * output twice over), and takes the ClientHello. Absorb puts a handshake
 * message into the running transcript and, while it is held, the raw one.
 * Drop wipes and frees it, and is the one way it is let go. Start and absorb
 * fail the connection on an error.
 */
GTLS_Result gtls_conn_raw_start(GTLS_Conn * c, const unsigned char * hello, size_t len);
GTLS_Result gtls_conn_absorb(GTLS_Conn * c, const unsigned char * msg, size_t len);
void gtls_conn_raw_drop(GTLS_Conn * c);

/**
 * Post-handshake authentication (RFC 8446 section 4.6.2), clientauth.c.
 *
 * A server's handling of a message while its request is outstanding
 * (::GTLS_Conn::pha_state is not GTLS_PHA_NONE): the client's Certificate,
 * CertificateVerify and Finished, in turn, and nothing else once the
 * Certificate is in. A client's handling of a CertificateRequest on a
 * connected connection: refused unless it offered the extension, over the
 * record stream and not under h2, else answered at once, at the application
 * epoch.
 */
GTLS_Result gtls_server_on_pha_message(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now);
GTLS_Result gtls_client_on_pha_request(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now);
/** 1 for a server between the client's Certificate and its Finished, where nothing else may come. */
int gtls_conn_pha_answer_open(const GTLS_Conn * c);
/** 1 when ALPN selected HTTP/2, under which RFC 8740 section 3 forbids post-handshake authentication. */
int gtls_conn_alpn_is_h2(const GTLS_Conn * c);
/**
 * The client's application traffic secret of the generation its next
 * record at the application epoch will be sealed under: the installed one
 * (or, before its Finished has gone, the first), moved on once for each
 * KeyUpdate queued ahead of it. Into @p out, one digest; stream.c.
 */
GTLS_Result gtls_stream_client_next_write_secret(GTLS_Conn * c, unsigned char * out);

/**
 * A server's handling of the client's TLS 1.2 Certificate (S_WAIT_CERT12)
 * and CertificateVerify (S_WAIT_CV12), over the bytes in ::GTLS_Conn::raw.
 * clientauth.c.
 */
GTLS_Result gtls_server_on_client_certificate12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now);
GTLS_Result gtls_server_on_client_certificate_verify12(GTLS_Conn * c,
    const unsigned char * msg, size_t msg_len);

/**
 * A client's TLS 1.2 flight up to its ClientKeyExchange's place: the
 * Certificate answering a request (the chain, or empty), queued and
 * absorbed. A no-op when no request came. And, once the ClientKeyExchange is
 * in, its CertificateVerify over ::GTLS_Conn::raw when it sent a chain, after
 * which the buffer is dropped and the outcome set. clientauth.c.
 */
GTLS_Result gtls_client_send_certificate12(GTLS_Conn * c);
GTLS_Result gtls_client_send_certificate_verify12(GTLS_Conn * c);

/**
 * A client's handling of a CertificateRequest (TLS 1.3 in WAIT_CERT, TLS 1.2
 * in WAIT_SHD): the identity is chosen now (or none). Under TLS 1.3 it is
 * sent by ::gtls_client_send_answer once the server's Finished has verified:
 * Certificate, then CertificateVerify when there is a chain (a no-op when no
 * request came); under TLS 1.2 by the two functions above. clientauth.c.
 */
GTLS_Result gtls_client_on_certificate_request(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len);
GTLS_Result gtls_client_send_answer(GTLS_Conn * c, int64_t now);

/**
 * Can an identity's key make a signature under @p scheme: an RSA-PSS one
 * needs emLen >= 2 hLen + 2, the salt as long as the digest (RFC 8017
 * section 9.1.1, RFC 8446 section 4.2.3).
 */
int gtls_identity_key_can_sign(const GTLS_ServerIdentity * id, unsigned scheme);

/**
 * The scheme that names @p cert's signature, made with a key of kind
 * @p issuer_key, or 0 when none does. RSA signatures in certificates are
 * PKCS#1 v1.5 (RFC 8446 section 4.2.3 gives those codes to certificates); the
 * parser reads no RSASSA-PSS signature. Under TLS 1.2 an ECDSA signature
 * names its hash only; under TLS 1.3 the issuer's curve as well, and an
 * @p issuer_key of 0 (not known: the anchor a server's chain ends at is not
 * in it) is taken to be the curve the hash belongs with.
 */
unsigned gtls_cert_signature_scheme(const GCERT_X509 * cert, uint32_t issuer_key, int tls12);

/**
 * The `signature_algorithms_cert` check (RFC 8446 section 4.2.3, and RFC 5246
 * section 7.4.2 as RFC 8446 updates it): every signature on the validated
 * path below the anchor maps to a scheme in the context's list. Under TLS 1.3
 * an ECDSA signature names its curve, which is the issuer key's; under 1.2 it
 * names the hash only. A signature with no scheme (MD5, SHA-1) maps to none.
 * Called after ::gtls_verify_chain_path accepted @p certificate, with the
 * path it built (not built again, so the path checked is the path
 * validated), and only when the list is configured.
 *
 * @return ::GTLS_OK; ::GTLS_ERR_CERT_INVALID when a signature does not map
 *   (`unsupported_certificate`).
 */
GTLS_Result gtls_verify_chain_schemes(const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, const GCERT_Chain * chain);

/**
 * Queue the server's NewSessionTickets for a connected connection (the end of
 * the handshake does it; a test calls it to meet the check that the resumption
 * secret was kept). ::GTLS_ERR_INTERNAL, failing the connection, without it.
 */
GTLS_Result gtls_server_issue_tickets(GTLS_Conn * c, int64_t now);

/** Test seams. See the file comment. */
void gtls_conn_set_hooks(GTLS_Conn * conn, GTLS_RandomFn random_fn,
    void * random_user, GTLS_ChainFn chain_fn, void * chain_user);

/**
 * The server's test seams. RFC 8448's certificate is a 1024-bit RSA key whose
 * private half the RFC does not print, and its CertificateVerify is an
 * RSA-PSS signature with a salt this library cannot be told to reuse; its
 * EncryptedExtensions carries extensions the server does not send. So a test
 * of the server against that trace supplies: the chain to send in place of
 * an identity's, the scheme to name, a signer that stands in for the key
 * (and which the test uses to check the RFC's signature against the content
 * the server built), and extensions to put before its own. Everything else,
 * the transcript, the schedule, the Finished, is the shipped code.
 */
void gtls_conn_set_server_hooks(GTLS_Conn * conn, GTLS_SignFn sign_fn,
    void * sign_user, const unsigned char * const * chain,
    const size_t * chain_len, size_t chain_count, unsigned scheme,
    const unsigned char * ee_prefix, size_t ee_prefix_len);

/**
 * Start with a ClientHello someone else built (RFC 8448's), and the X25519
 * private key whose public half is in it.
 */
GTLS_Result gtls_conn_start_raw(GTLS_Conn * conn, const void * hello,
    size_t hello_len, const void * x25519_private);

/** The internal state, for the state-table tests. */
GTLS_State gtls_conn_state(const GTLS_Conn * conn);

/** Which secret to read out for tests. */
typedef enum GTLS_SecretId {
  GTLS_SECRET_EARLY = 0,
  GTLS_SECRET_HANDSHAKE,
  GTLS_SECRET_MASTER,
  GTLS_SECRET_CLIENT_HS,
  GTLS_SECRET_SERVER_HS,
  GTLS_SECRET_CLIENT_AP,
  GTLS_SECRET_SERVER_AP,
  GTLS_SECRET_CLIENT_EARLY
} GTLS_SecretId;

/** Copy out one of the schedule's secrets; the digest length is in @p len. */
GTLS_Result gtls_conn_debug_secret(const GTLS_Conn * conn, GTLS_SecretId id,
    void * out, size_t cap, size_t * len);

/** 1 when every byte of the connection's secrets is zero, and of its scratch (see GTLS_Scratch). */
int gtls_conn_secrets_are_wiped(const GTLS_Conn * conn);

/**
 * 1 when the connection's scratch is zero: what it is between any two calls
 * into the connection, whether the first succeeded or not (it is not the
 * secrets, which a live connection holds). The tests ask after every call.
 */
int gtls_conn_scratch_is_wiped(const GTLS_Conn * conn);

/** The transcript hash so far, under the connection's hash. */
GTLS_Result gtls_conn_debug_transcript(const GTLS_Conn * conn, void * out,
    size_t cap, size_t * len);

#endif /* GHOTI_IO_GTLS_SRC_CLIENT_CLIENT_INTERNAL_H */
