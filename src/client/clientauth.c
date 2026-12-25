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
 * @file clientauth.c
 *
 * The peer's chain, either role, and client authentication in both versions:
 * a server's checks of the client's Certificate and CertificateVerify, a
 * client's choice of identity for a CertificateRequest and the messages it
 * answers with, the caller's policy callback, and the accessors. TLS 1.2's
 * CertificateVerify signs the handshake's own bytes (RFC 5246 section
 * 7.4.8), which ::GTLS_Conn::raw keeps.
 */

#include <ghoti.io/tls/macros.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

/* ------------------------------------------------------- the peer's chain */

/**
 * The alert for a refused chain. The two roles share it but for the purpose:
 * a client refusing a server's certificate for its extendedKeyUsage says
 * bad_certificate (what the interop suites pin), and a server refusing a
 * client's says unsupported_certificate, which RFC 8446 section 6.2 names
 * for a certificate of an unsupported type.
 */
static unsigned alert_for_chain(const GTLS_Conn * c, GTLS_Result result) {
  switch (result) {
    case GTLS_ERR_CERT_EXPIRED:
    case GTLS_ERR_CERT_NOT_YET_VALID:
      return GTLS_ALERT_CERTIFICATE_EXPIRED;
    case GTLS_ERR_CERT_ISSUER:
      return GTLS_ALERT_UNKNOWN_CA;
    case GTLS_ERR_CERT_PURPOSE:
      return c->role == GTLS_ROLE_SERVER ? GTLS_ALERT_UNSUPPORTED_CERTIFICATE
                                         : GTLS_ALERT_BAD_CERTIFICATE;
    case GTLS_ERR_LIMIT:
      return GTLS_ALERT_DECODE_ERROR;
    case GTLS_ERR_OOM:
      return GTLS_ALERT_INTERNAL_ERROR;
    default:
      return GTLS_ALERT_BAD_CERTIFICATE;
  }
}

/**
 * 1 when a leaf key of kind @p key can make a CertificateVerify under some
 * scheme of this server's list, as the version reads it (TLS 1.3 allows no
 * PKCS#1 there; TLS 1.2 does, and reads an ECDSA code as a hash only): a
 * client whose key can make none could never be verified, and its
 * certificate is of a kind this server does not take. Under TLS 1.2 this is
 * also the request's certificate_types, which are made from the same list.
 */
static int leaf_kind_usable(const GTLS_Context * x, uint32_t key, int tls12) {
  size_t i;

  for (i = 0; i < x->accept_alg_count; i++) {
    if (tls12 ? gcert_key_scheme_fits_tls12(x->accept_algs[i], key)
              : gtls_cv_scheme_ok((unsigned)x->accept_algs[i]) &&
                    gcert_key_scheme_fits(x->accept_algs[i], key)) {
      return 1;
    }
  }
  return 0;
}

/**
 * The earliest notAfter on a validated path (RFC 5280 section 4.1.2.5: the
 * certificate is valid through it): the leaf's, each intermediate's, and the
 * anchor's, whose dates path validation here checks too. Past it the path
 * no longer validates, so an identity resumed from a ticket ends there
 * whatever the leaf's own date. 0 when a certificate on it no longer parses,
 * which cannot happen to a path just validated and leaves nothing to resume.
 */
static int path_not_after(const GTLS_Conn * c, const GTLS_CertificateMsg * kept,
    const GCERT_Chain * path, int64_t * out) {
  GCERT_X509 x;
  const unsigned char * der = NULL;
  size_t der_len = 0;
  int64_t least;
  size_t i;

  if (gcert_x509_parse(kept->der[0], kept->der_len[0], &x) != GCERT_OK) {
    return 0;
  }
  least = x.not_after;
  for (i = 0; i < path->mid_count; i++) {
    size_t k = 1u + path->mid[i];

    if (k >= kept->count || gcert_x509_parse(kept->der[k], kept->der_len[k], &x) != GCERT_OK) {
      return 0;
    }
    if (x.not_after < least) {
      least = x.not_after;
    }
  }
  if (gcert_trust_get(c->context->trust, path->anchor, &der, &der_len) != GCERT_OK ||
      gcert_x509_parse(der, der_len, &x) != GCERT_OK) {
    return 0;
  }
  if (x.not_after < least) {
    least = x.not_after;
  }
  *out = least;
  return 1;
}

GTLS_Result gtls_conn_check_peer_chain(GTLS_Conn * c, const GTLS_CertificateMsg * cert,
    int64_t now) {
  GTLS_CertificateMsg kept;
  size_t total = 0;
  size_t off = 0;
  size_t i;
  int pathed = 0;
  GTLS_Result result;

  if (cert->count == 0 || cert->count > GTLS_CERT_MAX || c->peer != NULL) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The chain is kept, and checked as kept, so that the path and the policy
   * set the check reports point at the bytes the caller is later shown. */
  for (i = 0; i < cert->count; i++) {
    total += cert->der_len[i];
  }
  c->peer = gcu_allocator_malloc(c->allocator, total);
  if (c->peer == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->peer_block_len = total;
  kept = *cert;
  for (i = 0; i < cert->count; i++) {
    memcpy(c->peer + off, cert->der[i], cert->der_len[i]);
    kept.der[i] = c->peer + off;
    c->peer_len[i] = cert->der_len[i];
    off += cert->der_len[i];
  }
  c->peer_count = cert->count;
  if (c->chain_fn != NULL) {
    /* A test's verdict on the chain stands in for the whole default check,
     * the signature_algorithms_cert list's included: the seam exists for
     * chains the default check refuses (RFC 8448's), whose path it cannot
     * build. It reports no path. */
    result = c->chain_fn(c->chain_user, c, &kept, now);
  } else {
    result = gtls_verify_chain_path(c, &kept, now, &c->peer_path, &c->peer_policies);
    if (result == GTLS_OK && c->context->sig_alg_cert_count != 0) {
      result = gtls_verify_chain_schemes(c, &kept, &c->peer_path);
      if (result == GTLS_ERR_CERT_INVALID) {
        return gtls_conn_fail(c, result, GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
      }
    }
    pathed = result == GTLS_OK;
  }
  if (result == GTLS_OK && c->role == GTLS_ROLE_SERVER) {
    GCERT_X509 leaf;

    if (gcert_x509_parse(kept.der[0], kept.der_len[0], &leaf) != GCERT_OK) {
      result = GTLS_ERR_CERT_INVALID;
    } else if (!leaf_kind_usable(c->context, leaf.key, c->version == 0x0303u)) {
      result = GTLS_ERR_CERT_PURPOSE;
    }
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, alert_for_chain(c, result));
  }
  /* The path is reported only for a chain every check here passed, so that
   * after a later failure one is still told from a refused chain. Either
   * end keeps where the path's validity ends: a server for the tickets that
   * carry the client's identity (without it, the test seam's verdict, none
   * is sealed), a client for its sessions, which are not offered past it.
   * Not knowing it never unknows the path: the revocation check runs on the
   * path whatever its notAfter. */
  c->peer_has_path = pathed;
  c->peer_not_after_known = pathed && !c->seam_no_not_after &&
      path_not_after(c, &kept, &c->peer_path, &c->peer_not_after);
  c->leaf = gcu_allocator_malloc(c->allocator, kept.der_len[0]);
  if (c->leaf == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  memcpy(c->leaf, kept.der[0], kept.der_len[0]);
  c->leaf_len = kept.der_len[0];
  return GTLS_OK;
}

/* The connection keeps at most GTLS_CERT_MAX certificates, and the public
 * view has room for each. */
_Static_assert(GTLS_PEER_CHAIN_MAX >= GTLS_CERT_MAX, "a kept chain fits GTLS_PeerChain");

void gtls_conn_fill_peer_chain(const GTLS_Conn * c, GTLS_PeerChain * out) {
  const int pha = c->peer != NULL && c->peer_post_handshake;
  size_t off = 0;
  size_t i;

  memset(out, 0, sizeof *out);
  /* A chain the client sent after the handshake was received on this
   * connection, resumed or not. */
  out->resumed = c->resumed != 0 && !pha;
  out->post_handshake = pha;
  if (c->peer == NULL) {
    return;
  }
  for (i = 0; i < c->peer_count; i++) {
    out->der[i] = c->peer + off;
    out->der_len[i] = c->peer_len[i];
    off += c->peer_len[i];
  }
  out->count = c->peer_count;
  if (c->peer_has_path) {
    /* The leaf, then the intermediates from the leaf's side: the path lists
     * them from the anchor's, as indices into the pool, which is the chain
     * after its leaf. */
    out->path[0] = 0;
    for (i = 0; i < c->peer_path.mid_count; i++) {
      out->path[1u + i] = 1u + c->peer_path.mid[c->peer_path.mid_count - 1u - i];
    }
    out->path_count = 1u + c->peer_path.mid_count;
    out->anchor = c->peer_path.anchor;
    out->policies = c->peer_policies;
    if (c->revocation != NULL && c->revocation->count != 0) {
      out->revocation = c->revocation;
    }
  } else if (c->peer_from_ticket) {
    /* A resumed identity: the leaf alone, no path, and the policy set the
     * path was valid for when the ticket was sealed. */
    out->policies = c->peer_policies;
  }
}

GTLS_Result gtls_conn_run_peer_policy(GTLS_Conn * c) {
  const GTLS_Context * x = c->context;
  GTLS_PeerChain peer;

  if (x->peer_policy == NULL || c->peer == NULL) {
    return GTLS_OK;
  }
  gtls_conn_fill_peer_chain(c, &peer);
  if (x->peer_policy(x->peer_policy_user, c, &peer) != 1) {
    return gtls_conn_fail(c, GTLS_ERR_POLICY, GTLS_ALERT_ACCESS_DENIED);
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_peer_chain(const GTLS_Conn * c, GTLS_PeerChain * out) {
  if (c == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    /* What was received, for the caller to log why it failed: a refused
     * chain, with no path (the path is there only for a chain that passed
     * its own checks before something else failed). */
    gtls_conn_fill_peer_chain(c, out);
    return GTLS_OK;
  }
  if ((c->state != GTLS_STATE_CONNECTED && !gtls_conn_identity_known(c)) ||
      gtls_conn_pha_unreported(c)) {
    /* Nothing yet; and a chain answering a post-handshake request only once
     * its CertificateVerify, Finished, revocation check and the policy have
     * passed: until then what was reported before the request (a server
     * that has an identity asks for none). */
    memset(out, 0, sizeof *out);
    out->resumed = c->resumed != 0;
    return GTLS_OK;
  }
  gtls_conn_fill_peer_chain(c, out);
  return GTLS_OK;
}

int gtls_conn_identity_known(const GTLS_Conn * c) {
  /* A server's status is AUTHENTICATED only once every check of the
   * client's identity has passed: at the client's Finished after a full
   * handshake, which connects it, or when a TLS 1.3 resumption's binder and
   * the policy callback have, before any early data is taken. */
  return c->role == GTLS_ROLE_SERVER && c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED;
}

int gtls_server_identity_resumable(const GTLS_Conn * c, const GTLS_TicketPlain * t,
    int64_t now) {
  const GTLS_Context * x = c->context;

  if (!t->identity) {
    /* A session whose client was not authenticated resumes only where the
     * full handshake could have gone on without a certificate. */
    return x->client_auth != GTLS_CLIENT_AUTH_REQUIRE;
  }
  /* Past the path's earliest notAfter the identity no longer validates
   * (RFC 5280 section 4.1.2.5: the notAfter itself is inside), and a server
   * whose trust, lists, required policies or revocation settings changed
   * may no longer accept it. A server that checks no client has no
   * fingerprint (it stays all zero), which no sealed digest equals, so it
   * keeps no identity either. */
  if (now > t->not_after ||
      gsec_equal(t->fingerprint, x->cauth_fp, sizeof x->cauth_fp) != GSEC_OK) {
    return 0;
  }
  return gtls_revocation_resumable(x, t->rev, t->rev_bound, t->rev_ids, t->rev_id_count, now);
}

int gtls_revocation_resumable(const GTLS_Context * x, int rev, int64_t bound,
    const GCERT_RevocationId * ids, size_t count, int64_t now) {
  size_t i;

  /* A context whose check is configured resumes only what sealed a
   * revocation under it (the fingerprints say which configuration). What
   * sealed one is always held to it, configured or not: a check that was
   * not configured seals one when it decided anything from a staple. */
  if (!rev) {
    return !x->rev_configured;
  }
  /* Past the bound the evidence is stale, or the soft verdict due again: a
   * full handshake checks once more (the bound itself is inside). */
  if (now > bound || count == 0 || count > GTLS_REV_IDS_MAX) {
    return 0;
  }
  /* Evidence of a revocation the store took after the session was made,
   * whatever has checked it yet: the full handshake that follows judges it. */
  for (i = 0; i < count && x->revocation_store != NULL; i++) {
    int hit = 1;

    if (gcert_revstore_may_be_revoked(x->revocation_store, &ids[i], now, &hit) != GCERT_OK ||
        hit) {
      return 0;
    }
  }
  return 1;
}

GTLS_Result gtls_server_resume_identity(GTLS_Conn * c, GTLS_TicketPlain * t) {
  if (!t->identity) {
    return GTLS_OK;
  }
  if (c->peer != NULL || t->id_block == NULL || t->leaf != t->id_block) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->leaf = gcu_allocator_malloc(c->allocator, t->leaf_len);
  if (c->leaf == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  memcpy(c->leaf, t->leaf, t->leaf_len);
  c->leaf_len = t->leaf_len;
  /* The block moves to the connection: the leaf, then the policies, which
   * point into it. */
  c->peer = t->id_block;
  c->peer_block_len = t->id_block_len;
  c->peer_len[0] = t->leaf_len;
  c->peer_count = 1;
  c->peer_policies = t->policies;
  c->peer_from_ticket = 1;
  c->peer_not_after = t->not_after;
  /* What tickets issued on this connection seal again: the same bound and
   * identifiers, since nothing was checked anew. */
  c->rev_ready = 1;
  c->rev_seals = t->rev;
  c->rev_unidentified = 0;
  c->rev_bound = t->rev ? t->rev_bound : INT64_MAX;
  c->rev_id_count = t->rev && t->rev_id_count <= GTLS_REV_IDS_MAX ? t->rev_id_count : 0u;
  if (c->rev_id_count != 0) {
    memcpy(c->rev_ids, t->rev_ids, c->rev_id_count * sizeof c->rev_ids[0]);
  }
  t->id_block = NULL;
  t->leaf = NULL;
  t->rev_ids = NULL;
  return GTLS_OK;
}

GTLS_Result gtls_conn_client_auth(const GTLS_Conn * c, GTLS_ClientAuthStatus * status,
    size_t * identity) {
  if (c == NULL || status == NULL) {
    return GTLS_ERR_INVALID;
  }
  *status = c->cauth;
  if (identity != NULL) {
    *identity = c->role == GTLS_ROLE_CLIENT && c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED
        ? c->cauth_identity : GTLS_NO_IDENTITY;
  }
  return GTLS_OK;
}

/* ------------------------------------------------- a server's checks */

/** A failure that is the client's certificate's (or its absence's) fault. */
static GTLS_Result refuse(GTLS_Conn * c, GTLS_Result result, unsigned alert) {
  c->cauth = GTLS_CLIENT_AUTH_REFUSED;
  return gtls_conn_fail(c, result, alert);
}

/** After a check that failed the connection itself: was it a refusal? */
static GTLS_Result refused(GTLS_Conn * c, GTLS_Result result) {
  if (result != GTLS_ERR_OOM && result != GTLS_ERR_INTERNAL && result != GTLS_ERR_IO) {
    c->cauth = GTLS_CLIENT_AUTH_REFUSED;
  }
  return result;
}

/**
 * The client's Certificate, in the handshake or answering a post-handshake
 * request: @p ctx is the request's context, which it must echo, @p mode
 * says what an empty one means, and it joins @p t. *@p empty says whether it
 * was empty, in which case no CertificateVerify follows.
 */
static GTLS_Result on_client_certificate(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now, const unsigned char * ctx, size_t ctx_len,
    GTLS_ClientAuthMode mode, GTLS_Transcript * t, int * empty) {
  GTLS_CertificateMsg cert;
  GTLS_Result result;

  result = gtls_msg_parse_certificate(msg + 4, msg_len - 4u, &c->limits, &cert);
  if (result != GTLS_OK) {
    return refused(c, gtls_conn_fail_parse(c, result));
  }
  /* RFC 8446 section 4.4.2: the context echoes the request's (empty in the
   * handshake). It is not secret, and is compared whole all the same. */
  if (cert.context_len != ctx_len ||
      (ctx_len != 0 && gsec_equal(cert.context, ctx, ctx_len) != GSEC_OK)) {
    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  /* Section 4.4.2: an entry extension must answer one the request carried.
   * Every request this library sends, in the handshake or after it, carries
   * status_request, so a staple may come with any entry (section 4.4.2.1)
   * and the staple arm cannot be taken today; it stays, so that a request
   * that stopped asking would refuse what it did not ask for. Nothing else
   * is ever asked for. */
  if (cert.has_sct || cert.has_unknown_entry_ext ||
      (cert.staple_count != 0 && !c->cr_status_asked)) {
    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
  }
  *empty = cert.count == 0;
  if (cert.count == 0) {
    /* Section 4.4.2.4: no certificate. Under require it is refused with
     * certificate_required; under request the handshake goes on without
     * one, and no CertificateVerify follows. */
    if (mode == GTLS_CLIENT_AUTH_REQUIRE) {
      return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_CERTIFICATE_REQUIRED);
    }
    result = gtls_transcript_update(t, msg, msg_len);
    if (result != GTLS_OK) {
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
    c->cauth_next = GTLS_CLIENT_AUTH_DECLINED;
    return GTLS_OK;
  }
  result = gtls_conn_check_peer_chain(c, &cert, now);
  if (result == GTLS_OK && cert.staple_count != 0) {
    /* Judged with the rest of the evidence once the client has proven
     * possession (gtls_server_finish_client_auth). */
    result = gtls_conn_keep_staples(c, cert.staple, cert.staple_len, cert.count);
  }
  if (result != GTLS_OK) {
    return refused(c, result);
  }
  result = gtls_transcript_update(t, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

GTLS_Result gtls_server_on_client_certificate(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  int empty = 0;
  GTLS_Result result = on_client_certificate(c, msg, msg_len, now, NULL, 0,
      c->context->client_auth, &c->sec.transcript, &empty);

  if (result == GTLS_OK) {
    c->state = empty ? GTLS_STATE_S_WAIT_FIN : GTLS_STATE_S_WAIT_CV;
  }
  return result;
}

static int listed(const GCERT_SigScheme * list, size_t count, unsigned scheme) {
  size_t i;

  for (i = 0; i < count; i++) {
    if ((unsigned)list[i] == scheme) {
      return 1;
    }
  }
  return 0;
}

/** The client's CertificateVerify over @p t, which it then joins. */
static GTLS_Result on_client_cv_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, GTLS_Transcript * t) {
  const GTLS_Context * x = c->context;
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  GTLS_CertificateVerifyMsg cv;
  GCERT_X509 leaf;
  GCERT_Result verdict;
  size_t n;
  GTLS_Result result;

  result = gtls_msg_parse_certificate_verify(msg + 4, msg_len - 4u, &c->limits, &cv);
  if (result != GTLS_OK) {
    return refused(c, gtls_conn_fail_parse(c, result));
  }
  /* RFC 8446 section 4.4.3: a scheme the request listed (this server's
   * signature_algorithms), one TLS 1.3 allows in CertificateVerify, and one
   * the leaf's key makes. */
  if (!listed(x->accept_algs, x->accept_alg_count, cv.scheme) || !gtls_cv_scheme_ok(cv.scheme) ||
      gcert_x509_parse(c->leaf, c->leaf_len, &leaf) != GCERT_OK ||
      !gcert_key_scheme_fits((GCERT_SigScheme)cv.scheme, leaf.key)) {
    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  /* Over the transcript through the client's Certificate, under the
   * client's context string. */
  result = gtls_transcript_snapshot(t, hash, c->scratch.th);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  n = gtls_cv_content(0, c->scratch.th, hlen, c->scratch.content);
  verdict = gcert_x509_verify_signature(&leaf, (GCERT_SigScheme)cv.scheme, c->scratch.content,
      n, cv.signature, cv.signature_len);
  if (verdict == GCERT_ERR_OOM) {
    /* Not a refusal of the client: nothing is known about its signature. */
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (verdict != GCERT_OK) {
    return refuse(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);
  }
  result = gtls_transcript_update(t, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->cauth_next = GTLS_CLIENT_AUTH_AUTHENTICATED;
  return GTLS_OK;
}

/** ::on_client_cv_inner, its temporaries wiped on every path out. */
static GTLS_Result on_client_cv(GTLS_Conn * c, const unsigned char * msg, size_t msg_len,
    GTLS_Transcript * t) {
  GTLS_Result result = on_client_cv_inner(c, msg, msg_len, t);

  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.content, sizeof c->scratch.content);
  return result;
}

GTLS_Result gtls_server_on_client_certificate_verify(GTLS_Conn * c,
    const unsigned char * msg, size_t msg_len) {
  GTLS_Result result = on_client_cv(c, msg, msg_len, &c->sec.transcript);

  if (result == GTLS_OK) {
    c->state = GTLS_STATE_S_WAIT_FIN;
  }
  return result;
}

GTLS_Result gtls_server_finish_client_auth(GTLS_Conn * c, int64_t now, unsigned cont) {
  GTLS_Result result;

  if (!c->cert_requested) {
    return GTLS_OK;
  }
  /* The client's path, for revocation, now that its CertificateVerify and
   * Finished have verified, and before the policy sees the outcome. A
   * refusal is the certificate's: under request as under require, a chain
   * sent and refused is never taken for none (it runs only on a chain).
   * The check may suspend the handshake for evidence the caller fetches;
   * the policy then runs when it resumes. */
  result = gtls_conn_check_revocation(c, now, cont, NULL, 0);
  if (result != GTLS_OK) {
    return refused(c, result);
  }
  if (gtls_conn_suspended(c)) {
    return GTLS_OK;
  }
  return gtls_server_accept_client(c);
}

GTLS_Result gtls_server_accept_client(GTLS_Conn * c) {
  GTLS_Result result;

  if (!c->cert_requested) {
    return GTLS_OK;
  }
  result = gtls_conn_run_peer_policy(c);
  if (result != GTLS_OK) {
    c->cauth = GTLS_CLIENT_AUTH_REFUSED;
    return result;
  }
  c->cauth = c->cauth_next;
  return GTLS_OK;
}

GTLS_Result gtls_server_client_refused(GTLS_Conn * c, GTLS_Result result) {
  return refused(c, result);
}

/* ------------------------------------------------ a client's choice */

/** Equal bytes. What it compares is public (OIDs in a request and a certificate), so it may branch. */
static int same_public(const unsigned char * a, const unsigned char * b, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    if (a[i] != b[i]) {
      return 0;
    }
  }
  return 1;
}

/** One TLV in DER from @p p (@p n bytes): its tag, contents and whole size. 0 when malformed. */
static int der_next(const unsigned char * p, size_t n, unsigned * tag,
    const unsigned char ** content, size_t * content_len, size_t * total) {
  size_t len;
  size_t hdr;

  if (n < 2u) {
    return 0;
  }
  if (p[1] < 0x80u) {
    len = p[1];
    hdr = 2u;
  } else if (p[1] == 0x81u && n >= 3u && p[2] >= 0x80u) {
    len = p[2];
    hdr = 3u;
  } else if (p[1] == 0x82u && n >= 4u && p[2] != 0) {
    len = ((size_t)p[2] << 8) | p[3];
    hdr = 4u;
  } else {
    return 0; /* longer than an extension can carry, or not the shortest form */
  }
  if (len > n - hdr) {
    return 0;
  }
  *tag = p[0];
  *content = p + hdr;
  *content_len = len;
  *total = hdr + len;
  return 1;
}

/** One TLV with tag @p want that is the whole of @p p. */
static int der_whole(const unsigned char * p, size_t n, unsigned want,
    const unsigned char ** content, size_t * content_len) {
  unsigned tag = 0;
  size_t total = 0;

  return der_next(p, n, &tag, content, content_len, &total) && tag == want && total == n;
}

/**
 * keyUsage in an oid_filters entry (RFC 8446 section 4.2.5): the value is a
 * DER BIT STRING, and every bit it asserts must be asserted in the leaf's
 * keyUsage. A leaf without the extension, or a value that is not a BIT
 * STRING of keyUsage's size, does not match.
 */
static int ku_matches(const GCERT_X509 * leaf, const unsigned char * v, size_t n) {
  const unsigned char * bits;
  size_t len;
  unsigned mask;
  unsigned unused;

  if (!der_whole(v, n, 0x03u, &bits, &len) || len == 0 || len > 3u) {
    return 0;
  }
  unused = bits[0];
  if (unused > 7u || (len == 1u && unused != 0) ||
      (len > 1u && (bits[len - 1u] & ((1u << unused) - 1u)) != 0)) {
    return 0;
  }
  /* The masks keep the BIT STRING's bytes as encoded: the first byte low. */
  mask = (len > 1u ? bits[1] : 0u) | (len > 2u ? (unsigned)bits[2] << 8 : 0u);
  return leaf->key_usage_set && (leaf->key_usage & mask) == mask;
}

/** 1 when @p oid (content octets) is among the leaf's extendedKeyUsage purposes. */
static int leaf_has_eku(const GCERT_X509 * leaf, const unsigned char * oid, size_t len) {
  size_t cursor = 0;
  const unsigned char * have;
  size_t have_len;

  while (gcert_x509_eku_next(leaf, &cursor, &have, &have_len) == GCERT_OK) {
    if (have_len == len && same_public(have, oid, len)) {
      return 1;
    }
  }
  return 0;
}

/**
 * extendedKeyUsage in an oid_filters entry: the value is a DER SEQUENCE of
 * OIDs, and each must be a purpose of the leaf's extendedKeyUsage. A leaf
 * without the extension, or a malformed value, does not match.
 */
static int eku_matches(const GCERT_X509 * leaf, const unsigned char * v, size_t n) {
  const unsigned char * seq;
  size_t len;

  if (!leaf->eku_set || !der_whole(v, n, 0x30u, &seq, &len)) {
    return 0;
  }
  while (len > 0) {
    unsigned tag = 0;
    const unsigned char * oid;
    size_t oid_len;
    size_t total;

    if (!der_next(seq, len, &tag, &oid, &oid_len, &total) || tag != 0x06u || oid_len == 0 ||
        !leaf_has_eku(leaf, oid, oid_len)) {
      return 0;
    }
    seq += total;
    len -= total;
  }
  return 1;
}

/**
 * Does the leaf match every oid_filters entry this library recognizes (RFC
 * 8446 section 4.2.5)? A filter's OID is recognized only in its DER
 * encoding, tag and length included (the section says the filters are
 * DER-encoded), and only keyUsage (2.5.29.15) and extendedKeyUsage
 * (2.5.29.37), whose matching the section spells out. Every other OID is
 * ignored, as the section says.
 */
static int filters_match(const GTLS_CertRequest * cr, const GCERT_X509 * leaf) {
  static const unsigned char ku[5] = {0x06, 0x03, 0x55, 0x1d, 0x0f};
  static const unsigned char eku[5] = {0x06, 0x03, 0x55, 0x1d, 0x25};
  size_t off = 0;
  const unsigned char * oid;
  size_t oid_len;
  const unsigned char * values;
  size_t values_len;

  if (!cr->has_filters) {
    return 1;
  }
  while (gtls_msg_cr_filter_next(cr, &off, &oid, &oid_len, &values, &values_len)) {
    if (oid_len == sizeof ku && same_public(oid, ku, sizeof ku)) {
      if (!ku_matches(leaf, values, values_len)) {
        return 0;
      }
    } else if (oid_len == sizeof eku && same_public(oid, eku, sizeof eku)) {
      if (!eku_matches(leaf, values, values_len)) {
        return 0;
      }
    }
  }
  return 1;
}

static int has_u16(const uint16_t * list, size_t count, unsigned v) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (list[i] == v) {
      return 1;
    }
  }
  return 0;
}

/** Was some certificate on the identity's chain issued by a CA the request names? */
static int hinted(const GTLS_CertRequest * cr, const GTLS_ServerIdentity * id) {
  size_t i;

  if (!cr->has_authorities) {
    return 0;
  }
  for (i = 0; i < id->chain_count; i++) {
    size_t off = 0;
    const unsigned char * dn;
    size_t dn_len;

    if (id->issuer_len[i] == 0) {
      continue;
    }
    while (gtls_msg_cr_authority_next(cr, &off, &dn, &dn_len)) {
      if (gcert_x509_name_equal(dn, dn_len, id->chain + id->issuer_off[i],
              id->issuer_len[i]) == GCERT_OK) {
        return 1;
      }
    }
  }
  return 0;
}

/**
 * Is a key of kind @p key among a TLS 1.2 request's certificate_types? RSA
 * is rsa_sign; ECDSA and Ed25519 are ecdsa_sign (RFC 8422 sections 5.5 and
 * 3.1).
 */
static int type_listed(const GTLS_CertRequest * cr, uint32_t key) {
  unsigned want = key == GCERT_X509_RSA ? GTLS_CERT_TYPE_RSA_SIGN : GTLS_CERT_TYPE_ECDSA_SIGN;
  size_t i;

  for (i = 0; i < cr->cert_type_count; i++) {
    if (cr->cert_types[i] == want) {
      return 1;
    }
  }
  return 0;
}

/**
 * How identity @p id fits the request (the GTLS_FIT_* bits), and in
 * @p scheme the CertificateVerify scheme it would sign with: the first of
 * this client's signature_algorithms that the request lists, the version
 * allows there, and the key can make (RSA-PSS needs emLen >= 2 hLen + 2).
 * TLS 1.3 allows no PKCS#1 in a CertificateVerify; TLS 1.2 reads an ECDSA
 * code as the hash only (::gcert_key_scheme_fits_tls12), and the key's kind
 * must also be among the request's certificate_types (RFC 5246 section
 * 7.4.6). A TLS 1.2 request has no signature_algorithms_cert or filters.
 */
static unsigned fit_identity(const GTLS_Context * x, const GTLS_CertRequest * cr,
    const GTLS_ServerIdentity * id, unsigned * scheme) {
  const uint16_t * certs = cr->has_sig_algs_cert ? cr->sig_algs_cert : cr->sig_algs;
  size_t cert_count = cr->has_sig_algs_cert ? cr->sig_alg_cert_count : cr->sig_alg_count;
  const uint16_t * mapped = cr->tls12 ? id->schemes12 : id->schemes13;
  GCERT_X509 leaf;
  unsigned fit = 0;
  size_t i;

  *scheme = 0;
  for (i = 0; i < x->sig_alg_count && *scheme == 0; i++) {
    unsigned s = (unsigned)x->sig_algs[i];
    int fits = cr->tls12
        ? gcert_key_scheme_fits_tls12((GCERT_SigScheme)s, id->key_kind) &&
              type_listed(cr, id->key_kind)
        : gtls_cv_scheme_ok(s) && gcert_key_scheme_fits((GCERT_SigScheme)s, id->key_kind);

    if (has_u16(cr->sig_algs, cr->sig_alg_count, s) && fits &&
        gtls_identity_key_can_sign(id, s)) {
      *scheme = s;
      fit |= GTLS_FIT_KEY;
    }
  }
  /* RFC 8446 section 4.4.2.3: the chain's signatures are in
   * signature_algorithms_cert, else in signature_algorithms; RFC 5246
   * section 7.4.6: in supported_signature_algorithms. */
  if (id->schemes_known) {
    int all = 1;

    for (i = 0; i < id->scheme_count; i++) {
      if (mapped[i] == 0 || !has_u16(certs, cert_count, mapped[i])) {
        all = 0;
      }
    }
    if (all) {
      fit |= GTLS_FIT_CHAIN;
    }
  }
  if (gcert_x509_parse(id->chain, id->chain_len[0], &leaf) == GCERT_OK &&
      filters_match(cr, &leaf)) {
    fit |= GTLS_FIT_FILTERS;
  }
  if (hinted(cr, id)) {
    fit |= GTLS_FIT_HINTED;
  }
  return fit;
}

#define GTLS_FIT_NEEDED (GTLS_FIT_KEY | GTLS_FIT_CHAIN | GTLS_FIT_FILTERS)

/**
 * Choose what to answer @p cr with, in the handshake or after it: the
 * identity (cauth_next_identity, cauth_scheme) and the outcome it will be
 * (cauth_next). Fails the connection only for a selection callback's
 * mistake.
 */
static GTLS_Result choose_answer(GTLS_Conn * c, const GTLS_CertRequest * cr) {
  const GTLS_Context * x = c->context;
  GTLS_CertRequestInfo info;
  unsigned fit[GTLS_CLIENT_IDENTITIES_MAX];
  unsigned schemes[GTLS_CLIENT_IDENTITIES_MAX];
  size_t suggested = GTLS_NO_IDENTITY;
  size_t i;

  memset(fit, 0, sizeof fit);
  memset(schemes, 0, sizeof schemes);
  /* The first identity that fits, preferring the first that a named CA
   * issued as well. */
  for (i = 0; i < x->identity_count && i < GTLS_CLIENT_IDENTITIES_MAX; i++) {
    fit[i] = fit_identity(x, cr, &x->identities[i], &schemes[i]);
    if ((fit[i] & GTLS_FIT_NEEDED) == GTLS_FIT_NEEDED &&
        (suggested == GTLS_NO_IDENTITY ||
            ((fit[i] & GTLS_FIT_HINTED) != 0 && (fit[suggested] & GTLS_FIT_HINTED) == 0))) {
      suggested = i;
    }
  }
  c->cauth_next_identity = GTLS_NO_IDENTITY;
  if (x->identity_count == 0) {
    c->cauth_next = GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED;
    return GTLS_OK;
  }
  if (x->select_identity != NULL) {
    size_t choice = GTLS_NO_IDENTITY;

    memset(&info, 0, sizeof info);
    info.sig_algs = cr->sig_algs;
    info.sig_alg_count = cr->sig_alg_count;
    info.sig_algs_cert = cr->has_sig_algs_cert ? cr->sig_algs_cert : NULL;
    info.sig_alg_cert_count = cr->has_sig_algs_cert ? cr->sig_alg_cert_count : 0u;
    /* TLS 1.2 always carries the list, and an empty one names no CA
     * (RFC 5246 section 7.4.4): reported as TLS 1.3's absent extension. */
    info.authorities = cr->has_authorities && cr->authorities_len != 0 ? cr->authorities : NULL;
    info.authorities_len = cr->has_authorities ? cr->authorities_len : 0u;
    info.oid_filters = cr->has_filters ? cr->filters : NULL;
    info.oid_filters_len = cr->has_filters ? cr->filters_len : 0u;
    info.certificate_types = cr->tls12 ? cr->cert_types : NULL;
    info.certificate_type_count = cr->tls12 ? cr->cert_type_count : 0u;
    info.fit = fit;
    info.identity_count = x->identity_count;
    info.suggested = suggested;
    if (x->select_identity(x->select_identity_user, c, &info, &choice) != 1) {
      c->cauth_next = GTLS_CLIENT_AUTH_DECLINED_BY_CALLBACK;
      return GTLS_OK;
    }
    if (choice >= x->identity_count || (fit[choice] & GTLS_FIT_KEY) == 0) {
      /* A caller's mistake, not a lack of certificate. */
      return gtls_conn_fail(c, GTLS_ERR_INVALID, GTLS_ALERT_INTERNAL_ERROR);
    }
    suggested = choice;
  } else if (suggested == GTLS_NO_IDENTITY) {
    c->cauth_next = GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED;
    return GTLS_OK;
  }
  c->cauth_next = GTLS_CLIENT_AUTH_AUTHENTICATED;
  c->cauth_next_identity = suggested;
  c->cauth_scheme = schemes[suggested];
  return GTLS_OK;
}

static GTLS_Result on_certificate_request_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  GTLS_CertRequest cr;
  unsigned alert = GTLS_ALERT_DECODE_ERROR;
  GTLS_Result result;

  if (c->cert_requested) {
    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246
     * section 7.3's flight, which has one place for it. */
    return gtls_conn_unexpected(c);
  }
  if (c->version == 0x0303u) {
    result = gtls_msg_parse_certificate_request12(msg + 4, msg_len - 4u, &c->limits, &cr,
        &alert);
  } else {
    result = gtls_msg_parse_certificate_request(msg + 4, msg_len - 4u, &c->limits, &cr, &alert);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, alert);
  }
  if (cr.context_len != 0) {
    return gtls_conn_illegal(c); /* empty in the handshake (section 4.3.2) */
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  c->cert_requested = 1;
  /* Section 4.4.2.1: the request asked for staples, which this client may
   * send with its chain (TLS 1.3; TLS 1.2 has no way for a client to). */
  c->status_asked = c->version != 0x0303u && cr.has_status_request;
  return choose_answer(c, &cr);
}

GTLS_Result gtls_client_on_certificate_request(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  GTLS_Result result = on_certificate_request_inner(c, msg, msg_len);

  /* A TLS 1.2 client that will send no chain makes no CertificateVerify,
   * and needs the handshake's bytes no more. */
  if (result == GTLS_OK && c->cauth_next != GTLS_CLIENT_AUTH_AUTHENTICATED) {
    gtls_conn_raw_drop(c);
  }
  return result;
}

/* ------------------------------------------------ a client's answer */

/** Wipe and free the block a long signature was made in: it names its signer. */
static void drop_signature(const GTLS_Conn * c, unsigned char * big, size_t cap) {
  if (big != NULL) {
    (void)gsec_wipe(big, cap);
    gcu_allocator_free(c->allocator, big);
  }
}

/**
 * Queue the Certificate (echoing @p ctx) and, with an identity, the
 * CertificateVerify of an answer at @p epoch, each joining @p t. With
 * @p staple (a TLS 1.3 answer, in the handshake or after it), the
 * identity's staples go with it when the request asked, fresh at @p now,
 * and what went is the report once the answer is queued.
 */
static GTLS_Result send_answer_inner(GTLS_Conn * c, GTLS_Transcript * t,
    const unsigned char * ctx, size_t ctx_len, GTLS_Epoch epoch, GTLS_Hash hash,
    size_t hlen, unsigned char * sig, int staple, int64_t now) {
  const GTLS_Context * x = c->context;
  const GTLS_ServerIdentity * id = c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED
      ? &x->identities[c->cauth_next_identity] : NULL;
  const unsigned char * ptr[GTLS_CERT_MAX];
  size_t lens[GTLS_CERT_MAX];
  size_t count = 0;
  size_t off = 0;
  unsigned char * big = NULL;
  size_t cap;
  size_t sig_len = 0;
  size_t used;
  size_t n;
  size_t i;
  GTLS_StapleSet staples;
  GTLS_Buf m;
  GTLS_Result result;

  memset(&staples, 0, sizeof staples);
  /* Certificate: the request's context echoed (empty in the handshake), and
   * the chain or nothing (section 4.4.2.3). */
  if (id != NULL) {
    for (i = 0; i < id->chain_count; i++) {
      ptr[i] = id->chain + off;
      lens[i] = id->chain_len[i];
      off += id->chain_len[i];
    }
    count = id->chain_count;
  }
  if (staple && count != 0) {
    /* Each certificate's staple in its own entry (section 4.4.2.1), in the
     * room the output leaves beside this Certificate and what context.c
     * keeps for the rest. */
    used = c->out[epoch].len + gtls_flight_reserve(id->key_kind) + 4u + 1u + ctx_len + 3u;
    for (i = 0; i < count; i++) {
      used += 3u + lens[i] + 2u;
    }
    gtls_staples_choose(c, ptr, lens, count, id->must_staple, 0,
        used < c->limits.max_output_bytes ? c->limits.max_output_bytes - used : 0, now,
        &staples);
  }
  gtls_buf_init(&m, c->allocator, c->limits.max_output_bytes);
  result = gtls_msg_build_certificate_staples(ctx, ctx_len, count != 0 ? ptr : NULL,
      count != 0 ? lens : NULL, count != 0 ? staples.der : NULL,
      count != 0 ? staples.len : NULL, count, &m);
  if (staple) {
    c->staple_pending = staples.report; /* reported once the flight is queued */
  }
  gtls_staples_release(c, &staples);
  if (result == GTLS_OK) {
    result = m.err;
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(t, m.data, m.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, epoch, m.data, m.len);
    if (result != GTLS_OK) {
      gtls_buf_free(&m);
      return result; /* gtls_conn_queue() has already failed the connection */
    }
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK || id == NULL) {
    return result; /* without an identity nothing was chosen */
  }
  /* CertificateVerify, over the transcript through that Certificate, under
   * the client's context string (section 4.4.3). */
  result = gtls_transcript_snapshot(t, hash, c->scratch.th);
  if (result != GTLS_OK) {
    return result;
  }
  n = gtls_cv_content(0, c->scratch.th, hlen, c->scratch.content);
  cap = gtls_sig_cap(id->key);
  if (cap > GCERT_SIG_MAX) {
    /* SLH-DSA: longer than the caller's buffer. */
    big = gcu_allocator_malloc(c->allocator, cap);
    if (big == NULL) {
      return GTLS_ERR_OOM;
    }
    sig = big;
  }
  switch (gcert_key_sign(id->key, (GCERT_SigScheme)c->cauth_scheme, c->scratch.content, n,
      sig, cap, &sig_len)) {
    case GCERT_OK:
      result = GTLS_OK;
      break;
    case GCERT_ERR_OOM:
      result = GTLS_ERR_OOM; /* ML-DSA allocates while it signs */
      break;
    case GCERT_ERR_IO:
      result = GTLS_ERR_IO; /* the kernel generator, for RSA's salt or blinding */
      break;
    default:
      result = GTLS_ERR_INTERNAL; /* the scheme fits the key, and the room is the key's */
      break;
  }
  if (result != GTLS_OK) {
    drop_signature(c, big, cap);
    return result;
  }
  gtls_buf_init(&m, c->allocator, GTLS_CV_MSG_LEN(cap));
  result = gtls_msg_build_certificate_verify(c->cauth_scheme, sig, sig_len, &m);
  drop_signature(c, big, cap);
  if (result == GTLS_OK) {
    result = m.err;
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(t, m.data, m.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, epoch, m.data, m.len);
    if (result != GTLS_OK) {
      gtls_buf_free(&m);
      return result;
    }
  }
  gtls_buf_free(&m);
  return result;
}

GTLS_Result gtls_client_send_answer(GTLS_Conn * c, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  unsigned char sig[GCERT_SIG_MAX];
  GTLS_Result result;

  if (!c->cert_requested) {
    return GTLS_OK;
  }
  result = send_answer_inner(c, &c->sec.transcript, NULL, 0, GTLS_EPOCH_HANDSHAKE, hash,
      hlen, sig, 1, now);
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.content, sizeof c->scratch.content);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->cauth = c->cauth_next;
  c->cauth_identity = c->cauth_next_identity;
  return GTLS_OK;
}

/* ------------------------------------------- TLS 1.2: a server's checks */

GTLS_Result gtls_server_on_client_certificate12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_CertificateMsg cert;
  GTLS_Result result;

  result = gtls_msg_parse_client_certificate12(msg + 4, msg_len - 4u, &c->limits, &cert);
  if (result != GTLS_OK) {
    return refused(c, gtls_conn_fail_parse(c, result));
  }
  if (cert.count == 0) {
    /* RFC 5246 section 7.4.6: no certificate. Under require the handshake
     * fails with handshake_failure, which the section names; under request
     * it goes on without one, and no CertificateVerify follows. */
    if (c->context->client_auth == GTLS_CLIENT_AUTH_REQUIRE) {
      return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_HANDSHAKE_FAILURE);
    }
    result = gtls_conn_absorb(c, msg, msg_len);
    if (result != GTLS_OK) {
      return result; /* the connection has been failed */
    }
    gtls_conn_raw_drop(c); /* nothing will be signed over it */
    c->cauth_next = GTLS_CLIENT_AUTH_DECLINED;
    c->state = GTLS_STATE_S_WAIT_CKE;
    return GTLS_OK;
  }
  result = gtls_conn_check_peer_chain(c, &cert, now);
  if (result != GTLS_OK) {
    return refused(c, result);
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  /* The ClientKeyExchange comes next, and the CertificateVerify after it. */
  c->state = GTLS_STATE_S_WAIT_CKE;
  return GTLS_OK;
}

GTLS_Result gtls_server_on_client_certificate_verify12(GTLS_Conn * c,
    const unsigned char * msg, size_t msg_len) {
  const GTLS_Context * x = c->context;
  GTLS_CertificateVerifyMsg cv;
  GCERT_X509 leaf;
  GCERT_Result verdict;
  GTLS_Result result;

  result = gtls_msg_parse_certificate_verify(msg + 4, msg_len - 4u, &c->limits, &cv);
  if (result != GTLS_OK) {
    return refused(c, gtls_conn_fail_parse(c, result));
  }
  /* RFC 5246 section 7.4.8: a scheme the request listed (this server's
   * signature_algorithms), and one the leaf's key makes as TLS 1.2 reads
   * it. MD5 and SHA-1 are never in the list (the context refuses them), so
   * this is also RFC 9155 section 5's refusal of them, with the
   * illegal_parameter it names. */
  if (!listed(x->accept_algs, x->accept_alg_count, cv.scheme) ||
      gcert_x509_parse(c->leaf, c->leaf_len, &leaf) != GCERT_OK ||
      !gcert_key_scheme_fits_tls12((GCERT_SigScheme)cv.scheme, leaf.key)) {
    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  if (!c->raw.held || c->raw.buf.err != GTLS_OK) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR); /* absorb caught any error */
  }
  /* Over the handshake messages from the ClientHello through the
   * ClientKeyExchange, as they went, under the scheme's own hash (Ed25519:
   * none). */
  verdict = gcert_x509_verify_signature_tls12(&leaf, (GCERT_SigScheme)cv.scheme,
      c->raw.buf.data, c->raw.buf.len, cv.signature, cv.signature_len);
  gtls_conn_raw_drop(c);
  if (verdict == GCERT_ERR_OOM) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (verdict != GCERT_OK) {
    return refuse(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  c->cauth_next = GTLS_CLIENT_AUTH_AUTHENTICATED;
  c->state = GTLS_STATE_S_WAIT_CCS12;
  return GTLS_OK;
}

/* ------------------------------------------- TLS 1.2: a client's answer */

/** The identity chosen for the request, or NULL when the answer is empty. */
static const GTLS_ServerIdentity * chosen(const GTLS_Conn * c) {
  return c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED
      ? &c->context->identities[c->cauth_next_identity] : NULL;
}

GTLS_Result gtls_client_send_certificate12(GTLS_Conn * c) {
  const GTLS_ServerIdentity * id = chosen(c);
  const unsigned char * ptr[GTLS_CERT_MAX] = {NULL};
  size_t lens[GTLS_CERT_MAX] = {0};
  size_t count = 0;
  size_t off = 0;
  size_t i;
  GTLS_Buf m;
  GTLS_Result result;

  if (!c->cert_requested) {
    return GTLS_OK;
  }
  /* RFC 5246 section 7.4.6: the chain, or no certificates at all. */
  if (id != NULL) {
    for (i = 0; i < id->chain_count; i++) {
      ptr[i] = id->chain + off;
      lens[i] = id->chain_len[i];
      off += id->chain_len[i];
    }
    count = id->chain_count;
  }
  gtls_buf_init(&m, c->allocator, c->limits.max_output_bytes);
  result = gtls_msg_build_client_certificate12(count != 0 ? ptr : NULL,
      count != 0 ? lens : NULL, count, &m);
  if (result == GTLS_OK) {
    result = m.err;
  }
  if (result != GTLS_OK) {
    gtls_buf_free(&m);
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_conn_absorb(c, m.data, m.len);
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, m.data, m.len);
  }
  gtls_buf_free(&m);
  return result; /* either has failed the connection on an error */
}

static GTLS_Result send_certificate_verify12_inner(GTLS_Conn * c,
    const GTLS_ServerIdentity * id, unsigned char * sig) {
  size_t sig_len = 0;
  GCERT_Result signed_ok;
  GTLS_Buf m;
  GTLS_Result result;

  if (!c->raw.held || c->raw.buf.err != GTLS_OK) {
    return GTLS_ERR_INTERNAL; /* held since the ClientHello; absorb caught any error */
  }
  /* RFC 5246 section 7.4.8: over the handshake messages from the
   * ClientHello through the ClientKeyExchange, as they went, under the
   * scheme's own hash (Ed25519: none). */
  signed_ok = gcert_key_sign_tls12(id->key, (GCERT_SigScheme)c->cauth_scheme, c->raw.buf.data,
      c->raw.buf.len, sig, GCERT_SIG_MAX, &sig_len);
  gtls_conn_raw_drop(c);
  switch (signed_ok) {
    case GCERT_OK:
      break;
    case GCERT_ERR_OOM:
      return GTLS_ERR_OOM; /* ML-DSA allocates while it signs */
    case GCERT_ERR_IO:
      return GTLS_ERR_IO; /* the kernel generator, for RSA's salt or blinding */
    default:
      return GTLS_ERR_INTERNAL; /* the scheme fits the key, and the room is GCERT_SIG_MAX */
  }
  gtls_buf_init(&m, c->allocator, GTLS_CV_MSG_MAX);
  result = gtls_msg_build_certificate_verify(c->cauth_scheme, sig, sig_len, &m);
  if (result == GTLS_OK) {
    result = m.err;
  }
  if (result == GTLS_OK) {
    result = gtls_conn_absorb(c, m.data, m.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, m.data, m.len);
  }
  gtls_buf_free(&m);
  return result;
}

GTLS_Result gtls_client_send_certificate_verify12(GTLS_Conn * c) {
  const GTLS_ServerIdentity * id = chosen(c);
  unsigned char sig[GCERT_SIG_MAX];
  GTLS_Result result = GTLS_OK;

  if (!c->cert_requested) {
    return GTLS_OK;
  }
  if (id != NULL) {
    result = send_certificate_verify12_inner(c, id, sig);
    (void)gsec_wipe(sig, sizeof sig);
  }
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->cauth = c->cauth_next;
  c->cauth_identity = c->cauth_next_identity;
  return GTLS_OK;
}

/* ------------------------------------- post-handshake authentication (1.3) */

int gtls_conn_pha_answer_open(const GTLS_Conn * c) {
  return c->role == GTLS_ROLE_SERVER &&
      (c->pha_state == GTLS_PHA_WAIT_CV || c->pha_state == GTLS_PHA_WAIT_FIN);
}

int gtls_conn_pha_unreported(const GTLS_Conn * c) {
  return gtls_conn_pha_answer_open(c) || c->pha_state == GTLS_PHA_WAIT_REVOCATION;
}

int gtls_conn_alpn_is_h2(const GTLS_Conn * c) {
  return c->alpn_selected_len == 2u && c->alpn_selected[0] == 'h' && c->alpn_selected[1] == '2';
}

GTLS_Result gtls_conn_request_client_auth(GTLS_Conn * c, GTLS_ClientAuthMode mode) {
  const GTLS_Context * x;
  GTLS_Buf m;
  unsigned char head[5];
  size_t body;
  GTLS_Result result;

  if (c == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  x = c->context;
  /* A connected TLS 1.3 server over the record stream (RFC 9001 section 4.4
   * forbids it under QUIC, whose interface the message one is), configured
   * for it, with no request outstanding, whose client has no identity yet:
   * one identity a connection, never replaced. */
  if (c->role != GTLS_ROLE_SERVER || c->mode != GTLS_MODE_STREAM ||
      c->state != GTLS_STATE_CONNECTED || c->version != 0x0304u || !x->post_handshake_auth ||
      (mode != GTLS_CLIENT_AUTH_REQUEST && mode != GTLS_CLIENT_AUTH_REQUIRE) ||
      c->pha_state != GTLS_PHA_NONE || c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED) {
    return GTLS_ERR_INVALID;
  }
  if (c->local_closed || c->peer_closed) {
    return GTLS_ERR_CLOSED;
  }
  /* Only a client that offered it (RFC 8446 section 4.2.6), and never under
   * HTTP/2, even one that offered it (RFC 8740 section 3). */
  if (!c->pha_offered) {
    return GTLS_ERR_UNSUPPORTED;
  }
  if (gtls_conn_alpn_is_h2(c)) {
    return GTLS_ERR_UNSUPPORTED;
  }
  if (c->pha_count >= c->limits.max_post_handshake_auth) {
    return GTLS_ERR_LIMIT;
  }
  /* The request made with the context for after the handshake, with a
   * context of its own: the header, the context's length byte, then its
   * extensions (status_request among them). */
  if (x->pha_cr_msg == NULL || x->pha_cr_len < 7u || x->pha_cr_msg[4] != 0) {
    return GTLS_ERR_INTERNAL;
  }
  if (c->out[GTLS_EPOCH_APPLICATION].len + x->pha_cr_len + GTLS_PHA_CONTEXT_LEN >
      c->out[GTLS_EPOCH_APPLICATION].max) {
    return GTLS_ERR_LIMIT; /* no room in the output now; nothing was sent */
  }
  /* Unpredictable to the client (section 4.3.2), so that a key it held for
   * a while cannot have signed this answer in advance; and so unique within
   * the connection. */
  result = gtls_conn_draw(c, c->pha_ctx, sizeof c->pha_ctx);
  if (result != GTLS_OK) {
    return result;
  }
  body = x->pha_cr_len - 4u + GTLS_PHA_CONTEXT_LEN;
  head[0] = GTLS_HS_CERTIFICATE_REQUEST;
  head[1] = (unsigned char)(body >> 16);
  head[2] = (unsigned char)(body >> 8);
  head[3] = (unsigned char)body;
  head[4] = (unsigned char)GTLS_PHA_CONTEXT_LEN;
  gtls_buf_init(&m, c->allocator, x->pha_cr_len + GTLS_PHA_CONTEXT_LEN);
  result = gtls_buf_append(&m, head, sizeof head);
  if (result == GTLS_OK) {
    result = gtls_buf_append(&m, c->pha_ctx, sizeof c->pha_ctx);
  }
  if (result == GTLS_OK) {
    result = gtls_buf_append(&m, x->pha_cr_msg + 5, x->pha_cr_len - 5u);
  }
  /* The answer's transcript: the handshake's through the client's Finished,
   * which is left as it was for the next request, and this request
   * (section 4.4, "Post-Handshake"). */
  if (result == GTLS_OK) {
    c->sec.pha_transcript = c->sec.transcript;
    result = gtls_transcript_update(&c->sec.pha_transcript, m.data, m.len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_APPLICATION, m.data, m.len);
    if (result != GTLS_OK) {
      gtls_buf_free(&m);
      return result; /* gtls_conn_queue() has already failed the connection */
    }
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    gtls_transcript_wipe(&c->sec.pha_transcript);
    return result;
  }
  c->pha_state = GTLS_PHA_WAIT_CERT;
  c->cr_status_asked = 1; /* this request asks for staples, as the handshake's does */
  c->pha_mode = mode;
  c->pha_count++;
  c->cauth = GTLS_CLIENT_AUTH_PENDING;
  return GTLS_OK;
}

/** The client's Finished of its answer, the policy, and the outcome. */
static GTLS_Result on_pha_finished_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  const unsigned char * got = NULL;
  GTLS_Result result;

  result = gtls_msg_parse_finished(msg + 4, msg_len - 4u, hlen, &got);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  if (c->rd_epoch != GTLS_EPOCH_APPLICATION) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* Over the request and the answer, under a key from the client's
   * application traffic secret of the generation this record came under
   * (section 4.4): a KeyUpdate before the answer moved it on. */
  result = gtls_transcript_snapshot(&c->sec.pha_transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_finished_check(hash, c->sec.rd_secret, c->scratch.th, got, hlen,
        &c->scratch.mac);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, result == GTLS_ERR_FINISHED
        ? GTLS_ALERT_DECRYPT_ERROR : GTLS_ALERT_INTERNAL_ERROR);
  }
  gtls_transcript_wipe(&c->sec.pha_transcript);
  if (c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED) {
    /* The chain's revocation, as the handshake's is checked: now that its
     * CertificateVerify and Finished have verified, and before the policy
     * sees the outcome or the identity is reported. A refusal is the
     * certificate's. With fetching on it may wait for evidence the caller
     * fetches, while the connection carries on: the answer is whole, and
     * the rest runs when the caller resumes the check. */
    result = gtls_conn_check_revocation(c, now, GTLS_REV_SERVER_PHA, NULL, 0);
    if (result != GTLS_OK) {
      return refused(c, result);
    }
    if (c->rev_wait != NULL) {
      c->pha_state = GTLS_PHA_WAIT_REVOCATION;
      return GTLS_OK;
    }
  }
  return gtls_server_pha_after_revocation(c, now);
}

GTLS_Result gtls_server_pha_after_revocation(GTLS_Conn * c, int64_t now) {
  GTLS_Result result;

  if (c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED) {
    result = gtls_conn_run_peer_policy(c);
    if (result != GTLS_OK) {
      c->cauth = GTLS_CLIENT_AUTH_REFUSED;
      return result;
    }
  }
  c->cauth = c->cauth_next;
  c->pha_state = GTLS_PHA_NONE;
  /* Tickets issued from now on carry the identity (a client that declined
   * is as it was, and gets none). Nothing follows a close_notify. */
  if (c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED && !c->local_closed) {
    return gtls_server_issue_tickets(c, now);
  }
  return GTLS_OK;
}

GTLS_Result gtls_server_on_pha_message(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  unsigned type = msg[0];
  int empty = 0;
  GTLS_Result result;

  switch (c->pha_state) {
    case GTLS_PHA_WAIT_CERT:
      if (type != GTLS_HS_CERTIFICATE) {
        break;
      }
      /* A chain it carries is the post-handshake one, refused or not. */
      c->peer_post_handshake = 1;
      result = on_client_certificate(c, msg, msg_len, now, c->pha_ctx, sizeof c->pha_ctx,
          c->pha_mode, &c->sec.pha_transcript, &empty);
      if (result == GTLS_OK) {
        c->pha_state = empty ? GTLS_PHA_WAIT_FIN : GTLS_PHA_WAIT_CV;
      }
      return result;
    case GTLS_PHA_WAIT_CV:
      if (type != GTLS_HS_CERTIFICATE_VERIFY) {
        break;
      }
      result = on_client_cv(c, msg, msg_len, &c->sec.pha_transcript);
      if (result == GTLS_OK) {
        c->pha_state = GTLS_PHA_WAIT_FIN;
      }
      return result;
    case GTLS_PHA_WAIT_FIN:
      if (type != GTLS_HS_FINISHED) {
        break;
      }
      result = on_pha_finished_inner(c, msg, msg_len, now);
      (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
      return result;
    case GTLS_PHA_WAIT_REVOCATION:
    case GTLS_PHA_NONE:
      break;
  }
  /* Section 4.6.2: the answer's messages come together, with nothing
   * between them. */
  return gtls_conn_unexpected(c);
}

/**
 * A client's answer: Certificate (with its staples, when the request asked,
 * fresh at @p now), CertificateVerify with a chain, and Finished.
 */
static GTLS_Result send_pha_answer(GTLS_Conn * c, const unsigned char * msg, size_t msg_len,
    const GTLS_CertRequest * cr, unsigned char * sig, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  GTLS_Result result;

  /* The handshake's transcript through this client's Finished, which stays
   * as it was, and the request (section 4.4, "Post-Handshake"). */
  c->sec.pha_transcript = c->sec.transcript;
  result = gtls_transcript_update(&c->sec.pha_transcript, msg, msg_len);
  if (result == GTLS_OK) {
    result = send_answer_inner(c, &c->sec.pha_transcript, cr->context, cr->context_len,
        GTLS_EPOCH_APPLICATION, hash, hlen, sig, 1, now);
    if (result != GTLS_OK && c->state == GTLS_STATE_FAILED) {
      return result;
    }
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_snapshot(&c->sec.pha_transcript, hash, c->scratch.th);
  }
  /* The Finished key is from the application traffic secret of the
   * generation the Finished goes out under. */
  if (result == GTLS_OK) {
    result = gtls_stream_client_next_write_secret(c, c->scratch.secret);
  }
  if (result == GTLS_OK) {
    result = gtls_finished_verify_data(hash, c->scratch.secret, c->scratch.th,
        c->scratch.verify, &c->scratch.mac);
  }
  if (result == GTLS_OK) {
    c->scratch.fin[0] = GTLS_HS_FINISHED;
    c->scratch.fin[1] = 0;
    c->scratch.fin[2] = 0;
    c->scratch.fin[3] = (unsigned char)hlen;
    memcpy(c->scratch.fin + 4, c->scratch.verify, hlen);
    result = gtls_conn_queue(c, GTLS_EPOCH_APPLICATION, c->scratch.fin, 4u + hlen);
  }
  return result;
}

GTLS_Result gtls_client_on_pha_request(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_CertRequest cr;
  unsigned char sig[GCERT_SIG_MAX];
  unsigned alert = GTLS_ALERT_DECODE_ERROR;
  GTLS_Result result;

  /* Section 4.6.2: without having offered it, unexpected_message. So too
   * under HTTP/2 (RFC 8740 section 3) and over the message interface (RFC
   * 9001 section 4.4), where no server may send one. */
  if (!c->pha_offered || c->mode != GTLS_MODE_STREAM) {
    return gtls_conn_unexpected(c);
  }
  if (gtls_conn_alpn_is_h2(c)) {
    return gtls_conn_unexpected(c);
  }
  if (c->pha_count >= c->limits.max_post_handshake_auth) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  result = gtls_msg_parse_certificate_request(msg + 4, msg_len - 4u, &c->limits, &cr, &alert);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, alert);
  }
  c->pha_count++;
  if (c->local_closed) {
    /* This end has said its last: the request crossed its close_notify. */
    return GTLS_OK;
  }
  result = choose_answer(c, &cr);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  /* Section 4.4.2.1: a request that asked for staples has them with the
   * chain, as in the handshake's answer. */
  c->status_asked = cr.has_status_request;
  result = send_pha_answer(c, msg, msg_len, &cr, sig, now);
  gtls_transcript_wipe(&c->sec.pha_transcript);
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.content, sizeof c->scratch.content);
  (void)gsec_wipe(c->scratch.secret, sizeof c->scratch.secret);
  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);
  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The answer is queued whole: what it stapled is this end's report now. */
  gtls_staples_commit(c, &c->staple_pending);
  c->cauth = c->cauth_next;
  c->cauth_identity = c->cauth_next_identity;
  return GTLS_OK;
}
