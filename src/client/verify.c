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
 * @file verify.c
 *
 * The peer's chain (and a server's name), checked by `certificate`.
 *
 * This file adds no judgement of its own. It asks the questions in an order
 * that gives each failure its own answer, and maps the answers. The chain is
 * built and validated by gcert_chain_build, whose verdict is
 * gcert_x509_path's; the name is gcert_x509_verify_host's.
 */

#include <ghoti.io/tls/macros.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/security/rsa.h>

#include <string.h>

/** Schemes TLS 1.3 allows in a CertificateVerify: no PKCS#1, no SHA-1. */
int gtls_cv_scheme_ok(unsigned scheme) {
  switch (scheme) {
    case GCERT_SIG_RSA_PSS_SHA256:
    case GCERT_SIG_RSA_PSS_SHA384:
    case GCERT_SIG_RSA_PSS_SHA512:
    case GCERT_SIG_ECDSA_P256_SHA256:
    case GCERT_SIG_ECDSA_P384_SHA384:
    case GCERT_SIG_ED25519:
    case GCERT_SIG_MLDSA44:
    case GCERT_SIG_MLDSA65:
    case GCERT_SIG_MLDSA87:
      return 1;
    default:
      return gtls_scheme_is_slhdsa(scheme);
  }
}

size_t gtls_cv_content(int server, const void * th, size_t hlen,
    unsigned char * out) {
  static const char server_label[] = "TLS 1.3, server CertificateVerify";
  static const char client_label[] = "TLS 1.3, client CertificateVerify";
  const char * label = server ? server_label : client_label;
  size_t n = 0;

  /* RFC 8446 section 4.4.3: 64 spaces, a context string, a zero byte, and
   * the transcript hash through Certificate. */
  memset(out, 0x20, 64);
  n = 64;
  memcpy(out + n, label, sizeof server_label); /* includes the zero byte */
  n += sizeof server_label;
  memcpy(out + n, th, hlen);
  return n + hlen;
}

int gtls_identity_key_can_sign(const GTLS_ServerIdentity * id, unsigned scheme) {
  size_t hlen;

  /* emLen >= hLen + sLen + 2 with the salt as long as the digest, so a
   * 1024-bit key cannot carry PSS with SHA-512. */
  switch (scheme) {
    case GCERT_SIG_RSA_PSS_SHA256: hlen = 32u; break;
    case GCERT_SIG_RSA_PSS_SHA384: hlen = 48u; break;
    case GCERT_SIG_RSA_PSS_SHA512: hlen = 64u; break;
    default: return 1;
  }
  return id->rsa_em_len >= 2u * hlen + 2u;
}

/** Find and validate the path from the leaf, as the default check does. */
static GTLS_Result build_path(const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, int64_t unix_time, unsigned purpose,
    GCERT_Chain * chain, GCERT_PolicySet * policies) {
  const GTLS_Context * x = conn->context;
  GCERT_Result verdict;
  GCERT_PolicyInputs inputs;
  const void * pool[GTLS_CERT_MAX];
  size_t i;

  /* Everything after the leaf is the pool. An array of void pointers, not a
   * cast of the parser's array: the two are not the same type to the
   * compiler. */
  for (i = 1; i < certificate->count; i++) {
    pool[i - 1u] = certificate->der[i];
  }
  /* The required policies are RFC 5280 section 6.1.1's user-initial-policy-set
   * with initial-explicit-policy: a path valid for none of them is refused. */
  memset(&inputs, 0, sizeof inputs);
  inputs.initial_policies = x->policy_count != 0 ? x->policy_ptr : NULL;
  inputs.initial_policy_lens = x->policy_count != 0 ? x->policy_len : NULL;
  inputs.initial_policy_count = x->policy_count;
  inputs.initial_explicit_policy = x->policy_count != 0;
  verdict = gcert_chain_build_policy(x->trust, certificate->der[0],
      certificate->der_len[0], pool, &certificate->der_len[1],
      certificate->count - 1u, unix_time, purpose, &inputs, NULL, chain, policies);
  switch (verdict) {
    case GCERT_OK:
      return GTLS_OK;
    case GCERT_ERR_MISMATCH:
      switch (chain->failure) {
        case GCERT_CHAIN_EXPIRED:
          return GTLS_ERR_CERT_EXPIRED;
        case GCERT_CHAIN_NOT_YET_VALID:
          return GTLS_ERR_CERT_NOT_YET_VALID;
        case GCERT_CHAIN_UNKNOWN_ISSUER:
          return GTLS_ERR_CERT_ISSUER;
        default:
          return GTLS_ERR_CERT_INVALID;
      }
    case GCERT_ERR_LIMIT:
      return GTLS_ERR_LIMIT;
    case GCERT_ERR_OOM:
      return GTLS_ERR_OOM;
    case GCERT_ERR_CORRUPT:
    case GCERT_ERR_UNSUPPORTED:
      return GTLS_ERR_CERT_INVALID;
    default:
      return GTLS_ERR_INTERNAL;
  }
}

GTLS_Result gtls_verify_chain(void * user, const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, int64_t unix_time) {
  GCERT_Chain chain;
  GCERT_PolicySet policies;

  (void)user;
  return gtls_verify_chain_path(conn, certificate, unix_time, &chain, &policies);
}

GTLS_Result gtls_verify_chain_path(const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, int64_t unix_time, GCERT_Chain * chain,
    GCERT_PolicySet * policies) {
  GCERT_X509 leaf;
  GCERT_Result verdict;
  GTLS_Result result;
  /* A client checks a server's chain, a server a client's. */
  int server = conn != NULL && conn->role == GTLS_ROLE_SERVER;
  unsigned purpose = server ? GCERT_X509_EKU_CLIENT_AUTH : GCERT_X509_EKU_SERVER_AUTH;

  if (conn == NULL || certificate == NULL || certificate->count == 0 || chain == NULL ||
      policies == NULL) {
    return GTLS_ERR_INVALID;
  }
  verdict = gcert_x509_parse(certificate->der[0], certificate->der_len[0],
      &leaf);
  if (verdict == GCERT_ERR_LIMIT) {
    return GTLS_ERR_LIMIT;
  }
  if (verdict != GCERT_OK) {
    return GTLS_ERR_CERT_INVALID;
  }
  /* The purpose first, so that a certificate meant for something else is
   * said to be that rather than "no path". */
  if (gcert_x509_purpose(&leaf, purpose) != GCERT_OK) {
    return GTLS_ERR_CERT_PURPOSE;
  }
  /* RFC 8446 sections 4.4.2.2 and 4.4.2.3 (and RFC 5280 section 4.2.1.3 for
   * TLS 1.2): the peer signs with this key, so a keyUsage that is present
   * must have digitalSignature (named bit 0). */
  if (leaf.key_usage_set && (leaf.key_usage & GCERT_X509_KU_DIGITAL_SIGNATURE) == 0) {
    return GTLS_ERR_CERT_PURPOSE;
  }
  result = build_path(conn, certificate, unix_time, purpose, chain, policies);
  if (result != GTLS_OK) {
    return result;
  }
  /* A client has no name a server could check it against: the library
   * reports the client's identity and the caller decides what it may do. */
  if (!server && gcert_x509_verify_host(&leaf, (const char *)conn->host, conn->host_len,
          NULL) != GCERT_OK) {
    return GTLS_ERR_CERT_HOST;
  }
  return GTLS_OK;
}

unsigned gtls_cert_signature_scheme(const GCERT_X509 * cert, uint32_t issuer_key, int tls12) {
  switch (cert->sig_key) {
    case GCERT_X509_RSA:
      switch (cert->sig_hash) {
        case GSEC_RSA_SHA256: return GCERT_SIG_RSA_PKCS1_SHA256;
        case GSEC_RSA_SHA384: return GCERT_SIG_RSA_PKCS1_SHA384;
        case GSEC_RSA_SHA512: return GCERT_SIG_RSA_PKCS1_SHA512;
        default: return 0;
      }
    case GCERT_X509_ED25519:
      return GCERT_SIG_ED25519;
    /* TLS 1.2 has no code point for these (draft-ietf-tls-mldsa). */
    case GCERT_X509_MLDSA44:
      return tls12 ? 0 : GCERT_SIG_MLDSA44;
    case GCERT_X509_MLDSA65:
      return tls12 ? 0 : GCERT_SIG_MLDSA65;
    case GCERT_X509_MLDSA87:
      return tls12 ? 0 : GCERT_SIG_MLDSA87;
    case GCERT_X509_ECDSA:
      if (tls12) {
        /* TLS 1.2 names the hash; the curve is the issuer's, whatever it is. */
        switch (cert->sig_hash) {
          case GSEC_RSA_SHA256: return GCERT_SIG_ECDSA_P256_SHA256;
          case GSEC_RSA_SHA384: return GCERT_SIG_ECDSA_P384_SHA384;
          case GSEC_RSA_SHA512: return GCERT_SIG_ECDSA_SHA512;
          default: return 0;
        }
      }
      /* TLS 1.3 names the curve and the hash together; with the issuer's
       * curve unknown, the hash says which of the two it would be. */
      if ((issuer_key == GCERT_X509_P256 || issuer_key == 0) && cert->sig_hash == GSEC_RSA_SHA256) {
        return GCERT_SIG_ECDSA_P256_SHA256;
      }
      if ((issuer_key == GCERT_X509_P384 || issuer_key == 0) && cert->sig_hash == GSEC_RSA_SHA384) {
        return GCERT_SIG_ECDSA_P384_SHA384;
      }
      return 0;
    default:
      /* A pure SLH-DSA signature: the schemes are in the order of the key
       * kinds. TLS 1.2 has no code point for it, and no scheme names
       * HashSLH-DSA. */
      if (cert->sig_key >= GCERT_X509_SLHDSA_SHA2_128S &&
          cert->sig_key <= GCERT_X509_SLHDSA_SHAKE_256F) {
        return tls12 ? 0
            : GCERT_SIG_SLHDSA_SHA2_128S + (cert->sig_key - GCERT_X509_SLHDSA_SHA2_128S);
      }
      return 0;
  }
}

static int listed_cert_scheme(const GTLS_Context * ctx, unsigned scheme) {
  size_t i;

  for (i = 0; i < ctx->sig_alg_cert_count; i++) {
    if ((unsigned)ctx->sig_algs_cert[i] == scheme) {
      return 1;
    }
  }
  return 0;
}

GTLS_Result gtls_verify_chain_schemes(const GTLS_Conn * conn,
    const GTLS_CertificateMsg * certificate, const GCERT_Chain * chain) {
  GCERT_X509 cert;
  GCERT_X509 issuer;
  const unsigned char * der;
  size_t der_len;
  size_t k;
  int tls12 = conn->version == 0x0303u;

  if (certificate->count == 0) {
    return GTLS_ERR_INVALID;
  }
  /* The path from the leaf up: the leaf, then the intermediates from the
   * leaf's side (chain->mid lists them from the anchor's side), each signed
   * by the next one up, the last by the anchor. */
  der = certificate->der[0];
  der_len = certificate->der_len[0];
  for (k = chain->mid_count + 1u; k > 0; k--) {
    const unsigned char * up;
    size_t up_len;

    if (k > 1u) {
      up = certificate->der[1u + chain->mid[k - 2u]];
      up_len = certificate->der_len[1u + chain->mid[k - 2u]];
    } else if (gcert_trust_get(conn->context->trust, chain->anchor, &up, &up_len) != GCERT_OK) {
      return GTLS_ERR_INTERNAL;
    }
    if (gcert_x509_parse(der, der_len, &cert) != GCERT_OK ||
        gcert_x509_parse(up, up_len, &issuer) != GCERT_OK) {
      return GTLS_ERR_INTERNAL; /* the path was built from them */
    }
    if (!listed_cert_scheme(conn->context, gtls_cert_signature_scheme(&cert, issuer.key, tls12))) {
      return GTLS_ERR_CERT_INVALID;
    }
    der = up;
    der_len = up_len;
  }
  return GTLS_OK;
}
