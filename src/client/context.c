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
 * @file context.c
 *
 * Building the immutable configuration connections share.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/context.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

static const GTLS_Suite default_suites[3] = {
  GTLS_SUITE_AES_128_GCM_SHA256,
  GTLS_SUITE_CHACHA20_POLY1305_SHA256,
  GTLS_SUITE_AES_256_GCM_SHA384
};

/* The hybrid groups first, so that two ends that both have one settle on it,
 * X25519MLKEM768 at the head; then the ECDH groups, which are also the default
 * under TLS 1.2, which has no hybrid. SecP384r1MLKEM1024 is not here: it is
 * for a deployment that asks for it (documentation/design.md, Hybrid key
 * exchange). */
static const GTLS_Group default_groups[GTLS_DEFAULT_GROUPS] = {
  GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
  GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1
};
#define DEFAULT_GROUPS_TLS12_AT 2u

/* The ML-DSA schemes first, the post-quantum ones preferred as the hybrid
 * groups are, the middle set before the others; then the RSA-PSS, ECDSA and
 * Ed25519 schemes TLS 1.3 allows in CertificateVerify; then the PKCS#1 ones,
 * which a certificate signature may still use. A TLS 1.2-only context starts
 * after the ML-DSA ones, which TLS 1.2 does not have. */
#define DEFAULT_SIG_ALGS_TLS12_AT 3u
static const GCERT_SigScheme default_sig_algs[12] = {
  GCERT_SIG_MLDSA65, GCERT_SIG_MLDSA87, GCERT_SIG_MLDSA44,
  GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_RSA_PSS_SHA384, GCERT_SIG_RSA_PSS_SHA512,
  GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_ECDSA_P384_SHA384, GCERT_SIG_ED25519,
  GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384,
  GCERT_SIG_RSA_PKCS1_SHA512
};

/* The TLS 1.2 suites, in the default order: AES-128-GCM first, as RFC 9325
 * section 4.2 lists it, with the ECDSA suite of each pair before the RSA
 * one; then ChaCha20-Poly1305 (RFC 7905); then AES-256-GCM. The server picks
 * the pair its key can use. */
static const GTLS_Tls12Suite default_tls12_suites[GTLS_TLS12_SUITES_MAX] = {
  GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
  GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
  GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
  GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
  GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
  GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384
};

int gtls_context_checks_clients(const GTLS_Context * x) {
  return x->role == GTLS_ROLE_SERVER &&
      (x->client_auth != GTLS_CLIENT_AUTH_NONE || x->post_handshake_auth);
}

/* Whether two protocol names are the same bytes. */
static int same_name(const char * a, const char * b) {
  size_t n = strlen(a);

  return strlen(b) == n && gsec_equal(a, b, n) == GSEC_OK;
}

/* Whether @p name is one the server selects only under TLS 1.3. */
static int tls13_only(const GTLS_ContextConfig * config, const char * name) {
  size_t i;

  for (i = 0; i < config->alpn_tls13_only_count; i++) {
    if (config->alpn_tls13_only[i] != NULL && same_name(config->alpn_tls13_only[i], name)) {
      return 1;
    }
  }
  return 0;
}

void gtls_context_config_default(GTLS_ContextConfig * config) {
  if (config == NULL) {
    return;
  }
  memset(config, 0, sizeof *config);
  config->role = GTLS_ROLE_CLIENT;
  config->versions = GTLS_VERSION_TLS13;
  config->ticket_count = 1;
}

static int sig_scheme_known(unsigned v) {
  switch (v) {
    case GCERT_SIG_RSA_PKCS1_SHA256:
    case GCERT_SIG_ECDSA_P256_SHA256:
    case GCERT_SIG_RSA_PKCS1_SHA384:
    case GCERT_SIG_ECDSA_P384_SHA384:
    case GCERT_SIG_RSA_PKCS1_SHA512:
    case GCERT_SIG_RSA_PSS_SHA256:
    case GCERT_SIG_RSA_PSS_SHA384:
    case GCERT_SIG_RSA_PSS_SHA512:
    case GCERT_SIG_ED25519:
    case GCERT_SIG_MLDSA44:
    case GCERT_SIG_MLDSA65:
    case GCERT_SIG_MLDSA87:
      return 1;
    default:
      return gtls_scheme_is_slhdsa(v);
  }
}

/*
 * The fewest bytes a signature under @p scheme can have. ML-DSA, SLH-DSA and
 * Ed25519 signatures have one length. An RSA signature is as long as the modulus,
 * which must hold the digest and its padding (RFC 8017 sections 9.1.1 and
 * 9.2). An ECDSA signature is a DER SEQUENCE of two INTEGERs, 8 bytes at the
 * least.
 */
static size_t min_signature_len(unsigned scheme) {
  switch (scheme) {
    case GCERT_SIG_MLDSA44:
      return 2420u;
    case GCERT_SIG_MLDSA65:
      return 3309u;
    case GCERT_SIG_MLDSA87:
      return 4627u;
    case GCERT_SIG_ED25519:
      return 64u;
    case GCERT_SIG_RSA_PKCS1_SHA256:
      return 62u;
    case GCERT_SIG_RSA_PKCS1_SHA384:
      return 78u;
    case GCERT_SIG_RSA_PKCS1_SHA512:
      return 94u;
    case GCERT_SIG_RSA_PSS_SHA256:
      return 66u;
    case GCERT_SIG_RSA_PSS_SHA384:
      return 98u;
    case GCERT_SIG_RSA_PSS_SHA512:
      return 130u;
    default:
      return gtls_scheme_is_slhdsa(scheme) ? gtls_slhdsa_scheme_len(scheme) : 8u;
  }
}

static int tls12_suite_known(unsigned v) {
  size_t i;

  for (i = 0; i < GTLS_TLS12_SUITES_MAX; i++) {
    if ((unsigned)default_tls12_suites[i] == v) {
      return 1;
    }
  }
  return 0;
}

/**
 * Copy a signature list of @p count (0: the default, or nothing when
 * @p def is NULL) into @p out. Every code must be known, and
 * ::GCERT_SIG_ECDSA_SHA512 needs a TLS 1.2-only context (@p tls12_only):
 * one hello carries the list for both versions, and TLS 1.3 reads that code
 * as ECDSA with P-521, which is not built. An ML-DSA or SLH-DSA scheme is
 * refused in a TLS 1.2-only context, which could never use it. No repeats.
 */
static int copy_schemes(const GCERT_SigScheme * in, size_t count, int tls12_only,
    const GCERT_SigScheme * def, size_t def_count, GCERT_SigScheme * out,
    size_t * out_count) {
  size_t i;
  size_t j;

  if (count == 0) {
    if (def != NULL) {
      memcpy(out, def, def_count * sizeof *def);
    }
    *out_count = def != NULL ? def_count : 0u;
    return 1;
  }
  for (i = 0; i < count; i++) {
    unsigned v = (unsigned)in[i];

    if ((!sig_scheme_known(v) && !(tls12_only && v == GCERT_SIG_ECDSA_SHA512)) ||
        (tls12_only && gtls_scheme_is_tls13_only(v))) {
      return 0;
    }
    for (j = 0; j < i; j++) {
      if (in[j] == in[i]) {
        return 0;
      }
    }
    out[i] = in[i];
  }
  *out_count = count;
  return 1;
}

/**
 * 1 when @p scheme could sign a server's handshake under a version in
 * @p versions: TLS 1.3 allows no PKCS#1 in CertificateVerify, and TLS 1.2
 * allows it in a ServerKeyExchange.
 */
static int handshake_scheme(unsigned scheme, unsigned versions) {
  if ((versions & GTLS_VERSION_TLS13) != 0 && gtls_cv_scheme_ok(scheme)) {
    return 1;
  }
  return (versions & GTLS_VERSION_TLS12) != 0 &&
      (gcert_key_scheme_fits_tls12((GCERT_SigScheme)scheme, GCERT_X509_RSA) ||
          gcert_key_scheme_fits_tls12((GCERT_SigScheme)scheme, GCERT_X509_P256) ||
          gcert_key_scheme_fits_tls12((GCERT_SigScheme)scheme, GCERT_X509_ED25519));
}

static int group_known(unsigned v) {
  return v == GTLS_GROUP_X25519 || v == GTLS_GROUP_SECP256R1 ||
      v == GTLS_GROUP_SECP384R1 || gtls_group_is_hybrid(v);
}

static void free_identity(const GTLS_Allocator * allocator, GTLS_ServerIdentity * id) {
  /* A client's chain and names say who it is. The counts are zero until
   * what they count has been copied in. */
  if (id->chain != NULL) {
    (void)gsec_wipe(id->chain, id->chain_bytes);
  }
  if (id->chain_len != NULL) {
    (void)gsec_wipe(id->chain_len, id->chain_count * sizeof *id->chain_len);
  }
  if (id->names != NULL) {
    (void)gsec_wipe(id->names, id->names_bytes);
  }
  if (id->name_len != NULL) {
    (void)gsec_wipe(id->name_len, id->name_count * sizeof *id->name_len);
  }
  gcu_allocator_free(allocator, id->chain);
  gcu_allocator_free(allocator, id->chain_len);
  gcu_allocator_free(allocator, id->names);
  gcu_allocator_free(allocator, id->name_len);
  memset(id, 0, sizeof *id);
}

/** Equal bytes. What it compares is public (certificate names), so it may branch. */
static int bytes_equal_public(const unsigned char * a, const unsigned char * b, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    if (a[i] != b[i]) {
      return 0;
    }
  }
  return 1;
}

/**
 * emLen, as RFC 8017 section 9.1.1 has it, of the RSA modulus @p n: the
 * bytes of a PSS encoding, ceil((modBits - 1) / 8). Leading zero bytes of a
 * DER integer are not bits of the modulus.
 */
static size_t rsa_em_len(const unsigned char * n, size_t len) {
  size_t bits;
  unsigned top;

  while (len > 0 && n[0] == 0) {
    n++;
    len--;
  }
  if (len == 0) {
    return 0;
  }
  bits = 8u * (len - 1u);
  for (top = n[0]; top != 0; top >>= 1) {
    bits++;
  }
  return (bits - 1u + 7u) / 8u;
}

/**
 * The schemes the signatures on @p id's chain map to, under both versions'
 * readings (see GTLS_ServerIdentity). The top of the chain, past the leaf,
 * when it issued itself, is an anchor, whose signature nobody checks. A
 * self-issued certificate below the top (a key rollover, RFC 5280 section
 * 6.1) is checked like any other link. The last link's issuer is the anchor
 * the chain ends at, which the server does not have, so its key is unknown.
 */
static void map_chain(GTLS_ServerIdentity * id) {
  size_t off = 0;
  size_t n = 0;
  size_t i;

  id->scheme_count = 0;
  id->schemes_known = 0;
  for (i = 0; i < id->chain_count; i++) {
    GCERT_X509 cert;
    GCERT_X509 issuer;
    uint32_t issuer_key = 0;
    size_t len = id->chain_len[i];

    if (gcert_x509_parse(id->chain + off, len, &cert) != GCERT_OK) {
      return;
    }
    off += len;
    if (i > 0 && i + 1u == id->chain_count && cert.issuer_len == cert.subject_len &&
        bytes_equal_public(cert.issuer, cert.subject, cert.issuer_len)) {
      continue;
    }
    if (i + 1u < id->chain_count) {
      if (gcert_x509_parse(id->chain + off, id->chain_len[i + 1u], &issuer) != GCERT_OK) {
        return;
      }
      issuer_key = issuer.key;
    }
    id->schemes12[n] = (uint16_t)gtls_cert_signature_scheme(&cert, issuer_key, 1);
    id->schemes13[n] = (uint16_t)gtls_cert_signature_scheme(&cert, issuer_key, 0);
    n++;
  }
  id->scheme_count = n;
  id->schemes_known = 1;
}

int gtls_name_is_ip_literal(const unsigned char * name, size_t len) {
  unsigned char addr[16];
  size_t addr_len = 0;

  if (len >= 2u && name[0] == '[' && name[len - 1u] == ']') {
    name++;
    len -= 2u;
  }
  return gcert_ip_parse((const char *)name, len, addr, &addr_len) == GCERT_OK;
}

/** 1 when some scheme of @p x's sig_algs signs with @p key under TLS 1.3. */
static int key_scheme_listed(const GTLS_Context * x, const GCERT_Key * key) {
  size_t i;

  for (i = 0; i < x->sig_alg_count; i++) {
    if (gcert_key_scheme_fits(x->sig_algs[i], gcert_key_kind(key))) {
      return 1;
    }
  }
  return 0;
}

/** Copy one identity into the context, checking what can be checked now. */
static GTLS_Result build_identity(const GTLS_Context * x, const GTLS_Identity * in,
    GTLS_ServerIdentity * out) {
  const GTLS_Allocator * allocator = x->allocator;
  GCERT_X509 leaf;
  size_t total = 0;
  size_t msg;
  size_t name_bytes = 0;
  size_t off = 0;
  size_t i;

  memset(out, 0, sizeof *out);
  if (in->chain == NULL || in->chain_lens == NULL || in->chain_count == 0 ||
      in->chain_count > GTLS_CERT_MAX || in->key == NULL ||
      (in->names == NULL && in->name_count != 0)) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < in->chain_count; i++) {
    if (in->chain[i] == NULL || in->chain_lens[i] == 0 ||
        in->chain_lens[i] > 0xffffffu - total) {
      return GTLS_ERR_INVALID;
    }
    total += in->chain_lens[i];
  }
  /* The SLH-DSA schemes are off unless the application lists them, so an
   * identity with such a key and without its scheme in sig_algs could never
   * sign a handshake: refused, as one whose key no scheme names is (a
   * HashSLH-DSA key, or any SLH-DSA key under TLS 1.2 alone, whose list cannot
   * name one). A chain whose CAs signed with SLH-DSA is another matter. */
  if (gtls_key_kind_is_slhdsa(gcert_key_kind(in->key)) && !key_scheme_listed(x, in->key)) {
    return GTLS_ERR_UNSUPPORTED;
  }
  /* TLS 1.2 has no ML-DSA scheme, so a context without 1.3 could never use
   * such an identity: refused rather than carried unused. */
  if (x->versions == GTLS_VERSION_TLS12) {
    uint32_t kind = gcert_key_kind(in->key);

    if (kind == GCERT_X509_MLDSA44 || kind == GCERT_X509_MLDSA65 || kind == GCERT_X509_MLDSA87) {
      return GTLS_ERR_INVALID;
    }
  }
  /* The Certificate message, and room beside it for the rest of the flight,
   * has to fit the queue a connection holds. */
  msg = 8u + 5u * in->chain_count + total;
  if (msg + gtls_flight_reserve(gcert_key_kind(in->key)) > x->limits.max_output_bytes) {
    return GTLS_ERR_LIMIT;
  }
  for (i = 0; i < in->name_count; i++) {
    size_t n;
    size_t k;

    if (in->names[i] == NULL) {
      return GTLS_ERR_INVALID;
    }
    n = strlen(in->names[i]);
    if (n == 0 || n > 255u) {
      return GTLS_ERR_INVALID;
    }
    /* A received name loses one trailing dot before it is compared, and an
     * address is never a name to a server (RFC 6066 section 3): neither
     * could be matched. */
    if (in->names[i][n - 1u] == '.' ||
        gtls_name_is_ip_literal((const unsigned char *)in->names[i], n)) {
      return GTLS_ERR_INVALID;
    }
    for (k = 0; k < n; k++) {
      if ((unsigned char)in->names[i][k] > 0x7fu) {
        return GTLS_ERR_INVALID;
      }
    }
    name_bytes += n;
  }
  out->chain = gcu_allocator_malloc(allocator, total);
  out->chain_len = gcu_allocator_malloc(allocator, in->chain_count * sizeof *out->chain_len);
  out->names = in->name_count != 0 ? gcu_allocator_malloc(allocator, name_bytes) : NULL;
  out->name_len = in->name_count != 0
      ? gcu_allocator_malloc(allocator, in->name_count * sizeof *out->name_len) : NULL;
  if (out->chain == NULL || out->chain_len == NULL ||
      (in->name_count != 0 && (out->names == NULL || out->name_len == NULL))) {
    free_identity(allocator, out);
    return GTLS_ERR_OOM;
  }
  for (i = 0; i < in->chain_count; i++) {
    memcpy(out->chain + off, in->chain[i], in->chain_lens[i]);
    out->chain_len[i] = in->chain_lens[i];
    off += in->chain_lens[i];
  }
  out->chain_count = in->chain_count;
  out->chain_bytes = total;
  off = 0;
  for (i = 0; i < in->name_count; i++) {
    size_t n = strlen(in->names[i]);
    size_t k;

    for (k = 0; k < n; k++) {
      unsigned char ch = (unsigned char)in->names[i][k];

      out->names[off + k] = ch >= 'A' && ch <= 'Z' ? (unsigned char)(ch + ('a' - 'A')) : ch;
    }
    out->name_len[i] = n;
    off += n;
  }
  out->name_count = in->name_count;
  out->names_bytes = off;
  out->key = in->key;
  out->key_kind = gcert_key_kind(in->key);
  if (gcert_x509_parse(out->chain, out->chain_len[0], &leaf) != GCERT_OK ||
      gcert_key_matches(in->key, &leaf) != GCERT_OK) {
    free_identity(allocator, out);
    return GTLS_ERR_INVALID;
  }
  out->rsa_em_len = leaf.key == GCERT_X509_RSA ? rsa_em_len(leaf.n, leaf.n_len) : 0;
  out->must_staple = gtls_cert_must_staple(&leaf);
  if (out->must_staple < 0) {
    free_identity(allocator, out);
    return GTLS_ERR_INVALID; /* the parser checks the extension whole, so never */
  }
  map_chain(out);
  off = 0;
  for (i = 0; i < out->chain_count; i++) {
    GCERT_X509 cert;

    if (gcert_x509_parse(out->chain + off, out->chain_len[i], &cert) == GCERT_OK) {
      out->issuer_off[i] = (size_t)(cert.issuer - out->chain);
      out->issuer_len[i] = cert.issuer_len;
    }
    off += out->chain_len[i];
  }
  return GTLS_OK;
}

static GTLS_Result build_identities(GTLS_Context * x, const GTLS_Identity * list,
    size_t count) {
  size_t i;
  GTLS_Result result = GTLS_OK;

  x->identities = gcu_allocator_calloc(x->allocator, count, sizeof *x->identities);
  if (x->identities == NULL) {
    return GTLS_ERR_OOM;
  }
  for (i = 0; i < count && result == GTLS_OK; i++) {
    result = build_identity(x, &list[i], &x->identities[i]);
    if (result == GTLS_OK) {
      x->identity_count = i + 1u;
    }
  }
  return result;
}

/**
 * 1 when some TLS 1.2 suite of @p x can be served by some identity: one whose
 * key is of the suite's kind and can make one of the context's schemes. A
 * 1.2-only server with none could never complete a handshake, so it is refused
 * here rather than failing every one of them.
 */
static int identities_can_serve_tls12(const GTLS_Context * x) {
  size_t i;
  size_t j;
  size_t k;

  for (i = 0; i < x->tls12_suite_count; i++) {
    for (j = 0; j < x->identity_count; j++) {
      uint32_t kind = x->identities[j].key_kind;

      if (!gtls_tls12_key_fits_suite((uint32_t)x->tls12_suites[i], kind)) {
        continue;
      }
      for (k = 0; k < x->sig_alg_count; k++) {
        if (gcert_key_scheme_fits_tls12(x->sig_algs[k], kind)) {
          return 1;
        }
      }
    }
  }
  return 0;
}

/**
 * 1 for the content octets of a well-formed OID (X.690 section 8.19): 1 to
 * 255 bytes, each subidentifier in the fewest base-128 digits (no leading
 * 0x80) and the last byte ending one.
 */
static int oid_well_formed(const unsigned char * oid, size_t len) {
  size_t i;
  int start = 1;

  if (oid == NULL || len == 0 || len > 255u || (oid[len - 1u] & 0x80u) != 0) {
    return 0;
  }
  for (i = 0; i < len; i++) {
    if (start && oid[i] == 0x80u) {
      return 0;
    }
    start = (oid[i] & 0x80u) == 0;
  }
  return 1;
}

/** Copy the required policies, each a well-formed OID; INVALID otherwise. */
static GTLS_Result copy_policies(GTLS_Context * c, const GTLS_ContextConfig * config) {
  size_t i;

  if ((config->required_policies == NULL) != (config->required_policy_count == 0) ||
      (config->required_policy_count != 0 && config->required_policy_lens == NULL) ||
      config->required_policy_count > GTLS_REQUIRED_POLICIES_MAX) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < config->required_policy_count; i++) {
    size_t n = config->required_policy_lens[i];

    if (!oid_well_formed(config->required_policies[i], n)) {
      return GTLS_ERR_INVALID;
    }
    memcpy(c->policy_oids[i], config->required_policies[i], n);
    c->policy_ptr[i] = c->policy_oids[i];
    c->policy_len[i] = n;
  }
  c->policy_count = config->required_policy_count;
  return GTLS_OK;
}

/**
 * Copy and parse the caller's CRL issuer certificates. The check holds them
 * and the peer's path, but its anchor, to one max_chain_pool, so what would
 * not fit beside the longest path is refused here and never in a handshake.
 */
static GTLS_Result copy_crl_issuers(GTLS_Context * c, const GTLS_ContextConfig * config) {
  /* The leaf and the intermediates, all of which the peer sent. */
  const size_t most = GCERT_X509_CHAIN_MAX + 1u;
  const size_t longest = c->limits.max_certificates < most ? c->limits.max_certificates : most;
  const size_t count = config->revocation_crl_issuer_count;
  GCERT_Limits defaults;
  size_t room = c->has_revocation_limits ? c->revocation_limits.max_chain_pool : 0u;
  size_t total = 0;
  size_t off = 0;
  size_t i;

  if ((config->revocation_crl_issuers == NULL) != (count == 0) ||
      (config->revocation_crl_issuer_lens == NULL) != (count == 0)) {
    return GTLS_ERR_INVALID;
  }
  if (count == 0) {
    return GTLS_OK;
  }
  if (room == 0) {
    gcert_limits_default(&defaults);
    room = defaults.max_chain_pool;
  }
  if (room < longest || count > room - longest) {
    return GTLS_ERR_LIMIT;
  }
  for (i = 0; i < count; i++) {
    const size_t len = config->revocation_crl_issuer_lens[i];

    if (config->revocation_crl_issuers[i] == NULL || len == 0 || len > GCERT_X509_DER_MAX ||
        len > SIZE_MAX - total) {
      return GTLS_ERR_INVALID;
    }
    total += len;
  }
  c->crl_issuer_der = gcu_allocator_malloc(c->allocator, total);
  c->crl_issuers = gcu_allocator_calloc(c->allocator, count, sizeof *c->crl_issuers);
  c->crl_issuer_ptr = gcu_allocator_calloc(c->allocator, count, sizeof *c->crl_issuer_ptr);
  c->crl_issuer_len = gcu_allocator_calloc(c->allocator, count, sizeof *c->crl_issuer_len);
  if (c->crl_issuer_der == NULL || c->crl_issuers == NULL || c->crl_issuer_ptr == NULL ||
      c->crl_issuer_len == NULL) {
    return GTLS_ERR_OOM;
  }
  for (i = 0; i < count; i++) {
    unsigned char * der = c->crl_issuer_der + off;
    const size_t len = config->revocation_crl_issuer_lens[i];

    memcpy(der, config->revocation_crl_issuers[i], len);
    if (gcert_x509_parse(der, len, &c->crl_issuers[i]) != GCERT_OK) {
      return GTLS_ERR_INVALID;
    }
    c->crl_issuer_ptr[i] = der;
    c->crl_issuer_len[i] = len;
    off += len;
  }
  c->crl_issuer_count = count;
  return GTLS_OK;
}

/** 1 when any revocation setting is not its default. */
static int revocation_set(const GTLS_ContextConfig * config) {
  return config->revocation_mode != GTLS_REVOCATION_SOFT ||
      config->revocation_scope != GTLS_REVOCATION_SCOPE_PATH ||
      config->revocation_policy != NULL || config->revocation_store != NULL ||
      config->revocation_responders != NULL || config->revocation_responder_count != 0 ||
      config->revocation_crl_issuers != NULL || config->revocation_crl_issuer_lens != NULL ||
      config->revocation_crl_issuer_count != 0 ||
      config->revocation_fetch != GTLS_REVOCATION_FETCH_OFF || config->revocation_limits != NULL ||
      config->revocation_recheck != 0;
}

/**
 * One version's CertificateRequest over the hints in @p names, into
 * @p msg and @p msg_len (the context's block). TLS 1.3 (RFC 8446 section
 * 4.3.2): an empty context, signature_algorithms, signature_algorithms_cert
 * (always sent: the server holds a client's chain to it), and
 * certificate_authorities. TLS 1.2 (RFC 5246 section 7.4.4):
 * certificate_types for the key kinds the list can verify (rsa_sign;
 * ecdsa_sign, which covers Ed25519 too, RFC 8422 sections 5.5 and 3.1),
 * the list, without its ML-DSA and SLH-DSA schemes, as
 * supported_signature_algorithms, and the names, the list
 * written when empty. It and the largest Certificate the server sends have
 * to fit the output a connection holds, beside the rest of the flight.
 */
static GTLS_Result build_one_request(GTLS_Context * c, int tls12, int status_request,
    const unsigned char ** names, size_t * lens, size_t count, unsigned char ** msg,
    size_t * msg_len) {
  GTLS_CertRequestParams p;
  unsigned char types[2];
  size_t type_count = 0;
  GCERT_SigScheme sigs12[GTLS_SIG_ALGS_MAX];
  size_t sig12_count = 0;
  size_t largest = 0;
  size_t i;
  GTLS_Buf b;
  GTLS_Result result;

  memset(&p, 0, sizeof p);
  p.sig_algs = c->accept_algs;
  p.sig_alg_count = c->accept_alg_count;
  p.authorities = count != 0 ? names : NULL;
  p.authority_lens = count != 0 ? lens : NULL;
  p.authority_count = count;
  if (tls12) {
    int rsa = 0;
    int ec = 0;

    /* ML-DSA and SLH-DSA are not TLS 1.2's, so a 1.2 request lists neither. */
    for (i = 0; i < c->accept_alg_count; i++) {
      if (!gtls_scheme_is_tls13_only((unsigned)c->accept_algs[i])) {
        sigs12[sig12_count++] = c->accept_algs[i];
      }
    }
    if (sig12_count == 0) {
      return GTLS_ERR_INVALID; /* client auth no TLS 1.2 handshake could make */
    }
    p.sig_algs = sigs12;
    p.sig_alg_count = sig12_count;
    for (i = 0; i < c->accept_alg_count; i++) {
      rsa |= gcert_key_scheme_fits_tls12(c->accept_algs[i], GCERT_X509_RSA);
      ec |= gcert_key_scheme_fits_tls12(c->accept_algs[i], GCERT_X509_P256) ||
          gcert_key_scheme_fits_tls12(c->accept_algs[i], GCERT_X509_ED25519);
    }
    if (rsa) {
      types[type_count++] = (unsigned char)GTLS_CERT_TYPE_RSA_SIGN;
    }
    if (ec) {
      types[type_count++] = (unsigned char)GTLS_CERT_TYPE_ECDSA_SIGN;
    }
    p.cert_types = types;
    p.cert_type_count = type_count;
    /* The header, the types and their length byte, the list and its
     * length, and the names' length and at most 65535 bytes of them. */
    gtls_buf_init(&b, c->allocator,
        4u + 1u + sizeof types + 2u + 2u * GTLS_CH_LIST_MAX + 2u + 0xffffu);
    result = gtls_msg_build_certificate_request12(&p, &b);
  } else {
    p.sig_algs_cert = c->sig_algs_cert;
    p.sig_alg_cert_count = c->sig_alg_cert_count;
    p.status_request = status_request;
    /* The header, the empty context's length byte, and the extensions'
     * length and at most 65535 bytes of them. */
    gtls_buf_init(&b, c->allocator, 4u + 1u + 2u + 0xffffu);
    result = gtls_msg_build_certificate_request(&p, &b);
  }
  if (result == GTLS_OK && b.err != GTLS_OK) {
    result = b.err;
  }
  if (result == GTLS_OK) {
    for (i = 0; i < c->identity_count; i++) {
      size_t one = 8u + 5u * c->identities[i].chain_count + c->identities[i].chain_bytes;

      one += gtls_flight_reserve(c->identities[i].key_kind);
      largest = one > largest ? one : largest;
    }
    /* The room build_identity leaves beside a Certificate for the rest of
     * the flight, kept beside the request too. */
    if (b.len + (largest != 0 ? largest : GTLS_FLIGHT_RESERVE) > c->limits.max_output_bytes) {
      result = GTLS_ERR_LIMIT;
    }
  }
  if (result != GTLS_OK) {
    gtls_buf_free(&b);
    if (result != GTLS_ERR_OOM && result != GTLS_ERR_INVALID) {
      result = GTLS_ERR_LIMIT; /* names past what the message can carry */
    }
    return result;
  }
  *msg = b.data; /* the buffer's block, now the context's */
  *msg_len = b.len;
  return GTLS_OK;
}

/** Feed a length (4 bytes, big-endian) into the fingerprint. */
static GTLS_Result fp_len(GSEC_Sha256 * h, size_t n) {
  unsigned char b[4];

  b[0] = (unsigned char)(n >> 24);
  b[1] = (unsigned char)(n >> 16);
  b[2] = (unsigned char)(n >> 8);
  b[3] = (unsigned char)n;
  return gtls_from_gsec(gsec_sha256_update(h, b, sizeof b));
}

/** Feed a list of signature schemes, its count first. */
static GTLS_Result fp_schemes(GSEC_Sha256 * h, const GCERT_SigScheme * list, size_t count) {
  GTLS_Result result = fp_len(h, count);
  size_t i;

  for (i = 0; i < count && result == GTLS_OK; i++) {
    unsigned char b[2];

    b[0] = (unsigned char)((unsigned)list[i] >> 8);
    b[1] = (unsigned char)list[i];
    result = gtls_from_gsec(gsec_sha256_update(h, b, sizeof b));
  }
  return result;
}

/** Feed a 64-bit value, big-endian. */
static GTLS_Result fp_i64(GSEC_Sha256 * h, int64_t v) {
  unsigned char b[8];
  uint64_t u = (uint64_t)v;
  unsigned i;

  for (i = 0; i < 8u; i++) {
    b[i] = (unsigned char)(u >> (56u - 8u * i));
  }
  return gtls_from_gsec(gsec_sha256_update(h, b, sizeof b));
}

/** Feed a certificate by its TBSCertificate, its length first; NULL as length 0. */
static GTLS_Result fp_cert(GSEC_Sha256 * h, const GCERT_X509 * cert) {
  GTLS_Result result = fp_len(h, cert != NULL ? cert->tbs_len : 0u);

  if (result == GTLS_OK && cert != NULL) {
    result = gtls_from_gsec(gsec_sha256_update(h, cert->tbs, cert->tbs_len));
  }
  return result;
}

/**
 * The fingerprint of the revocation configuration (c->rev_fp): all zero for
 * a context whose every revocation setting is its default (which a session
 * made before revocation was sealed, or put together by hand, holds too);
 * otherwise SHA-256 over a label, then the mode, the scope, the fetch
 * setting, the recheck interval as configured (0 as the default it stands
 * for; not as a server's ticket lifetime clamps it, which changes no
 * verdict), every field of the policy (soft_fail is the mode's), the
 * certificate limits given (each a u32, or none), the check budget, the
 * largest staple and the most fetched answers taken (each of which can
 * turn evidence into none), each local responder by its certificate
 * and the CA it answers for, and, when there are any, the CRL issuer
 * certificates. That is
 * everything a verdict depends on but the clock and what the store holds
 * (which a resumption asks of the store as it is then). A client's sessions
 * carry it and a server's identity fingerprint covers it, so nothing made
 * under one revocation configuration resumes under another.
 */
static GTLS_Result revocation_fingerprint(GTLS_Context * c) {
  static const char label[] = "ghoti.io tls revocation v1";
  const GCERT_RevocationPolicy * p = &c->revocation_policy;
  const GCERT_Limits * l = &c->revocation_limits;
  const uint32_t limits[] = {
    l->max_pbe_iterations, l->max_trust_anchors, l->max_trust_file_bytes, l->max_chain_pool,
    l->max_chain_attempts, l->max_policy_nodes, l->max_ocsp_singles, l->max_ocsp_certs,
    l->max_crl_bytes, l->max_crl_entries, l->max_store_bytes, l->max_store_entries,
  };
  GSEC_Sha256 h;
  size_t i;
  GTLS_Result result;

  memset(c->rev_fp, 0, sizeof c->rev_fp);
  if (!c->rev_configured) {
    return GTLS_OK;
  }
  result = gtls_from_gsec(gsec_sha256_init(&h));
  if (result == GTLS_OK) {
    result = gtls_from_gsec(gsec_sha256_update(&h, label, sizeof label - 1u));
  }
  {
    const int64_t fields[] = {
      (int64_t)c->revocation_mode, (int64_t)c->revocation_scope, (int64_t)c->revocation_fetch,
      (int64_t)c->rev_recheck_given, p->clock_skew, p->max_age, (int64_t)p->require_next_update,
      (int64_t)p->require_nonce, (int64_t)p->use_deltas, (int64_t)c->has_revocation_limits,
      (int64_t)c->limits.max_revocation_checks, (int64_t)c->limits.max_status_response_bytes,
      (int64_t)c->limits.max_revocation_answer_bytes,
    };

    for (i = 0; i < sizeof fields / sizeof fields[0] && result == GTLS_OK; i++) {
      result = fp_i64(&h, fields[i]);
    }
    for (i = 0; i < sizeof limits / sizeof limits[0] && result == GTLS_OK; i++) {
      result = fp_len(&h, c->has_revocation_limits ? limits[i] : 0u);
    }
    if (result == GTLS_OK) {
      result = fp_len(&h, c->revocation_responder_count);
    }
    for (i = 0; i < c->revocation_responder_count && result == GTLS_OK; i++) {
      result = fp_cert(&h, c->revocation_responders[i].responder);
      if (result == GTLS_OK) {
        result = fp_cert(&h, c->revocation_responders[i].for_ca);
      }
    }
    /* Without any, nothing: such a context's fingerprint is what it was. */
    if (result == GTLS_OK && c->crl_issuer_count != 0) {
      result = fp_len(&h, c->crl_issuer_count);
    }
    for (i = 0; i < c->crl_issuer_count && result == GTLS_OK; i++) {
      result = fp_cert(&h, &c->crl_issuers[i]);
    }
  }
  if (result == GTLS_OK) {
    result = gtls_from_gsec(gsec_sha256_final(&h, c->rev_fp));
  }
  (void)gsec_wipe(&h, sizeof h);
  return result;
}

/**
 * The fingerprint a ticket with a client's identity is bound to: SHA-256
 * over a label, then, each with its count or length first, the trust
 * store's anchors as they are now, sig_algs, sig_algs_cert and the required
 * policies, and, for a context whose revocation check is configured, the
 * revocation fingerprint (revocation_fingerprint). That is everything a
 * server's configuration brings to the check of a client's chain but the
 * clock, the store's evidence and the policy callback, and a ticket resumes
 * only under a context whose fingerprint is the same: the leaf it carries
 * cannot be checked again without its path. A context whose check is not
 * configured has the fingerprint it had before revocation was sealed, so
 * its tickets are as they were.
 */
static GTLS_Result client_auth_fingerprint(GTLS_Context * c) {
  static const char label[] = "ghoti.io tls client identity v1";
  GSEC_Sha256 h;
  size_t anchors = gcert_trust_count(c->trust);
  size_t i;
  GTLS_Result result;

  result = gtls_from_gsec(gsec_sha256_init(&h));
  if (result == GTLS_OK) {
    result = gtls_from_gsec(gsec_sha256_update(&h, label, sizeof label - 1u));
  }
  if (result == GTLS_OK) {
    result = fp_len(&h, anchors);
  }
  for (i = 0; i < anchors && result == GTLS_OK; i++) {
    const unsigned char * der = NULL;
    size_t der_len = 0;

    result = gcert_trust_get(c->trust, i, &der, &der_len) == GCERT_OK ? fp_len(&h, der_len)
                                                                       : GTLS_ERR_INTERNAL;
    if (result == GTLS_OK) {
      result = gtls_from_gsec(gsec_sha256_update(&h, der, der_len));
    }
  }
  if (result == GTLS_OK) {
    result = fp_schemes(&h, c->sig_algs, c->sig_alg_count);
  }
  if (result == GTLS_OK) {
    result = fp_schemes(&h, c->sig_algs_cert, c->sig_alg_cert_count);
  }
  if (result == GTLS_OK) {
    result = fp_len(&h, c->policy_count);
  }
  for (i = 0; i < c->policy_count && result == GTLS_OK; i++) {
    result = fp_len(&h, c->policy_len[i]);
    if (result == GTLS_OK) {
      result = gtls_from_gsec(gsec_sha256_update(&h, c->policy_ptr[i], c->policy_len[i]));
    }
  }
  if (result == GTLS_OK && c->rev_configured) {
    result = gtls_from_gsec(gsec_sha256_update(&h, c->rev_fp, sizeof c->rev_fp));
  }
  if (result == GTLS_OK) {
    result = gtls_from_gsec(gsec_sha256_final(&h, c->cauth_fp));
  }
  (void)gsec_wipe(&h, sizeof h);
  return result;
}

/**
 * Build a server's CertificateRequest once for each version it enables,
 * from the hints (see build_one_request).
 */
static GTLS_Result build_cert_request(GTLS_Context * c, const GTLS_ContextConfig * config) {
  const unsigned char ** names = NULL;
  size_t * lens = NULL;
  size_t cap = 0;
  size_t count = 0;
  size_t i;
  GTLS_Result result = GTLS_OK;

  if (!gtls_context_checks_clients(c)) {
    return GTLS_OK;
  }
  if (config->ca_hints == GTLS_CA_HINTS_LIST) {
    cap = config->ca_hint_count;
  } else if (config->ca_hints == GTLS_CA_HINTS_ANCHORS) {
    cap = gcert_trust_count(c->trust);
  }
  if (cap != 0) {
    names = gcu_allocator_calloc(c->allocator, cap, sizeof *names);
    lens = gcu_allocator_calloc(c->allocator, cap, sizeof *lens);
    if (names == NULL || lens == NULL) {
      result = GTLS_ERR_OOM;
    }
  }
  for (i = 0; i < cap && result == GTLS_OK; i++) {
    if (config->ca_hints == GTLS_CA_HINTS_LIST) {
      const unsigned char * dn = config->ca_hint_names[i];
      size_t n = config->ca_hint_name_lens[i];

      if (dn == NULL || n == 0) {
        result = GTLS_ERR_INVALID;
      } else if (n > 0xffffu) {
        result = GTLS_ERR_LIMIT;
      } else {
        /* A name that is not a DER Name is the builder's to refuse
         * (GTLS_ERR_INVALID, kept below). */
        names[count] = dn;
        lens[count] = n;
        count++;
      }
    } else {
      /* An anchor whose subject is not a Name that can be compared is passed
       * over: the list is advice to the client, and the anchor is still in
       * the store the chain is checked against. */
      const unsigned char * der;
      size_t der_len;
      GCERT_X509 anchor;

      if (gcert_trust_get(c->trust, i, &der, &der_len) == GCERT_OK &&
          gcert_x509_parse(der, der_len, &anchor) == GCERT_OK &&
          gcert_x509_name_equal(anchor.subject, anchor.subject_len, anchor.subject,
              anchor.subject_len) == GCERT_OK) {
        names[count] = anchor.subject;
        lens[count] = anchor.subject_len;
        count++;
      }
    }
  }
  /* TLS 1.3's requests ask for the client's staples (RFC 8446 section
   * 4.4.2.1), in the handshake and after it alike. */
  if (result == GTLS_OK && (c->versions & GTLS_VERSION_TLS13) != 0 &&
      c->client_auth != GTLS_CLIENT_AUTH_NONE) {
    result = build_one_request(c, 0, 1, names, lens, count, &c->cr_msg, &c->cr_len);
  }
  if (result == GTLS_OK && (c->versions & GTLS_VERSION_TLS13) != 0 &&
      c->post_handshake_auth) {
    result = build_one_request(c, 0, 1, names, lens, count, &c->pha_cr_msg, &c->pha_cr_len);
  }
  /* TLS 1.2 asks only in the handshake: post-handshake authentication is
   * TLS 1.3's. */
  if (result == GTLS_OK && (c->versions & GTLS_VERSION_TLS12) != 0 &&
      c->client_auth != GTLS_CLIENT_AUTH_NONE) {
    result = build_one_request(c, 1, 0, names, lens, count, &c->cr12_msg, &c->cr12_len);
  }
  if (result == GTLS_OK) {
    c->hint_count = count;
  }
  gcu_allocator_free(c->allocator, names);
  gcu_allocator_free(c->allocator, lens);
  return result;
}

GTLS_Result gtls_context_new(const GTLS_Allocator * allocator,
    const GTLS_ContextConfig * config, GTLS_Context ** out) {
  GTLS_Context * c;
  size_t i;
  size_t j;

  if (config == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = gtls_allocator_default();
  }
  if (config->role != GTLS_ROLE_CLIENT && config->role != GTLS_ROLE_SERVER) {
    return GTLS_ERR_INVALID;
  }
  if (config->versions == 0 ||
      (config->versions & ~(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12)) != 0) {
    return GTLS_ERR_INVALID;
  }
  if ((unsigned)config->client_auth > GTLS_CLIENT_AUTH_REQUIRE ||
      (unsigned)config->ca_hints > GTLS_CA_HINTS_NONE ||
      (config->ca_hint_names == NULL) != (config->ca_hint_count == 0) ||
      (config->ca_hint_count != 0 && config->ca_hint_name_lens == NULL) ||
      (config->ca_hints == GTLS_CA_HINTS_LIST) != (config->ca_hint_count != 0)) {
    return GTLS_ERR_INVALID;
  }
  if (config->post_handshake_auth &&
      ((config->versions & GTLS_VERSION_TLS13) == 0 || config->omit_end_of_early_data)) {
    /* Post-handshake authentication is TLS 1.3's (RFC 8446 section 4.6.2),
     * and QUIC forbids it (RFC 9001 section 4.4). */
    return GTLS_ERR_INVALID;
  }
  if (config->role == GTLS_ROLE_SERVER) {
    if (config->client_auth == GTLS_CLIENT_AUTH_NONE && !config->post_handshake_auth) {
      /* Nothing that only client authentication reads can be set and then
       * do nothing: a store a server never checks a chain against looks like
       * protection it is not giving. */
      if (config->trust != NULL || config->sig_algs_cert != NULL ||
          config->sig_alg_cert_count != 0 || config->ca_hints != GTLS_CA_HINTS_ANCHORS ||
          config->required_policies != NULL || config->required_policy_count != 0 ||
          config->peer_policy != NULL || revocation_set(config)) {
        return GTLS_ERR_INVALID;
      }
    } else if (config->trust == NULL) {
      return GTLS_ERR_INVALID;
    }
    if (config->select_identity != NULL) {
      return GTLS_ERR_INVALID; /* a client's choice */
    }
  } else if (config->client_auth != GTLS_CLIENT_AUTH_NONE ||
      config->ca_hints != GTLS_CA_HINTS_ANCHORS) {
    return GTLS_ERR_INVALID; /* a server's settings */
  }
  if ((config->versions & GTLS_VERSION_TLS12) != 0 && config->omit_end_of_early_data) {
    return GTLS_ERR_INVALID; /* QUIC is TLS 1.3 only, and TLS 1.2 is the stream interface's only */
  }
  if (config->psk != NULL || config->psk_len != 0 || config->psk_identity != NULL ||
      config->psk_identity_len != 0) {
    return GTLS_ERR_UNSUPPORTED;
  }
  if ((unsigned)config->revocation_mode > GTLS_REVOCATION_HARD ||
      (unsigned)config->revocation_scope > GTLS_REVOCATION_SCOPE_LEAF ||
      (unsigned)config->revocation_fetch > GTLS_REVOCATION_FETCH_NONCE ||
      (config->revocation_policy != NULL &&
          (config->revocation_policy->soft_fail != 0 ||
              config->revocation_policy->clock_skew < 0 ||
              config->revocation_policy->max_age < 0)) ||
      (config->revocation_responders == NULL) != (config->revocation_responder_count == 0) ||
      config->revocation_responder_count > GTLS_REVOCATION_RESPONDERS_MAX ||
      config->revocation_recheck > GTLS_TICKET_LIFETIME_MAX) {
    /* No mode that skips the check, and soft_fail is the mode's to say. */
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < config->revocation_responder_count; i++) {
    if (config->revocation_responders[i].responder == NULL) {
      return GTLS_ERR_INVALID;
    }
  }
  if (config->role == GTLS_ROLE_CLIENT) {
    /* A client's identities answer a CertificateRequest: the list, or the
     * single chain, or neither; never a default, and never names, since the
     * request chooses among them. */
    int single = config->chain != NULL || config->chain_lens != NULL ||
        config->chain_count != 0 || config->key != NULL;

    if ((config->identities == NULL) != (config->identity_count == 0) ||
        (single && config->identity_count != 0) ||
        config->identity_count > GTLS_CLIENT_IDENTITIES_MAX ||
        config->default_identity != 0 ||
        config->strict_server_name != 0 || config->require_server_name != 0) {
      return GTLS_ERR_INVALID;
    }
    for (i = 0; i < config->identity_count; i++) {
      if (config->identities[i].names != NULL || config->identities[i].name_count != 0) {
        return GTLS_ERR_INVALID;
      }
    }
    if (config->select_identity != NULL && !single && config->identity_count == 0) {
      return GTLS_ERR_INVALID; /* a choice among nothing */
    }
    if (config->trust == NULL) {
      return GTLS_ERR_INVALID;
    }
  } else {
    int single = config->chain != NULL || config->chain_lens != NULL ||
        config->chain_count != 0 || config->key != NULL;

    if ((config->identities == NULL) != (config->identity_count == 0) ||
        (single && config->identity_count != 0) ||
        (!single && config->identity_count == 0)) {
      return GTLS_ERR_INVALID;
    }
    if (config->default_identity >= (single ? 1u : config->identity_count)) {
      return GTLS_ERR_INVALID;
    }
    if (config->strict_server_name != 0 && config->require_server_name != 0) {
      /* Together they refuse every hello unless some identity has a name:
       * a hello without one is refused by the one, and a name no identity
       * serves by the other. A context that could never complete a handshake
       * is refused here, where the mistake is made. */
      int named = 0;

      for (i = 0; i < config->identity_count; i++) {
        if (config->identities[i].name_count != 0) {
          named = 1;
        }
      }
      if (!named) {
        return GTLS_ERR_INVALID;
      }
    }
  }
  if ((config->alpn == NULL && config->alpn_count != 0) ||
      (config->alpn_tls13_only == NULL && config->alpn_tls13_only_count != 0) ||
      (config->role == GTLS_ROLE_CLIENT && config->alpn_tls13_only_count != 0) ||
      (config->suites == NULL && config->suite_count != 0) ||
      (config->groups == NULL && config->group_count != 0) ||
      (config->sig_algs == NULL && config->sig_alg_count != 0) ||
      (config->sig_algs_cert == NULL && config->sig_alg_cert_count != 0) ||
      config->suite_count > 3u || config->group_count > GTLS_GROUPS_MAX ||
      config->sig_alg_count > GTLS_SIG_ALGS_MAX ||
      config->sig_alg_cert_count > GTLS_SIG_ALGS_MAX) {
    return GTLS_ERR_INVALID;
  }
  if ((config->tls12_suites == NULL && config->tls12_suite_count != 0) ||
      config->tls12_suite_count > GTLS_TLS12_SUITES_MAX) {
    return GTLS_ERR_INVALID;
  }
  if ((config->versions & GTLS_VERSION_TLS12) == 0 && config->tls12_suite_count != 0) {
    return GTLS_ERR_INVALID; /* TLS 1.2 suites for a context (client or server) without TLS 1.2 */
  }
  if ((config->versions & GTLS_VERSION_TLS13) == 0 && config->suite_count != 0) {
    return GTLS_ERR_INVALID; /* and TLS 1.3 suites for one without TLS 1.3 */
  }
  if (config->role == GTLS_ROLE_SERVER && config->limits != NULL &&
      config->limits->max_client_hello > GTLS_HELLO_MAX - 4u) {
    return GTLS_ERR_INVALID; /* a hello it accepted could not be kept for a retry */
  }
  if ((config->ticket_keys == NULL) != (config->ticket_key_count == 0) ||
      config->ticket_key_count > GTLS_TICKET_KEYS_MAX ||
      config->ticket_lifetime > GTLS_TICKET_LIFETIME_MAX ||
      config->ticket_age_window > GTLS_TICKET_AGE_WINDOW_MAX) {
    return GTLS_ERR_INVALID;
  }
  if (config->role == GTLS_ROLE_CLIENT &&
      (config->ticket_keys != NULL || config->ticket_lifetime != 0 ||
          config->ticket_age_window != 0)) {
    return GTLS_ERR_INVALID; /* tickets are a server's; a client holds the ones it is sent */
  }
  if (config->role == GTLS_ROLE_CLIENT && config->anti_replay != NULL) {
    return GTLS_ERR_INVALID; /* the replay decision is a server's */
  }
  for (i = 0; i < config->ticket_key_count; i++) {
    if (config->ticket_keys[i].not_after <= config->ticket_keys[i].not_before) {
      return GTLS_ERR_INVALID;
    }
    for (j = 0; j < i; j++) {
      if (gsec_equal(config->ticket_keys[j].name, config->ticket_keys[i].name,
              GTLS_TICKET_KEY_NAME_LEN) == GSEC_OK) {
        return GTLS_ERR_INVALID;
      }
    }
  }
  c = gcu_allocator_calloc(allocator, 1, sizeof *c);
  if (c == NULL) {
    return GTLS_ERR_OOM;
  }
  c->allocator = allocator;
  c->default_identity = config->default_identity;
  c->strict_server_name = config->strict_server_name != 0;
  c->require_server_name = config->require_server_name != 0;
  c->role = config->role;
  c->versions = config->versions;
  c->trust = config->trust;
  c->middlebox_compat = config->middlebox_compat != 0;
  gtls_limits_resolve(config->limits, &c->limits);
  if (config->max_early_data > c->limits.max_early_data_bytes ||
      (config->role == GTLS_ROLE_SERVER &&
          (config->max_early_data != 0) != (config->anti_replay != NULL))) {
    gcu_allocator_free(allocator, c);
    return GTLS_ERR_LIMIT; /* early data without a replay decision, or more than the limit */
  }
  c->max_early_data = config->max_early_data;
  c->anti_replay = config->anti_replay;
  c->anti_replay_user = config->anti_replay_user;
  c->omit_end_of_early_data = config->omit_end_of_early_data != 0;
  c->client_auth = config->client_auth;
  c->post_handshake_auth = config->post_handshake_auth != 0;
  c->select_identity = config->select_identity;
  c->select_identity_user = config->select_identity_user;
  c->peer_policy = config->peer_policy;
  c->peer_policy_user = config->peer_policy_user;
  c->revocation_mode = config->revocation_mode;
  c->revocation_scope = config->revocation_scope;
  c->revocation_fetch = config->revocation_fetch;
  if (config->revocation_limits != NULL) {
    c->revocation_limits = *config->revocation_limits;
    c->has_revocation_limits = 1;
  }
  if (config->revocation_policy != NULL) {
    c->revocation_policy = *config->revocation_policy;
  }
  c->revocation_store = config->revocation_store;
  if (c->revocation_store != NULL) {
    /* So that the store keeps from now on whatever a check under this policy
     * could use. Each check tells it again; it fails only without a store. */
    (void)gcert_revstore_serve(c->revocation_store, config->revocation_policy);
  }
  c->revocation_responders = config->revocation_responders;
  c->revocation_responder_count = config->revocation_responder_count;
  c->rev_configured = revocation_set(config);
  c->rev_recheck = config->revocation_recheck != 0 ? config->revocation_recheck
                                                   : GTLS_REVOCATION_RECHECK_DEFAULT;
  c->rev_recheck_given = c->rev_recheck;
  c->status_store = config->status_store;
  if (copy_policies(c, config) != GTLS_OK) {
    goto invalid;
  }
  if (config->role == GTLS_ROLE_SERVER) {
    if (config->ticket_count > GTLS_TICKET_COUNT_MAX) {
      gcu_allocator_free(allocator, c);
      return GTLS_ERR_LIMIT; /* the nonce that tells the tickets apart is one byte */
    }
    if (config->ticket_count > c->limits.max_tickets) {
      gcu_allocator_free(allocator, c);
      return GTLS_ERR_INVALID;
    }
    if (config->ticket_key_count != 0 && c->limits.max_ticket_bytes < GTLS_TICKET_MAX) {
      gcu_allocator_free(allocator, c);
      return GTLS_ERR_LIMIT; /* a ticket it seals could be refused by the very caps it was given */
    }
    /* The count was checked above; the copy does not rely on it. */
    c->ticket_key_count = config->ticket_key_count < GTLS_TICKET_KEYS_MAX
        ? config->ticket_key_count : GTLS_TICKET_KEYS_MAX;
    if (c->ticket_key_count != 0) {
      memcpy(c->ticket_keys, config->ticket_keys,
          c->ticket_key_count * sizeof config->ticket_keys[0]);
    }
    c->ticket_count = config->ticket_count;
    c->ticket_lifetime = config->ticket_lifetime != 0 ? config->ticket_lifetime
                                                      : GTLS_TICKET_LIFETIME_DEFAULT;
    /* No ticket outlives its lifetime, so a longer interval is that one. */
    if (c->rev_recheck > c->ticket_lifetime) {
      c->rev_recheck = c->ticket_lifetime;
    }
    c->ticket_age_window = config->ticket_age_window != 0 ? config->ticket_age_window
                                                          : GTLS_TICKET_AGE_WINDOW_DEFAULT;
  }

  if (config->suite_count == 0) {
    memcpy(c->suites, default_suites, sizeof default_suites);
    c->suite_count = 3;
  } else {
    for (i = 0; i < config->suite_count; i++) {
      if (!gtls_suite_valid((uint32_t)config->suites[i])) {
        goto invalid;
      }
      for (j = 0; j < i; j++) {
        if (config->suites[j] == config->suites[i]) {
          goto invalid;
        }
      }
      c->suites[i] = config->suites[i];
    }
    c->suite_count = config->suite_count;
  }
  if (config->group_count == 0 && (c->versions & GTLS_VERSION_TLS13) == 0) {
    memcpy(c->groups, default_groups + DEFAULT_GROUPS_TLS12_AT,
        sizeof default_groups - DEFAULT_GROUPS_TLS12_AT * sizeof *default_groups);
    c->group_count = GTLS_DEFAULT_GROUPS - DEFAULT_GROUPS_TLS12_AT;
  } else if (config->group_count == 0) {
    memcpy(c->groups, default_groups, sizeof default_groups);
    c->group_count = GTLS_DEFAULT_GROUPS;
  } else {
    for (i = 0; i < config->group_count; i++) {
      if (!group_known((unsigned)config->groups[i])) {
        goto invalid;
      }
      if (gtls_group_is_hybrid((unsigned)config->groups[i]) &&
          (c->versions & GTLS_VERSION_TLS13) == 0) {
        goto invalid; /* a hybrid group for a context without TLS 1.3, which alone has them */
      }
      for (j = 0; j < i; j++) {
        if (config->groups[j] == config->groups[i]) {
          goto invalid;
        }
      }
      c->groups[i] = config->groups[i];
    }
    c->group_count = config->group_count;
  }
  if (!copy_schemes(config->sig_algs, config->sig_alg_count,
          c->versions == GTLS_VERSION_TLS12,
          default_sig_algs + (c->versions == GTLS_VERSION_TLS12 ? DEFAULT_SIG_ALGS_TLS12_AT : 0u),
          12u - (c->versions == GTLS_VERSION_TLS12 ? DEFAULT_SIG_ALGS_TLS12_AT : 0u),
          c->sig_algs, &c->sig_alg_count) ||
      !copy_schemes(config->sig_algs_cert, config->sig_alg_cert_count,
          c->versions == GTLS_VERSION_TLS12, NULL, 0u, c->sig_algs_cert,
          &c->sig_alg_cert_count)) {
    goto invalid;
  }
  for (i = 0; i < c->sig_alg_count; i++) {
    if (min_signature_len((unsigned)c->sig_algs[i]) <= c->limits.max_signature_bytes) {
      c->accept_algs[c->accept_alg_count++] = c->sig_algs[i];
    }
  }
  /* From the whole list, not accept_algs: max_signature_bytes bounds a
   * handshake's signature, not a certificate's. */
  if (c->role == GTLS_ROLE_SERVER && gtls_context_checks_clients(c) &&
      c->sig_alg_cert_count == 0) {
    /* A server holds a client's chain to its list for certificates, which
     * is its handshake list unless it gave another. */
    memcpy(c->sig_algs_cert, c->sig_algs, c->sig_alg_count * sizeof c->sig_algs[0]);
    c->sig_alg_cert_count = c->sig_alg_count;
  }
  {
    /* A list no server could sign a handshake with under any version this
     * context enables could never be satisfied: refuse it here, not at every
     * handshake. TLS 1.3 forbids PKCS#1 in CertificateVerify; TLS 1.2 allows
     * it in a ServerKeyExchange. */
    int usable = 0;

    for (i = 0; i < c->sig_alg_count; i++) {
      if (handshake_scheme((unsigned)c->sig_algs[i], c->versions)) {
        usable = 1;
      }
    }
    if (!usable) {
      goto invalid;
    }
    /* An end that checks its peer's handshake signature has to be able to
     * take one. */
    if (c->role == GTLS_ROLE_CLIENT || gtls_context_checks_clients(c)) {
      usable = 0;
      for (i = 0; i < c->accept_alg_count; i++) {
        if (handshake_scheme((unsigned)c->accept_algs[i], c->versions)) {
          usable = 1;
        }
      }
      if (!usable) {
        gcu_allocator_free(allocator, c);
        return GTLS_ERR_LIMIT;
      }
    }
  }
  if ((c->versions & GTLS_VERSION_TLS12) != 0) {
    if (config->tls12_suite_count == 0) {
      memcpy(c->tls12_suites, default_tls12_suites, sizeof default_tls12_suites);
      c->tls12_suite_count = GTLS_TLS12_SUITES_MAX;
    } else {
      for (i = 0; i < config->tls12_suite_count; i++) {
        if (!tls12_suite_known((unsigned)config->tls12_suites[i])) {
          goto invalid;
        }
        for (j = 0; j < i; j++) {
          if (config->tls12_suites[j] == config->tls12_suites[i]) {
            goto invalid;
          }
        }
        c->tls12_suites[i] = config->tls12_suites[i];
      }
      c->tls12_suite_count = config->tls12_suite_count;
    }
  }
  if (c->versions == GTLS_VERSION_TLS12) {
    /* With 1.2 alone, some suite must have a key kind that some scheme can
     * sign with, or no server could ever complete: an ECDSA-suites list and
     * RSA schemes only, say. With 1.3 as well, 1.3 can still complete. */
    static const uint32_t kinds[] = {GCERT_X509_RSA, GCERT_X509_P256, GCERT_X509_P384,
        GCERT_X509_ED25519};
    /* A client takes the server's signature; a server makes it. */
    const GCERT_SigScheme * algs = c->role == GTLS_ROLE_CLIENT ? c->accept_algs : c->sig_algs;
    size_t alg_count = c->role == GTLS_ROLE_CLIENT ? c->accept_alg_count : c->sig_alg_count;
    int pairs = 0;
    size_t k;

    for (i = 0; i < c->tls12_suite_count; i++) {
      for (k = 0; k < sizeof kinds / sizeof kinds[0]; k++) {
        if (!gtls_tls12_key_fits_suite((uint32_t)c->tls12_suites[i], kinds[k])) {
          continue;
        }
        for (j = 0; j < alg_count; j++) {
          if (gcert_key_scheme_fits_tls12(algs[j], kinds[k])) {
            pairs = 1;
          }
        }
      }
    }
    if (!pairs) {
      goto invalid;
    }
  }
  for (i = 0; i < config->alpn_count; i++) {
    size_t n;

    if (config->alpn[i] == NULL) {
      goto invalid;
    }
    n = strlen(config->alpn[i]);
    if (n == 0 || n > 255u) {
      goto invalid;
    }
    if (c->alpn_len + 1u + n > GTLS_ALPN_WIRE_MAX) {
      gcu_allocator_free(allocator, c);
      return GTLS_ERR_LIMIT;
    }
    c->alpn[c->alpn_len++] = (unsigned char)n;
    memcpy(c->alpn + c->alpn_len, config->alpn[i], n);
    c->alpn_len += n;
    if (!tls13_only(config, config->alpn[i])) {
      c->alpn12[c->alpn12_len++] = (unsigned char)n;
      memcpy(c->alpn12 + c->alpn12_len, config->alpn[i], n);
      c->alpn12_len += n;
    }
  }
  for (i = 0; i < config->alpn_tls13_only_count; i++) {
    const char * only = config->alpn_tls13_only[i];
    size_t j = 0;

    while (j < config->alpn_count && only != NULL && !same_name(config->alpn[j], only)) {
      j++;
    }
    if (only == NULL || j == config->alpn_count) {
      goto invalid;
    }
    c->alpn12_differs = 1;
  }
  if (config->role == GTLS_ROLE_SERVER || config->identity_count != 0 ||
      config->chain != NULL || config->chain_lens != NULL || config->chain_count != 0 ||
      config->key != NULL) {
    GTLS_Identity one;
    const GTLS_Identity * list = config->identities;
    size_t count = config->identity_count;
    GTLS_Result result;

    if (list == NULL) {
      memset(&one, 0, sizeof one);
      one.chain = config->chain;
      one.chain_lens = config->chain_lens;
      one.chain_count = config->chain_count;
      one.key = config->key;
      list = &one;
      count = 1;
    }
    result = build_identities(c, list, count);
    if (result != GTLS_OK) {
      gtls_context_free(c);
      return result;
    }
    if (c->role == GTLS_ROLE_SERVER && c->versions == GTLS_VERSION_TLS12 &&
        !identities_can_serve_tls12(c)) {
      gtls_context_free(c);
      return GTLS_ERR_INVALID;
    }
  }
  {
    GTLS_Result result = copy_crl_issuers(c, config);

    if (result == GTLS_OK) {
      result = revocation_fingerprint(c);
    }
    if (result != GTLS_OK) {
      gtls_context_free(c);
      return result;
    }
  }
  if (c->role == GTLS_ROLE_SERVER) {
    GTLS_Result result = build_cert_request(c, config);

    if (result == GTLS_OK && gtls_context_checks_clients(c)) {
      result = client_auth_fingerprint(c);
    }

    if (result != GTLS_OK) {
      gtls_context_free(c);
      return result;
    }
  }
  *out = c;
  return GTLS_OK;

invalid:
  gcu_allocator_free(allocator, c);
  return GTLS_ERR_INVALID;
}

void gtls_context_free(GTLS_Context * context) {
  if (context != NULL) {
    const GTLS_Allocator * allocator = context->allocator;
    size_t i;

    for (i = 0; i < context->identity_count; i++) {
      free_identity(allocator, &context->identities[i]);
    }
    gcu_allocator_free(allocator, context->identities);
    gcu_allocator_free(allocator, context->cr_msg);
    gcu_allocator_free(allocator, context->pha_cr_msg);
    gcu_allocator_free(allocator, context->cr12_msg);
    gcu_allocator_free(allocator, context->crl_issuer_der);
    gcu_allocator_free(allocator, context->crl_issuers);
    gcu_allocator_free(allocator, (void *)context->crl_issuer_ptr);
    gcu_allocator_free(allocator, context->crl_issuer_len);
    (void)gsec_wipe(context, sizeof *context);
    gcu_allocator_free(allocator, context);
  }
}
