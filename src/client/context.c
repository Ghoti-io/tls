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

static const GTLS_Group default_groups[3] = {
  GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1
};

/* The RSA-PSS, ECDSA and Ed25519 schemes TLS 1.3 allows in CertificateVerify,
 * then the PKCS#1 ones, which a certificate signature may still use. */
static const GCERT_SigScheme default_sig_algs[9] = {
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
      return 1;
    default:
      return 0;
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
 * as ECDSA with P-521, which is not built. No repeats.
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

    if (!sig_scheme_known(v) && !(tls12_only && v == GCERT_SIG_ECDSA_SHA512)) {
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
      v == GTLS_GROUP_SECP384R1;
}

static void free_identity(const GTLS_Allocator * allocator, GTLS_ServerIdentity * id) {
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
  /* The Certificate message, and room beside it for the rest of the flight,
   * has to fit the queue a connection holds. */
  msg = 8u + 5u * in->chain_count + total;
  if (msg + 1024u > x->limits.max_output_bytes) {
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
  out->key = in->key;
  out->key_kind = gcert_key_kind(in->key);
  if (gcert_x509_parse(out->chain, out->chain_len[0], &leaf) != GCERT_OK ||
      gcert_key_matches(in->key, &leaf) != GCERT_OK) {
    free_identity(allocator, out);
    return GTLS_ERR_INVALID;
  }
  out->rsa_em_len = leaf.key == GCERT_X509_RSA ? rsa_em_len(leaf.n, leaf.n_len) : 0;
  map_chain(out);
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
  if (config->role == GTLS_ROLE_SERVER &&
      (config->sig_algs_cert != NULL || config->sig_alg_cert_count != 0)) {
    /* On a server the list would say what it accepts in a client's
     * certificate, and client authentication is not built. */
    return GTLS_ERR_UNSUPPORTED;
  }
  if ((config->versions & GTLS_VERSION_TLS12) != 0 && config->omit_end_of_early_data) {
    return GTLS_ERR_INVALID; /* QUIC is TLS 1.3 only, and TLS 1.2 is the stream interface's only */
  }
  if (config->psk != NULL || config->psk_len != 0 || config->psk_identity != NULL ||
      config->psk_identity_len != 0) {
    return GTLS_ERR_UNSUPPORTED;
  }
  if (config->role == GTLS_ROLE_CLIENT) {
    /* A chain and key on a client are client authentication, which is not
     * built; identities are a server's. */
    if (config->chain != NULL || config->chain_lens != NULL ||
        config->chain_count != 0 || config->key != NULL) {
      return GTLS_ERR_UNSUPPORTED;
    }
    if (config->identities != NULL || config->identity_count != 0 ||
        config->default_identity != 0) {
      return GTLS_ERR_INVALID;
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
  }
  if ((config->alpn == NULL && config->alpn_count != 0) ||
      (config->suites == NULL && config->suite_count != 0) ||
      (config->groups == NULL && config->group_count != 0) ||
      (config->sig_algs == NULL && config->sig_alg_count != 0) ||
      (config->sig_algs_cert == NULL && config->sig_alg_cert_count != 0) ||
      config->suite_count > 3u || config->group_count > 3u ||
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
  if (config->group_count == 0) {
    memcpy(c->groups, default_groups, sizeof default_groups);
    c->group_count = 3;
  } else {
    for (i = 0; i < config->group_count; i++) {
      if (!group_known((unsigned)config->groups[i])) {
        goto invalid;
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
          c->versions == GTLS_VERSION_TLS12, default_sig_algs, 9u,
          c->sig_algs, &c->sig_alg_count) ||
      !copy_schemes(config->sig_algs_cert, config->sig_alg_cert_count,
          c->versions == GTLS_VERSION_TLS12, NULL, 0u, c->sig_algs_cert,
          &c->sig_alg_cert_count)) {
    goto invalid;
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
    int pairs = 0;
    size_t k;

    for (i = 0; i < c->tls12_suite_count; i++) {
      for (k = 0; k < sizeof kinds / sizeof kinds[0]; k++) {
        if (!gtls_tls12_key_fits_suite((uint32_t)c->tls12_suites[i], kinds[k])) {
          continue;
        }
        for (j = 0; j < c->sig_alg_count; j++) {
          if (gcert_key_scheme_fits_tls12(c->sig_algs[j], kinds[k])) {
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
  }
  if (config->role == GTLS_ROLE_SERVER) {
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
    if (c->versions == GTLS_VERSION_TLS12 && !identities_can_serve_tls12(c)) {
      gtls_context_free(c);
      return GTLS_ERR_INVALID;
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
    (void)gsec_wipe(context, sizeof *context);
    gcu_allocator_free(allocator, context);
  }
}
