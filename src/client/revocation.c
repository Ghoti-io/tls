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
 * @file revocation.c
 *
 * A client's revocation check of the server's validated path, both versions:
 * the staples it keeps, the call to ::gcert_revocation_check_path once the
 * server has proven possession of its key, must-staple (RFC 7633), the
 * verdict's result and alert, and the report ::gtls_conn_revocation gives.
 * Nothing is fetched.
 */

#include <ghoti.io/tls/macros.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A validated path is at most the intermediates a GCERT_Chain holds, the
 * leaf and the anchor, which is what the path check takes. */
#define REV_PATH_MAX (GCERT_X509_CHAIN_MAX + 2u)

_Static_assert(REV_PATH_MAX <= GTLS_REVOCATION_OUTCOMES_MAX, "a path fits the report");

/* `certificate` copies what it reads (a certificate's DER among it, which
 * TLS 1.3 protected) into blocks it frees without wiping. The check is
 * given this allocator, over the connection's, which keeps each block's size
 * in front of it and wipes the block before it is freed. */
typedef union WipeHeader {
  max_align_t align;
  size_t size;
} WipeHeader;

static void * wipe_malloc(void * ctx, size_t size) {
  WipeHeader * h;
  if (size > SIZE_MAX - sizeof *h) {
    return NULL;
  }
  h = gcu_allocator_malloc((const GTLS_Allocator *)ctx, sizeof *h + size);
  if (h == NULL) {
    return NULL;
  }
  h->size = size;
  return h + 1;
}

static void wipe_free(void * ctx, void * ptr) {
  WipeHeader * h;
  if (ptr == NULL) {
    return;
  }
  h = (WipeHeader *)ptr - 1;
  (void)gsec_wipe(h, sizeof *h + h->size);
  gcu_allocator_free((const GTLS_Allocator *)ctx, h);
}

static void * wipe_calloc(void * ctx, size_t nitems, size_t size) {
  void * p;
  if (size != 0 && nitems > SIZE_MAX / size) {
    return NULL;
  }
  p = wipe_malloc(ctx, nitems * size);
  if (p != NULL) {
    memset(p, 0, nitems * size);
  }
  return p;
}

static void * wipe_realloc(void * ctx, void * ptr, size_t size) {
  void * p;
  size_t old;
  if (ptr == NULL) {
    return wipe_malloc(ctx, size);
  }
  p = wipe_malloc(ctx, size);
  if (p == NULL) {
    return NULL;
  }
  old = ((WipeHeader *)ptr - 1)->size;
  memcpy(p, ptr, old < size ? old : size);
  wipe_free(ctx, ptr);
  return p;
}

GTLS_Result gtls_conn_keep_staples(GTLS_Conn * c, const unsigned char * const * staples,
    const size_t * staple_lens, size_t count) {
  size_t total = 0;
  size_t off = 0;
  size_t i;

  if (c->staples != NULL || count > GTLS_CERT_MAX) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  for (i = 0; i < count; i++) {
    if (staples[i] != NULL) {
      total += staple_lens[i];
    }
  }
  if (total == 0) {
    return GTLS_OK;
  }
  c->staples = gcu_allocator_malloc(c->allocator, total);
  if (c->staples == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  for (i = 0; i < count; i++) {
    if (staples[i] != NULL && staple_lens[i] != 0) {
      memcpy(c->staples + off, staples[i], staple_lens[i]);
      c->staple_len[i] = staple_lens[i];
      off += staple_lens[i];
    }
  }
  c->staples_len = total;
  return GTLS_OK;
}

/** The staple that came with received certificate @p index, or NULL. */
static const unsigned char * staple_of(const GTLS_Conn * c, size_t index, size_t * len) {
  size_t off = 0;
  size_t i;

  if (c->staples == NULL || index >= c->peer_count || c->staple_len[index] == 0) {
    return NULL;
  }
  for (i = 0; i < index; i++) {
    off += c->staple_len[i];
  }
  *len = c->staple_len[index];
  return c->staples + off;
}

/** Received certificate @p index of the kept chain. */
static const unsigned char * received(const GTLS_Conn * c, size_t index, size_t * len) {
  size_t off = 0;
  size_t i;

  for (i = 0; i < index; i++) {
    off += c->peer_len[i];
  }
  *len = c->peer_len[index];
  return c->peer + off;
}

/** 1 when the leaf's TLS feature extension lists status_request (must-staple). */
static int must_staple(const GCERT_X509 * leaf, int * corrupt) {
  size_t cursor = 0;
  uint16_t feature = 0;
  GCERT_Result r;

  *corrupt = 0;
  while ((r = gcert_x509_tls_feature_next(leaf, &cursor, &feature)) == GCERT_OK) {
    if (feature == GTLS_EXT_STATUS_REQUEST) {
      return 1;
    }
  }
  *corrupt = r != GCERT_ERR_FORMAT; /* FORMAT is the end of the list */
  return 0;
}

static GTLS_Result from_gcert(GCERT_Result r) {
  return r == GCERT_ERR_OOM ? GTLS_ERR_OOM
      : r == GCERT_ERR_LIMIT ? GTLS_ERR_LIMIT : GTLS_ERR_INTERNAL;
}

/*
 * Whether the leaf's staple, judged alone, is usable: what must-staple asks
 * for. The path check's outcome says so whenever the staple decided it or
 * nothing did; a good answer from the store, or one whose source is a locally
 * trusted responder, can hide whether the staple beside it was usable, and
 * then the staple is checked once more with nothing else as evidence, within
 * what is left of the budget.
 */
static GCERT_Result leaf_staple_usable(GTLS_Conn * c, const GCERT_RevocationCheck * full,
    const GCERT_RevocationResult * r, const GCERT_RevocationAnswer * leaf_staple,
    int64_t now, int * usable) {
  const GCERT_RevocationOutcome * o = &r->outcomes[0];
  GCERT_RevocationCheck alone;
  GCERT_RevocationPolicy hard;
  GCERT_RevocationResult * r2 = NULL;
  GCERT_Result result;
  uint32_t budget = c->limits.max_revocation_checks;

  *usable = 0;
  if (leaf_staple == NULL || o->bad_staple) {
    return GCERT_OK;
  }
  if (o->status != GCERT_OUTCOME_GOOD && o->status != GCERT_OUTCOME_REVOKED) {
    /* A usable staple would have decided it: this one is waiting on a
     * responder's own status, or was left unread by the budget. */
    return GCERT_OK;
  }
  if (o->source == GCERT_SOURCE_STAPLE) {
    *usable = 1;
    return GCERT_OK;
  }
  if (r->checks >= budget) {
    return GCERT_OK; /* nothing left to judge it with, so not shown usable */
  }
  alone = *full;
  hard = *full->policy;
  hard.soft_fail = 0;
  alone.staples = leaf_staple;
  alone.staple_count = 1;
  alone.store = NULL;
  alone.scope = GCERT_SCOPE_LEAF;
  alone.policy = &hard;
  alone.max_revocation_checks = budget - r->checks;
  result = gcert_revocation_check_path(&alone, now, &r2);
  if (result == GCERT_OK) {
    *usable = !r2->outcomes[0].bad_staple &&
        (r2->outcomes[0].status == GCERT_OUTCOME_GOOD ||
            r2->outcomes[0].status == GCERT_OUTCOME_REVOKED);
  }
  gcert_revocation_result_free(r2);
  return result;
}

GTLS_Result gtls_conn_check_revocation(GTLS_Conn * c, int64_t now) {
  const GTLS_Context * x = c->context;
  GCERT_X509 * path = NULL;
  size_t recv[REV_PATH_MAX];
  GCERT_RevocationAnswer answers[REV_PATH_MAX];
  GCERT_RevocationAnswer * leaf_staple = NULL;
  int stapled[REV_PATH_MAX];
  size_t answer_count = 0;
  GCERT_RevocationCheck in;
  GCERT_RevocationPolicy policy;
  GCERT_RevocationResult * r = NULL;
  GTLS_RevocationReport * report;
  const unsigned char * der = NULL;
  size_t der_len = 0;
  size_t n;
  size_t i;
  size_t j;
  int needs_staple;
  int corrupt = 0;
  int usable = 0;
  GCERT_Result gr;
  GTLS_Allocator wiping;
  GTLS_Result result = GTLS_OK;
  unsigned alert = GTLS_ALERT_NONE;

  if (c->role != GTLS_ROLE_CLIENT || c->peer == NULL || !c->peer_has_path ||
      c->revocation != NULL) {
    return GTLS_OK;
  }
  if (c->peer_path.mid_count > GCERT_X509_CHAIN_MAX) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  n = c->peer_path.mid_count + 2u;
  path = gcu_allocator_calloc(c->allocator, n, sizeof *path);
  report = gcu_allocator_calloc(c->allocator, 1, sizeof *report);
  if (path == NULL || report == NULL) {
    gcu_allocator_free(c->allocator, path);
    gcu_allocator_free(c->allocator, report);
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->revocation = report;
  /* The path, leaf first and the anchor last, as GTLS_PeerChain::path has
   * it: the chain lists the intermediates from the anchor's side, as indices
   * into the received certificates after the leaf. */
  recv[0] = 0;
  for (i = 0; i < c->peer_path.mid_count; i++) {
    recv[1u + i] = 1u + c->peer_path.mid[c->peer_path.mid_count - 1u - i]; /* the leaf's side first */
  }
  for (i = 0; i + 1u < n; i++) {
    if (recv[i] >= c->peer_count) {
      result = GTLS_ERR_INTERNAL;
      goto done;
    }
    der = received(c, recv[i], &der_len);
    if (gcert_x509_parse(der, der_len, &path[i]) != GCERT_OK) {
      result = GTLS_ERR_INTERNAL; /* it was parsed when the path was built */
      goto done;
    }
  }
  if (gcert_trust_get(x->trust, c->peer_path.anchor, &der, &der_len) != GCERT_OK ||
      gcert_x509_parse(der, der_len, &path[n - 1u]) != GCERT_OK) {
    result = GTLS_ERR_INTERNAL;
    goto done;
  }
  /* Each staple goes to the path certificate it came with, by the
   * certificate's identity (its DER), so that a chain that repeats a
   * certificate still finds its staple, and a staple on a certificate off
   * the path is ignored. */
  memset(stapled, 0, sizeof stapled);
  for (i = 0; i + 1u < n; i++) {
    for (j = 0; j < c->peer_count; j++) {
      const unsigned char * staple;
      const unsigned char * cert;
      size_t staple_len = 0;
      size_t cert_len = 0;

      staple = staple_of(c, j, &staple_len);
      if (staple == NULL) {
        continue;
      }
      cert = received(c, j, &cert_len);
      if (cert_len != path[i].der_len || gsec_equal(cert, path[i].der, cert_len) != GSEC_OK) {
        continue;
      }
      answers[answer_count].position = i;
      answers[answer_count].kind = GCERT_EVIDENCE_OCSP;
      answers[answer_count].der = staple;
      answers[answer_count].len = staple_len;
      answers[answer_count].nonce = NULL;
      answers[answer_count].nonce_len = 0;
      if (i == 0) {
        leaf_staple = &answers[answer_count];
      }
      stapled[i] = 1;
      answer_count++;
      break;
    }
  }
  policy = x->revocation_policy;
  policy.soft_fail = x->revocation_mode == GTLS_REVOCATION_SOFT;
  memset(&in, 0, sizeof in);
  in.path = path;
  in.path_len = n;
  in.staples = answer_count != 0 ? answers : NULL;
  in.staple_count = answer_count;
  in.store = x->revocation_store;
  in.local_responders = x->revocation_responders;
  in.local_count = x->revocation_responder_count;
  in.policy = &policy;
  in.scope = x->revocation_scope == GTLS_REVOCATION_SCOPE_LEAF ? GCERT_SCOPE_LEAF : GCERT_SCOPE_PATH;
  in.max_revocation_checks = c->limits.max_revocation_checks;
  wiping.ctx = (void *)(uintptr_t)c->allocator;
  wiping.malloc_fn = wipe_malloc;
  wiping.calloc_fn = wipe_calloc;
  wiping.realloc_fn = wipe_realloc;
  wiping.free_fn = wipe_free;
  in.alloc = &wiping;
  gr = gcert_revocation_check_path(&in, now, &r);
  if (gr != GCERT_OK) {
    result = from_gcert(gr);
    goto done;
  }
  if (r->outcome_count != n) {
    result = GTLS_ERR_INTERNAL;
    goto done;
  }
  needs_staple = must_staple(&path[0], &corrupt);
  if (corrupt) {
    result = GTLS_ERR_INTERNAL; /* the parser checked the extension whole */
    goto done;
  }
  report->must_staple = needs_staple;
  report->count = n;
  report->checks = r->checks;
  report->summary = GTLS_REVOCATION_CHECKED;
  for (i = 0; i < n; i++) {
    const GCERT_RevocationOutcome * o = &r->outcomes[i];
    GTLS_RevocationOutcome * out = &report->outcome[i];

    out->status = o->status;
    out->reason = o->reason;
    out->source = o->source;
    out->revoked_at = o->revoked_at;
    out->reason_code = o->reason_code;
    out->invalidity_date = o->invalidity_date;
    out->expires = o->expires;
    out->stapled = i + 1u < n ? stapled[i] : 0;
    out->bad_staple = o->bad_staple;
    out->staple_reason = o->staple_reason;
    if (o->status == GCERT_OUTCOME_UNCHECKED || o->status == GCERT_OUTCOME_BAD_STAPLE) {
      report->summary = GTLS_REVOCATION_PARTLY;
    }
  }
  if (needs_staple && r->verdict != GCERT_PATH_REVOKED) {
    gr = leaf_staple_usable(c, &in, r, leaf_staple, now, &usable);
    if (gr != GCERT_OK) {
      result = from_gcert(gr);
      goto done;
    }
  }
  /* From the most severe: a revocation anywhere; then an unsatisfactory
   * staple, in every mode (RFC 6066 section 8); then a must-staple leaf
   * without a usable staple (RFC 7633 section 4.3.3), whatever else vouched
   * for it; then, under hard fail, a certificate with no usable evidence. */
  if (r->verdict == GCERT_PATH_REVOKED) {
    result = GTLS_ERR_CERT_REVOKED;
    alert = GTLS_ALERT_CERTIFICATE_REVOKED;
  } else if (r->verdict == GCERT_PATH_BAD_STAPLE) {
    result = GTLS_ERR_CERT_STATUS;
    alert = GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
  } else if (needs_staple && !usable) {
    result = GTLS_ERR_CERT_STATUS;
    alert = GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
  } else if (r->verdict == GCERT_PATH_UNCHECKED_HARD) {
    result = GTLS_ERR_CERT_UNCHECKED;
    alert = GTLS_ALERT_CERTIFICATE_UNKNOWN;
  } else if (r->verdict != GCERT_PATH_CHECKED && r->verdict != GCERT_PATH_UNCHECKED_SOFT) {
    result = GTLS_ERR_INTERNAL;
  }
  report->result = result;

done:
  gcert_revocation_result_free(r);
  /* The parsed path holds the signatures' bytes, which TLS 1.3 protected. */
  (void)gsec_wipe(path, n * sizeof *path);
  gcu_allocator_free(c->allocator, path);
  if (result == GTLS_OK) {
    return GTLS_OK;
  }
  if (alert == GTLS_ALERT_NONE) {
    /* Not a verdict: the check itself could not be made. Nothing it found
     * is reported. */
    memset(report, 0, sizeof *report);
    alert = GTLS_ALERT_INTERNAL_ERROR;
  }
  return gtls_conn_fail(c, result, alert);
}

GTLS_Result gtls_conn_revocation(const GTLS_Conn * c, GTLS_RevocationReport * out) {
  if (c == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (c->role != GTLS_ROLE_CLIENT) {
    return GTLS_OK; /* a server checks no client's revocation yet */
  }
  if (c->state == GTLS_STATE_FAILED) {
    /* What the check found, for the caller to log why it refused (or what
     * it had passed before something else failed). */
    if (c->revocation != NULL) {
      *out = *c->revocation;
    }
    return GTLS_OK;
  }
  if (c->state != GTLS_STATE_CONNECTED) {
    return GTLS_OK;
  }
  if (c->revocation != NULL) {
    *out = *c->revocation;
  } else if (c->resumed) {
    out->summary = GTLS_REVOCATION_RESUMED;
  }
  return GTLS_OK;
}
