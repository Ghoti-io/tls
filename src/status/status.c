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
 * @file status.c
 *
 * The status store (status.h): OCSP responses for this end's certificates,
 * checked when they are set, read by handshakes under a reference.
 *
 * One mutex guards the table of entry pointers and the counter. An entry is
 * never changed once it is in the table: a set publishes a new one in its
 * place and drops the table's reference to the old, and a reader that took
 * a reference before that keeps reading the old one until it releases it.
 * The last reference, whichever thread drops it, wipes and frees the entry,
 * outside the lock.
 */

#include <ghoti.io/tls/macros.h>

#include "../client/client_internal.h"
#include "../core/core_internal.h"
#include "status_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>

#include <string.h>

struct GTLS_StatusStore {
  const GTLS_Allocator * allocator;
  GCU_MUTEX_T lock;
  GTLS_StatusEntry ** entries;    /* the first count are held, unordered */
  size_t count;
  size_t cap;
  size_t bytes;
  uint64_t missed;
};

/** The key: the certificate's DER, hashed. */
static int key_of(const void * cert, size_t len, unsigned char key[32]) {
  return gsec_sha256(cert, len, key) == GSEC_OK;
}

/** Index of the entry for @p key, or the count when none. Under the lock. */
static size_t find(const GTLS_StatusStore * s, const unsigned char key[32]) {
  size_t i;

  for (i = 0; i < s->count; i++) {
    /* A hash of a public certificate: nothing here is secret, and gsec_equal
     * is the library's one comparison of bytes anyway. */
    if (gsec_equal(s->entries[i]->key, key, 32) == GSEC_OK) {
      return i;
    }
  }
  return s->count;
}

static void entry_free(const GTLS_Allocator * a, GTLS_StatusEntry * e) {
  if (e->der != NULL) {
    (void)gsec_wipe(e->der, e->len);
    gcu_allocator_free(a, e->der);
  }
  (void)gsec_wipe(e, sizeof *e);
  gcu_allocator_free(a, e);
}

static void entry_put(const GTLS_Allocator * a, GTLS_StatusEntry * e) {
  if (e != NULL && gcu_atomic_size_fetch_sub(&e->refs, 1u) == 1u) {
    entry_free(a, e);
  }
}

GTLS_Result gtls_status_store_new(const GTLS_Allocator * allocator, GTLS_StatusStore ** out) {
  GTLS_StatusStore * s;

  if (out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = gtls_allocator_default();
  }
  s = gcu_allocator_calloc(allocator, 1, sizeof *s);
  if (s == NULL) {
    return GTLS_ERR_OOM;
  }
  s->allocator = allocator;
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(allocator, s);
    return GTLS_ERR_INTERNAL;
  }
  *out = s;
  return GTLS_OK;
}

void gtls_status_store_free(GTLS_StatusStore * s) {
  const GTLS_Allocator * a;
  size_t i;

  if (s == NULL) {
    return;
  }
  a = s->allocator;
  for (i = 0; i < s->count; i++) {
    entry_put(s->allocator, s->entries[i]);
  }
  if (s->entries != NULL) {
    (void)gsec_wipe(s->entries, s->cap * sizeof *s->entries);
    gcu_allocator_free(s->allocator, s->entries);
  }
  GCU_MUTEX_DESTROY(s->lock);
  (void)gsec_wipe(s, sizeof *s);
  gcu_allocator_free(a, s);
}

/** @p a plus @p b, held at INT64_MAX rather than overflowing; @p b is not negative. */
static int64_t add_sat(int64_t a, int64_t b) {
  return a > INT64_MAX - b ? INT64_MAX : a + b;
}

/**
 * When the response is sent, and when to refresh it (status.h). The end is
 * a skew before where a peer stops accepting it, with or without a
 * nextUpdate, so that a peer whose clock runs up to a skew ahead never
 * receives one it must refuse. The refresh is the middle of the time it is
 * sent, so it always falls inside it, however short the validity is against
 * the skew. A window that is empty (refused by the caller) gets its start.
 */
static void times_of(int64_t this_update, int64_t next_update, int64_t skew, int64_t max_age,
    int64_t * send_from, int64_t * send_until, int64_t * refresh_at) {
  *send_from = this_update - skew; /* bounded: a parsed time is within year 9999 */
  if (next_update != 0) {
    *send_until = next_update - skew;
  } else {
    *send_until = add_sat(this_update, max_age) - skew;
  }
  *refresh_at = *send_from;
  if (*send_until > *send_from) {
    /* The width as unsigned, which holds any difference of two int64_t. */
    uint64_t width = (uint64_t)*send_until - (uint64_t)*send_from;

    *refresh_at = *send_from + (int64_t)(width / 2u);
  }
}

GTLS_StapleOutcome gtls_status_freshness(const GTLS_StatusEntry * e, int64_t now) {
  if (now < e->send_from) {
    return GTLS_STAPLE_WITHHELD_NOT_YET_VALID;
  }
  if (now >= e->send_until) {
    return GTLS_STAPLE_WITHHELD_STALE;
  }
  return GTLS_STAPLE_SENT;
}

/** The report for @p e as seen at @p now, with the store's counter. */
static void report_of(const GTLS_StatusEntry * e, int64_t now, uint64_t missed,
    GTLS_StatusSetReport * out) {
  memset(out, 0, sizeof *out);
  out->must_staple_missed = missed;
  if (e == NULL) {
    return;
  }
  out->held = 1;
  out->status = e->status;
  out->reason = GCERT_REVOCATION_NONE;
  out->revoked_at = e->revoked_at;
  out->reason_code = e->reason_code;
  out->this_update = e->this_update;
  out->next_update = e->next_update;
  out->send_from = e->send_from;
  out->send_until = e->send_until;
  out->refresh_at = e->refresh_at;
  out->must_staple = e->must_staple;
  out->fresh = gtls_status_freshness(e, now) == GTLS_STAPLE_SENT;
  out->due = !out->fresh || now >= e->refresh_at;
}

static GTLS_Result from_gcert(GCERT_Result r) {
  switch (r) {
    case GCERT_ERR_OOM:
      return GTLS_ERR_OOM;
    case GCERT_ERR_LIMIT:
      return GTLS_ERR_LIMIT;
    case GCERT_ERR_INVALID:
      return GTLS_ERR_INVALID;
    default:
      return GTLS_ERR_INTERNAL;
  }
}

GTLS_Result gtls_status_store_set(GTLS_StatusStore * s, const void * cert, size_t cert_len,
    const void * issuer, size_t issuer_len, const void * response, size_t response_len,
    const GTLS_StatusPolicy * policy, int64_t now, GTLS_StatusSetReport * out) {
  static const GTLS_StatusPolicy defaults;
  GCERT_RevocationPolicy rp;
  GTLS_Limits limits;
  GCERT_X509 c;
  GCERT_X509 i;
  GCERT_Ocsp ocsp;
  GCERT_OcspOptions opt;
  GCERT_Revocation rev;
  GCERT_Result gr;
  GTLS_StatusEntry * e = NULL;
  GTLS_StatusEntry * old = NULL;
  int64_t skew;
  int64_t max_age;
  int64_t send_from;
  int64_t send_until;
  int64_t refresh_at;
  int staple;
  size_t at;
  size_t k;

  if (out != NULL) {
    memset(out, 0, sizeof *out);
  }
  if (policy == NULL) {
    policy = &defaults;
  }
  if (s == NULL || cert == NULL || cert_len == 0 || issuer == NULL || issuer_len == 0 ||
      response == NULL || response_len == 0) {
    return GTLS_ERR_INVALID;
  }
  if ((policy->local_responders == NULL) != (policy->local_count == 0) ||
      policy->local_count > GTLS_REVOCATION_RESPONDERS_MAX ||
      (policy->revocation != NULL &&
          (policy->revocation->clock_skew < 0 || policy->revocation->max_age < 0))) {
    return GTLS_ERR_INVALID;
  }
  for (k = 0; k < policy->local_count; k++) {
    if (policy->local_responders[k].responder == NULL) {
      return GTLS_ERR_INVALID;
    }
  }
  gtls_limits_resolve(policy->limits, &limits);
  if (response_len > limits.max_status_response_bytes) {
    return GTLS_ERR_LIMIT;
  }
  if (gcert_x509_parse(cert, cert_len, &c) != GCERT_OK ||
      gcert_x509_parse(issuer, issuer_len, &i) != GCERT_OK) {
    return GTLS_ERR_INVALID;
  }
  staple = gtls_cert_must_staple(&c);
  if (staple < 0) {
    return GTLS_ERR_INVALID; /* the parser checks the extension whole, so never */
  }
  memset(&rp, 0, sizeof rp);
  if (policy->revocation != NULL) {
    rp = *policy->revocation;
  }
  /* Only the freshness rules apply to a response kept to be sent. */
  rp.soft_fail = 0;
  rp.require_nonce = 0;
  skew = rp.clock_skew != 0 ? rp.clock_skew : GCERT_REVOCATION_SKEW_DEFAULT;
  max_age = rp.max_age != 0 ? rp.max_age : GCERT_REVOCATION_MAX_AGE_DEFAULT;
  memset(&rev, 0, sizeof rev);
  rev.status = GCERT_REVOCATION_UNUSABLE;
  rev.reason = GCERT_REVOCATION_MALFORMED;
  gr = gcert_ocsp_parse(response, response_len, &ocsp);
  if (gr == GCERT_ERR_LIMIT || gr == GCERT_ERR_OOM) {
    /* Not a verdict on the response: a bound, or memory. */
    if (out != NULL) {
      out->status = GCERT_REVOCATION_UNUSABLE;
      out->reason = gr == GCERT_ERR_LIMIT ? GCERT_REVOCATION_LIMIT : GCERT_REVOCATION_NONE;
      out->must_staple = staple;
    }
    return from_gcert(gr);
  }
  if (gr == GCERT_OK) {
    memset(&opt, 0, sizeof opt);
    opt.policy = &rp;
    opt.local_responders = policy->local_responders;
    opt.local_count = policy->local_count;
    gr = gcert_ocsp_check(&ocsp, &i, &c, now, &opt, &rev);
    if (gr != GCERT_OK) {
      if (out != NULL) {
        out->status = GCERT_REVOCATION_UNUSABLE;
        out->reason = rev.reason;
        out->must_staple = staple;
      }
      return from_gcert(gr);
    }
    if (rev.stale) {
      /* It still revokes the certificate, but a peer refuses a stale staple
       * whatever it says, so it is not one to send. */
      rev.status = GCERT_REVOCATION_UNUSABLE;
      rev.reason = GCERT_REVOCATION_STALE;
    }
  }
  if (out != NULL) {
    out->status = rev.status;
    out->reason = rev.status == GCERT_REVOCATION_UNUSABLE ? rev.reason : GCERT_REVOCATION_NONE;
    out->revoked_at = rev.revoked_at;
    out->reason_code = rev.status == GCERT_REVOCATION_REVOKED ? rev.reason_code : 0;
    out->this_update = rev.this_update;
    out->next_update = rev.next_update;
    out->must_staple = staple;
  }
  if (rev.status != GCERT_REVOCATION_GOOD && rev.status != GCERT_REVOCATION_REVOKED) {
    return GTLS_ERR_MISMATCH; /* never stored: what it held stays */
  }
  times_of(rev.this_update, rev.next_update, skew, max_age, &send_from, &send_until,
      &refresh_at);
  if (out != NULL) {
    out->send_from = send_from;
    out->send_until = send_until;
    out->refresh_at = refresh_at;
  }
  if (send_until <= send_from || now >= send_until) {
    /* Usable to a peer now, perhaps, but never sendable, or no longer: it
     * would only take the place of one that is. */
    if (out != NULL) {
      out->reason = GCERT_REVOCATION_STALE;
      out->due = 1;
    }
    return GTLS_ERR_MISMATCH;
  }

  e = gcu_allocator_calloc(s->allocator, 1, sizeof *e);
  if (e != NULL) {
    e->der = gcu_allocator_malloc(s->allocator, response_len);
  }
  if (e == NULL || e->der == NULL) {
    if (e != NULL) {
      gcu_allocator_free(s->allocator, e);
    }
    return GTLS_ERR_OOM;
  }
  memcpy(e->der, response, response_len);
  e->len = response_len;
  if (!key_of(cert, cert_len, e->key)) {
    entry_free(s->allocator, e);
    return GTLS_ERR_INTERNAL;
  }
  gcu_atomic_size_init(&e->refs, 1u); /* the table's */
  e->status = rev.status;
  e->revoked_at = rev.revoked_at;
  e->reason_code = rev.status == GCERT_REVOCATION_REVOKED ? rev.reason_code : 0;
  e->this_update = rev.this_update;
  e->next_update = rev.next_update;
  e->must_staple = staple;
  e->send_from = send_from;
  e->send_until = send_until;
  e->refresh_at = refresh_at;

  GCU_MUTEX_LOCK(s->lock);
  at = find(s, e->key);
  if (at == s->count) {
    if (s->count == GTLS_STATUS_STORE_ENTRIES_MAX) {
      GCU_MUTEX_UNLOCK(s->lock);
      entry_free(s->allocator, e);
      return GTLS_ERR_LIMIT; /* the report says what it was; held stays 0 */
    }
    if (s->count == s->cap) {
      size_t cap = s->cap == 0 ? 8u : s->cap * 2u;
      GTLS_StatusEntry ** grown;

      if (cap > GTLS_STATUS_STORE_ENTRIES_MAX) {
        cap = GTLS_STATUS_STORE_ENTRIES_MAX;
      }
      grown = gcu_allocator_calloc(s->allocator, cap, sizeof *grown);
      if (grown == NULL) {
        GCU_MUTEX_UNLOCK(s->lock);
        entry_free(s->allocator, e);
        return GTLS_ERR_OOM;
      }
      if (s->entries != NULL) {
        memcpy(grown, s->entries, s->count * sizeof *grown);
        gcu_allocator_free(s->allocator, s->entries);
      }
      s->entries = grown;
      s->cap = cap;
    }
    s->count++;
  } else if (e->this_update < s->entries[at]->this_update) {
    /* Older than what is held: the newer one says more, so it stays. */
    GCU_MUTEX_UNLOCK(s->lock);
    entry_free(s->allocator, e);
    if (out != NULL) {
      out->older = 1;
    }
    return GTLS_ERR_MISMATCH;
  } else {
    old = s->entries[at];
    s->bytes -= old->len;
  }
  s->entries[at] = e;
  s->bytes += e->len;
  if (out != NULL) {
    report_of(e, now, s->missed, out);
  }
  GCU_MUTEX_UNLOCK(s->lock);
  /* A handshake still reading the old one keeps it until it releases it. */
  entry_put(s->allocator, old);
  return GTLS_OK;
}

GTLS_Result gtls_status_store_remove(GTLS_StatusStore * s, const void * cert, size_t cert_len) {
  unsigned char key[32];
  GTLS_StatusEntry * old = NULL;
  size_t at;

  if (s == NULL || cert == NULL || cert_len == 0) {
    return GTLS_ERR_INVALID;
  }
  if (!key_of(cert, cert_len, key)) {
    return GTLS_ERR_INTERNAL;
  }
  GCU_MUTEX_LOCK(s->lock);
  at = find(s, key);
  if (at != s->count) {
    old = s->entries[at];
    s->bytes -= old->len;
    s->entries[at] = s->entries[s->count - 1u];
    s->entries[s->count - 1u] = NULL;
    s->count--;
  }
  GCU_MUTEX_UNLOCK(s->lock);
  entry_put(s->allocator, old);
  return GTLS_OK;
}

GTLS_Result gtls_status_store_get_report(GTLS_StatusStore * s, const void * cert,
    size_t cert_len, int64_t now, GTLS_StatusSetReport * out) {
  unsigned char key[32];
  size_t at;

  if (s == NULL || cert == NULL || cert_len == 0 || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (!key_of(cert, cert_len, key)) {
    return GTLS_ERR_INTERNAL;
  }
  GCU_MUTEX_LOCK(s->lock);
  at = find(s, key);
  /* The entry is immutable and the table's reference holds it while locked. */
  report_of(at != s->count ? s->entries[at] : NULL, now, s->missed, out);
  GCU_MUTEX_UNLOCK(s->lock);
  return GTLS_OK;
}

GTLS_Result gtls_status_store_stats(GTLS_StatusStore * s, GTLS_StatusStoreStats * out) {
  if (s == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  GCU_MUTEX_LOCK(s->lock);
  out->entries = s->count;
  out->bytes = s->bytes;
  out->must_staple_missed = s->missed;
  GCU_MUTEX_UNLOCK(s->lock);
  return GTLS_OK;
}

GTLS_StatusEntry * gtls_status_acquire(GTLS_StatusStore * s, const unsigned char * cert,
    size_t cert_len) {
  unsigned char key[32];
  GTLS_StatusEntry * e = NULL;
  size_t at;

  if (s == NULL || !key_of(cert, cert_len, key)) {
    return NULL;
  }
  GCU_MUTEX_LOCK(s->lock);
  at = find(s, key);
  if (at != s->count) {
    e = s->entries[at];
    /* Taken under the lock, so the table's reference cannot be dropped
     * before this one is counted. */
    (void)gcu_atomic_size_fetch_add(&e->refs, 1u);
  }
  GCU_MUTEX_UNLOCK(s->lock);
  return e;
}

void gtls_status_release(GTLS_StatusStore * s, GTLS_StatusEntry * e) {
  if (s != NULL) {
    entry_put(s->allocator, e);
  }
}

void gtls_status_count_missed(GTLS_StatusStore * s) {
  if (s != NULL) {
    GCU_MUTEX_LOCK(s->lock);
    s->missed++;
    GCU_MUTEX_UNLOCK(s->lock);
  }
}
