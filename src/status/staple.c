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
 * @file staple.c
 *
 * Which of the status store's responses go with a chain this end sends, in
 * either role and either version, and the report ::gtls_conn_staple_report
 * gives of it.
 */

#include <ghoti.io/tls/macros.h>

#include "../client/client_internal.h"
#include "status_internal.h"

#include <ghoti.io/security/secret.h>

#include <string.h>

_Static_assert(GTLS_CERT_MAX <= GTLS_PEER_CHAIN_MAX, "a chain sent fits the report");
/* The reserve the choosers leave holds what follows the Certificate. */
_Static_assert(GCERT_SIG_MAX == 4627u, "gtls_flight_reserve knows the longest signature");
_Static_assert(GTLS_FLIGHT_RESERVE >= (4u + 4u + GTLS_SIG_CLASSICAL_MAX) + (4u + GTLS_HASH_MAX),
    "a CertificateVerify and a Finished fit the reserve");
_Static_assert(GTLS_FLIGHT_RESERVE >= (4u + 4u + GTLS_KX_MAX + 4u + GTLS_SIG_CLASSICAL_MAX) + 4u,
    "a ServerKeyExchange and a ServerHelloDone fit the reserve");

/** The most bytes of OCSPResponse one TLS 1.3 CertificateEntry carries (its extensions are at most 65535 bytes). */
#define ENTRY_STAPLE_MAX 65527u

void gtls_staples_choose(GTLS_Conn * c, const unsigned char * const * chain,
    const size_t * lens, size_t count, int must_staple, int leaf_only, size_t room,
    int64_t now, GTLS_StapleSet * out) {
  GTLS_StatusStore * store = c->context->status_store;
  GTLS_StapleReport * r = &out->report;
  size_t used = 0;
  size_t i;

  memset(out, 0, sizeof *out);
  if (count > GTLS_CERT_MAX) {
    count = GTLS_CERT_MAX; /* a chain is never longer; the builders refuse one */
  }
  out->count = count;
  r->count = count;
  r->asked = c->status_asked;
  r->must_staple = must_staple;
  for (i = 0; i < count; i++) {
    GTLS_StapleEntry * entry = &r->entry[i];
    GTLS_StatusEntry * e;
    GTLS_StapleOutcome outcome;
    size_t cost;

    if (store == NULL) {
      entry->outcome = GTLS_STAPLE_WITHHELD_NO_STORE;
      continue;
    }
    e = gtls_status_acquire(store, chain[i], lens[i]);
    if (e == NULL) {
      entry->outcome = GTLS_STAPLE_NONE_HELD;
      continue;
    }
    entry->status = e->status;
    entry->this_update = e->this_update;
    entry->send_from = e->send_from;
    entry->send_until = e->send_until;
    entry->refresh_at = e->refresh_at;
    outcome = gtls_status_freshness(e, now);
    cost = e->len + 8u;
    if (!c->status_asked) {
      outcome = GTLS_STAPLE_WITHHELD_NOT_ASKED;
    } else if (leaf_only && i != 0) {
      outcome = GTLS_STAPLE_WITHHELD_VERSION;
    } else if (outcome == GTLS_STAPLE_SENT &&
        ((!leaf_only && e->len > ENTRY_STAPLE_MAX) || used > room || cost > room - used)) {
      outcome = GTLS_STAPLE_WITHHELD_LIMIT;
    }
    entry->outcome = outcome;
    if (outcome != GTLS_STAPLE_SENT) {
      gtls_status_release(store, e);
      continue;
    }
    used += cost;
    out->held[i] = e;
    out->der[i] = e->der;
    out->len[i] = e->len;
    out->sent++;
  }
  if (must_staple && c->status_asked && (count == 0 || out->der[0] == NULL)) {
    /* RFC 7633 section 4.3.2: the handshake goes on, and the operator is
     * told, once the flight has gone (gtls_staples_commit). */
    r->must_staple_missed = 1;
  }
}

void gtls_staples_commit(GTLS_Conn * c, const GTLS_StapleReport * report) {
  c->staple_report = *report;
  if (report->must_staple_missed) {
    gtls_status_count_missed(c->context->status_store);
  }
}

void gtls_staples_release(GTLS_Conn * c, GTLS_StapleSet * set) {
  size_t i;

  for (i = 0; i < set->count && i < GTLS_CERT_MAX; i++) {
    if (set->held[i] != NULL) {
      gtls_status_release(c->context->status_store, set->held[i]);
    }
  }
  (void)gsec_wipe(set, sizeof *set);
}

GTLS_Result gtls_conn_staple_report(const GTLS_Conn * c, GTLS_StapleReport * out) {
  if (c == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  *out = c->staple_report;
  return GTLS_OK;
}
