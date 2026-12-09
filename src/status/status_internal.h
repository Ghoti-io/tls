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
 * @file status_internal.h
 *
 * The status store as a handshake reads it: an entry is taken with a
 * reference, read, and released, and a concurrent replacement or removal
 * frees it only once the last reference is gone.
 */

#ifndef GHOTI_IO_GTLS_STATUS_INTERNAL_H
#define GHOTI_IO_GTLS_STATUS_INTERNAL_H

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/status.h>

#include <ghoti.io/cutil/atomic.h>

#include <stddef.h>
#include <stdint.h>

/** One certificate's response, immutable once published; freed by its last reference. */
typedef struct GTLS_StatusEntry {
  GCU_Atomic_Size refs;           /* the table's one, and one per reader */
  unsigned char key[32];          /* SHA-256 of the certificate's DER */
  unsigned char * der;            /* the OCSPResponse */
  size_t len;
  GCERT_RevocationStatus status;  /* GOOD or REVOKED */
  int64_t revoked_at;
  int reason_code;
  int64_t this_update;
  int64_t next_update;
  int64_t send_from;
  int64_t send_until;
  int64_t refresh_at;
  int must_staple;
} GTLS_StatusEntry;

/**
 * The entry held for the certificate @p cert (DER), with a reference the
 * caller releases with ::gtls_status_release; NULL when none is held, or
 * when the hash fails.
 */
GTLS_StatusEntry * gtls_status_acquire(GTLS_StatusStore * store, const unsigned char * cert,
    size_t cert_len);

/** Drop a reference ::gtls_status_acquire gave; the last one wipes and frees the entry. */
void gtls_status_release(GTLS_StatusStore * store, GTLS_StatusEntry * entry);

/** Count one handshake that presented a must-staple leaf without a fresh staple. */
void gtls_status_count_missed(GTLS_StatusStore * store);

/**
 * Whether @p e is sent at @p now: ::GTLS_STAPLE_SENT when fresh, else the
 * withheld outcome that says why.
 */
GTLS_StapleOutcome gtls_status_freshness(const GTLS_StatusEntry * e, int64_t now);

#endif /* GHOTI_IO_GTLS_STATUS_INTERNAL_H */
