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
 * @file raw_transcript.c
 *
 * The handshake messages as they were sent and received, for a TLS 1.2
 * CertificateVerify (RFC 5246 section 7.4.8). See ::GTLS_RawTranscript.
 */

#include <ghoti.io/tls/macros.h>

#include "msg_internal.h"

#include <string.h>

void gtls_raw_transcript_init(GTLS_RawTranscript * t) {
  memset(t, 0, sizeof *t);
}

GTLS_Result gtls_raw_transcript_start(GTLS_RawTranscript * t,
    const GTLS_Allocator * allocator, size_t max) {
  if (t == NULL || t->held) {
    return GTLS_ERR_INVALID;
  }
  gtls_buf_init(&t->buf, allocator, max);
  t->held = 1;
  return GTLS_OK;
}

GTLS_Result gtls_raw_transcript_append(GTLS_RawTranscript * t,
    const void * data, size_t len) {
  if (t == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (!t->held) {
    return GTLS_OK;
  }
  /* The buffer keeps its first failure, so a limit or an allocation that
   * failed is returned by every append after it, and what it holds stays
   * whole (a growth that fails leaves the old block in place). A growth
   * that succeeds wipes the block it leaves. */
  return gtls_buf_append(&t->buf, data, len);
}

void gtls_raw_transcript_end(GTLS_RawTranscript * t) {
  if (t == NULL) {
    return;
  }
  gtls_buf_free(&t->buf); /* wipes the whole block before freeing it */
  memset(t, 0, sizeof *t);
}
