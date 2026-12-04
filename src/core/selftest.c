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
 * @file selftest.c
 *
 * Power-on known answers: two TLS 1.3 secrets from RFC 8448 section 3, and a
 * TLS 1.2 extended master secret and key block prefix from NIST ACVP's
 * RFC 7627 set.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/schedule.h>
#include <ghoti.io/tls/selftest.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>

#include "../schedule/schedule_internal.h"
#include "core_internal.h"
#include "selftest_kat.h"
#include "selftest_kat12.h"

/* The TLS 1.2 PRF in its two uses: the extended master secret over the
 * session hash, then the key block from it, each compared with NIST's. */
static GTLS_Result selftest_tls12(void) {
  unsigned char master[GTLS_TLS12_MASTER_LEN];
  unsigned char block[sizeof gtls_kat12_key_block];
  GTLS_Result result;

  result = gtls_tls12_master_secret(GTLS_HASH_SHA256, gtls_kat12_pms,
      sizeof gtls_kat12_pms, gtls_kat12_session_hash, master);
  if (result == GTLS_OK &&
      gtls_from_gsec(gsec_equal(master, gtls_kat12_master_secret,
          sizeof gtls_kat12_master_secret)) != GTLS_OK) {
    result = GTLS_ERR_INTERNAL;
  }
  if (result == GTLS_OK) {
    result = gtls_tls12_key_block(GTLS_HASH_SHA256, master,
        gtls_kat12_client_random, gtls_kat12_server_random, block,
        sizeof block);
  }
  if (result == GTLS_OK &&
      gtls_from_gsec(gsec_equal(block, gtls_kat12_key_block,
          sizeof gtls_kat12_key_block)) != GTLS_OK) {
    result = GTLS_ERR_INTERNAL;
  }
  (void)gsec_wipe(master, sizeof master);
  (void)gsec_wipe(block, sizeof block);
  return result;
}

GTLS_Result gtls_selftest(void) {
  GTLS_Schedule schedule;
  unsigned char empty[GSEC_SHA256_DIGEST_LEN];
  unsigned char derived[GSEC_SHA256_DIGEST_LEN];
  GTLS_Result result;

  /* The Early Secret of a handshake with no PSK, then the "derived" secret
   * that feeds the Handshake Secret: HKDF-Extract, the label encoding of
   * HKDF-Expand-Label, SHA-256 and HMAC, in one chain. */
  result = gtls_schedule_early(&schedule, GTLS_HASH_SHA256);
  if (result != GTLS_OK) {
    return result;
  }
  if (gtls_from_gsec(gsec_equal(schedule.early, gtls_kat_early_secret,
          sizeof gtls_kat_early_secret)) != GTLS_OK) {
    gtls_schedule_wipe(&schedule);
    return GTLS_ERR_INTERNAL;
  }
  result = gtls_from_gsec(gsec_sha256(NULL, 0, empty));
  if (result == GTLS_OK) {
    result = gtls_derive_secret(GTLS_HASH_SHA256, schedule.early,
        schedule.hlen, "derived", empty, derived);
  }
  gtls_schedule_wipe(&schedule);
  if (result == GTLS_OK &&
      gtls_from_gsec(gsec_equal(derived, gtls_kat_derived_secret,
          sizeof gtls_kat_derived_secret)) != GTLS_OK) {
    result = GTLS_ERR_INTERNAL;
  }
  (void)gsec_wipe(derived, sizeof derived);
  if (result == GTLS_OK) {
    result = selftest_tls12();
  }
  return result;
}
