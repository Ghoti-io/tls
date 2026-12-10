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
 * @file core.c
 *
 * Result strings, default limits, and the limits a zero field resolves to.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/core.h>

#include "core_internal.h"

#include <string.h>

const char * gtls_result_string(GTLS_Result result) {
  switch (result) {
    case GTLS_OK:
      return "No error";
    case GTLS_ERR_IO:
      return "Input/output error";
    case GTLS_ERR_FORMAT:
      return "Format not recognised";
    case GTLS_ERR_UNSUPPORTED:
      return "Unsupported feature";
    case GTLS_ERR_LIMIT:
      return "Limit exceeded";
    case GTLS_ERR_CORRUPT:
      return "Corrupt input";
    case GTLS_ERR_OOM:
      return "Out of memory";
    case GTLS_ERR_INVALID:
      return "Invalid argument";
    case GTLS_ERR_INTERNAL:
      return "Internal error";
    case GTLS_ERR_MISMATCH:
      return "Verification failed";
    case GTLS_ERR_PROTOCOL:
      return "Protocol violation by the peer";
    case GTLS_ERR_DOWNGRADE:
      return "Downgrade sentinel in ServerHello.random";
    case GTLS_ERR_FINISHED:
      return "Finished did not verify";
    case GTLS_ERR_SIGNATURE:
      return "Handshake signature did not verify";
    case GTLS_ERR_CERT_HOST:
      return "Certificate does not name the host";
    case GTLS_ERR_CERT_EXPIRED:
      return "Certificate has expired";
    case GTLS_ERR_CERT_NOT_YET_VALID:
      return "Certificate is not yet valid";
    case GTLS_ERR_CERT_ISSUER:
      return "No path to a trust anchor";
    case GTLS_ERR_CERT_PURPOSE:
      return "Certificate may not be used for server authentication";
    case GTLS_ERR_CERT_INVALID:
      return "Certificate chain refused";
    case GTLS_ERR_FAILED:
      return "Connection has failed";
    case GTLS_ERR_TRUNCATED:
      return "Stream ended without close_notify";
    case GTLS_ERR_CLOSED:
      return "Stream closed";
    case GTLS_ERR_ALERT:
      return "Peer sent a fatal alert";
    case GTLS_ERR_NO_COMMON:
      return "No suite, group or signature scheme in common";
    case GTLS_ERR_ALPN:
      return "No application protocol in common";
    case GTLS_ERR_EARLY_REJECTED:
      return "Early data was not accepted";
    case GTLS_ERR_CERT_REQUIRED:
      return "A required client certificate was not sent";
    case GTLS_ERR_POLICY:
      return "The peer's certificate was refused by the caller's policy";
    case GTLS_ERR_CERT_REVOKED:
      return "A certificate on the peer's path is revoked";
    case GTLS_ERR_CERT_STATUS:
      return "A stapled certificate status was unsatisfactory or missing";
    case GTLS_ERR_CERT_UNCHECKED:
      return "A certificate's revocation status could not be checked";
    case GTLS_ERR_SERVER_NAME:
      return "The client's server name was refused";
    case GTLS_RESULT_COUNT:
      break;
  }
  return "Unknown error";
}

void gtls_limits_default(GTLS_Limits * limits) {
  if (!limits) {
    return;
  }
  memset(limits, 0, sizeof *limits);
  limits->max_handshake_message = GTLS_HANDSHAKE_MESSAGE_DEFAULT;
  limits->max_handshake_total = 1024u * 1024u;
  limits->max_certificates = 10u;
  limits->max_certificate_bytes = 16384u;
  limits->max_extensions = 32u;
  limits->max_signature_bytes = 1024u;
  limits->max_ticket_bytes = 16384u;
  limits->max_cookie_bytes = 1024u;
  limits->max_tickets = 16u;
  limits->max_output_bytes = 65536u;
  limits->max_client_hello = 16384u;
  limits->max_records_per_key = 1u << 24;
  limits->max_record_padding = 16384u;
  limits->max_app_buffer = 65536u;
  limits->max_key_updates = 65536u;
  limits->max_early_skip_bytes = 16384u + 256u + 5u;
  limits->max_early_data_bytes = 16384u;
  limits->max_empty_records = 32u;
  limits->max_warning_alerts = 4u;
  limits->max_renegotiations = 4u;
  limits->max_ca_names = 1024u;
  limits->max_ca_name_bytes = 4096u;
  limits->max_oid_filters = 32u;
  limits->max_post_handshake_auth = 16u;
  limits->max_status_response_bytes = 16384u;
  /* max_status_responses stays 0: resolved, it is max_certificates as the
   * caller sets it, so raising the one from the defaults raises the other. */
  limits->max_revocation_checks = 64u;
  limits->max_revocation_answer_bytes = 64u * 1024u * 1024u;
}

void gtls_limits_resolve(const GTLS_Limits * in, GTLS_Limits * out) {
  GTLS_Limits defaults;

  gtls_limits_default(&defaults);
  *out = in != NULL ? *in : defaults;
#define GTLS_RESOLVE(field) \
  if (out->field == 0) { \
    out->field = defaults.field; \
  }
/* The fields where a cap of zero means something: GTLS_LIMIT_ZERO is the zero. */
#define GTLS_RESOLVE_ZERO(field) \
  if (out->field == 0) { \
    out->field = defaults.field; \
  } else if (out->field == GTLS_LIMIT_ZERO) { \
    out->field = 0; \
  }
  GTLS_RESOLVE(max_handshake_message)
  GTLS_RESOLVE(max_handshake_total)
  GTLS_RESOLVE(max_certificates)
  GTLS_RESOLVE(max_certificate_bytes)
  GTLS_RESOLVE(max_extensions)
  GTLS_RESOLVE(max_signature_bytes)
  GTLS_RESOLVE_ZERO(max_ticket_bytes)
  GTLS_RESOLVE_ZERO(max_cookie_bytes)
  GTLS_RESOLVE(max_tickets)
  GTLS_RESOLVE(max_output_bytes)
  GTLS_RESOLVE(max_client_hello)
  GTLS_RESOLVE(max_records_per_key)
  GTLS_RESOLVE_ZERO(max_record_padding)
  GTLS_RESOLVE(max_app_buffer)
  GTLS_RESOLVE_ZERO(max_key_updates)
  GTLS_RESOLVE_ZERO(max_early_skip_bytes)
  GTLS_RESOLVE_ZERO(max_early_data_bytes)
  GTLS_RESOLVE_ZERO(max_empty_records)
  GTLS_RESOLVE_ZERO(max_warning_alerts)
  GTLS_RESOLVE_ZERO(max_renegotiations)
  GTLS_RESOLVE(max_ca_names)
  GTLS_RESOLVE(max_ca_name_bytes)
  GTLS_RESOLVE(max_oid_filters)
  GTLS_RESOLVE(max_post_handshake_auth)
  GTLS_RESOLVE(max_status_response_bytes)
  GTLS_RESOLVE(max_revocation_checks)
  GTLS_RESOLVE(max_revocation_answer_bytes)
  /* Not the default's number but the resolved max_certificates: a caller who
   * raises the one raises the other with it. */
  if (out->max_status_responses == 0) {
    out->max_status_responses = out->max_certificates;
  }
#undef GTLS_RESOLVE
#undef GTLS_RESOLVE_ZERO
}
