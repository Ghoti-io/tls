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
 * @file stream.c
 *
 * The record layer over a stream, for both roles: records assembled from
 * bytes, their protection opened, their content routed to the handshake, to
 * the application or to the connection's own state; and the other way, the
 * handshake's queued messages, application data, alerts and KeyUpdate sealed
 * into records. RFC 8446 section 5, section 6 and section 4.6.3.
 *
 * Which keys protect what is decided here and nowhere else. The read keys
 * follow the state of the handshake (the epoch it is waiting for); the write
 * keys follow what has been sent: they change when the first record of a
 * later epoch is made, so a record is always sealed under the keys the peer
 * has been told about.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/record.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

/** The most dummy change_cipher_spec records one connection accepts. */
#define GTLS_CCS_MAX 2u
/** Alert levels (RFC 8446 section 6). */
#define GTLS_ALERT_WARNING 1u
#define GTLS_ALERT_FATAL 2u

static void wipe_buf(GTLS_Buf * b) {
  if (b->data != NULL) {
    (void)gsec_wipe(b->data, b->cap);
  }
}

void gtls_stream_free(GTLS_Conn * c) {
  if (c->rec_scratch != NULL) {
    (void)gsec_wipe(c->rec_scratch, GTLS_RECORD_CIPHERTEXT_MAX);
    gcu_allocator_free(c->allocator, c->rec_scratch);
    c->rec_scratch = NULL;
  }
  /* gtls_buf_free wipes each buffer it frees. */
  gtls_buf_free(&c->rbuf);
  gtls_buf_free(&c->wire);
  gtls_buf_free(&c->app_in);
  gtls_buf_free(&c->early_in);
  gtls_buf_free(&c->early_sent);
}

/* -------------------------------------------------------------------- keys */

static const unsigned char * traffic_secret(const GTLS_Conn * c, GTLS_Epoch epoch,
    int write) {
  const GTLS_Schedule * s = &c->sec.schedule;
  int client_secret = write == (c->role == GTLS_ROLE_CLIENT);

  if (epoch == GTLS_EPOCH_HANDSHAKE && s->stage >= 2) {
    return client_secret ? s->c_hs : s->s_hs;
  }
  if (epoch == GTLS_EPOCH_APPLICATION && s->stage >= 3) {
    return client_secret ? s->c_ap : s->s_ap;
  }
  /* Early records are the client's, so only its write keys and the server's
   * read keys exist. */
  if (epoch == GTLS_EPOCH_EARLY && s->has_e && client_secret) {
    return s->c_e;
  }
  return NULL;
}

/**
 * Derive and install one direction's keys for @p epoch, without failing the
 * connection: ::install_keys fails it, and the alert path, which is failing
 * it already, calls this. The epoch moves only when the keys were made.
 */
static GTLS_Result derive_keys(GTLS_Conn * c, GTLS_Epoch epoch, int write) {
  const unsigned char * secret = traffic_secret(c, epoch, write);
  size_t hlen = c->sec.schedule.hlen;
  /* A client has not yet heard which suite the server chose; the early
   * records are under the one of the session it resumes. */
  uint32_t suite = epoch == GTLS_EPOCH_EARLY && c->role == GTLS_ROLE_CLIENT
      ? (uint32_t)c->early_suite : (uint32_t)c->suite;
  GTLS_Result result;

  if (secret == NULL || hlen == 0) {
    return GTLS_ERR_INTERNAL;
  }
  if (write) {
    memcpy(c->sec.wr_secret, secret, hlen);
    result = gtls_record_keys_from_secret(&c->sec.wr, suite,
        c->sec.wr_secret,
        epoch == GTLS_EPOCH_APPLICATION ? c->limits.max_records_per_key : 0);
    if (result == GTLS_OK) {
      c->wr_epoch = epoch;
    }
  } else {
    memcpy(c->sec.rd_secret, secret, hlen);
    result = gtls_record_keys_from_secret(&c->sec.rd, suite,
        c->sec.rd_secret, 0);
    if (result == GTLS_OK) {
      c->rd_epoch = epoch;
    }
  }
  return result;
}

static GTLS_Result install_keys(GTLS_Conn * c, GTLS_Epoch epoch, int write) {
  GTLS_Result result = derive_keys(c, epoch, write);

  return result == GTLS_OK ? GTLS_OK : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
}

/** Replace a direction's traffic secret with its successor and derive its keys (section 7.2). */
static GTLS_Result rotate(GTLS_Conn * c, int write) {
  unsigned char * secret = write ? c->sec.wr_secret : c->sec.rd_secret;
  GTLS_RecordKeys * keys = write ? &c->sec.wr : &c->sec.rd;
  GTLS_Result result = gtls_record_next_secret((uint32_t)c->suite, secret, secret,
      c->scratch.next);

  if (result == GTLS_OK) {
    result = gtls_record_keys_from_secret(keys, (uint32_t)c->suite, secret,
        write ? c->limits.max_records_per_key : 0);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

GTLS_Result gtls_stream_client_next_write_secret(GTLS_Conn * c, unsigned char * out) {
  const unsigned char * now = c->wr_epoch == GTLS_EPOCH_APPLICATION ? c->sec.wr_secret
                                                                    : c->sec.schedule.c_ap;
  unsigned i;
  GTLS_Result result = GTLS_OK;

  if (c->sec.schedule.stage < 3 || c->sec.schedule.hlen == 0) {
    return GTLS_ERR_INTERNAL;
  }
  memcpy(out, now, c->sec.schedule.hlen);
  /* Each KeyUpdate queued is sealed ahead of what is queued after it, and
   * moves the key on as it goes (gtls_stream_flush). */
  for (i = 0; i < c->ku_queued && result == GTLS_OK; i++) {
    result = gtls_record_next_secret((uint32_t)c->suite, out, out, c->scratch.next);
  }
  return result;
}

/* ------------------------------------------------------------------ output */

static GTLS_Result record_failed(GTLS_Conn * c, GTLS_Result result) {
  /* The caps here are the library's own (the wire buffer's), not the peer's. */
  return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
}

static GTLS_Result put_plain(GTLS_Conn * c, unsigned type, unsigned version,
    const void * data, size_t n) {
  GTLS_Result result = gtls_record_plain(type, version, data, n, &c->wire);

  return result == GTLS_OK ? GTLS_OK : record_failed(c, result);
}

/** One record under the write keys, in the form of the version in use. */
static GTLS_Result seal(GTLS_Conn * c, unsigned type, const void * data, size_t n) {
  if (c->version == 0x0303u) {
    return gtls_record12_seal(&c->sec.wr, type, data, n, &c->wire);
  }
  return gtls_record_seal(&c->sec.wr, type, data, n, 0, &c->wire);
}

static GTLS_Result put_sealed(GTLS_Conn * c, unsigned type, const void * data,
    size_t n) {
  GTLS_Result result = seal(c, type, data, n);

  return result == GTLS_OK ? GTLS_OK : record_failed(c, result);
}

/** The dummy change_cipher_spec of RFC 8446 appendix D.4, once, without failing the connection. */
static GTLS_Result ccs_once(GTLS_Conn * c) {
  static const unsigned char one = 1;

  if (c->ccs_sent) {
    return GTLS_OK;
  }
  c->ccs_sent = 1; /* tried once: the server needs none, so one that failed is not retried */
  return gtls_record_plain(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, &one, 1, &c->wire);
}

/** ::ccs_once, failing the connection when the record cannot be written. */
static GTLS_Result put_ccs(GTLS_Conn * c) {
  GTLS_Result result = ccs_once(c);

  return result == GTLS_OK ? GTLS_OK : record_failed(c, result);
}

/**
 * Accepted early data ends with EndOfEarlyData under the early key (RFC 8446
 * section 4.5), and the server reads nothing else of the client's under that
 * key but application data: the queued message if it is queued, else the
 * message itself. Without failing the connection; 0 when it could not be
 * written.
 */
static int end_early_once(GTLS_Conn * c) {
  static const unsigned char eoed[4] = {GTLS_HS_END_OF_EARLY_DATA, 0, 0, 0};
  GTLS_Buf * q = &c->out[GTLS_EPOCH_EARLY];

  if (q->len == 0) {
    return seal(c, GTLS_CT_HANDSHAKE, eoed, sizeof eoed) == GTLS_OK;
  }
  while (q->len > 0) {
    size_t n = q->len < GTLS_RECORD_PLAIN_MAX ? q->len : GTLS_RECORD_PLAIN_MAX;

    if (seal(c, GTLS_CT_HANDSHAKE, q->data, n) != GTLS_OK) {
      return 0;
    }
    gtls_buf_consume(q, n);
  }
  return 1;
}

/**
 * RFC 8446 appendix A.1: a TLS 1.3 client's send key becomes the handshake
 * one when it receives the server's Finished, and that is the key the server
 * reads with until the client's Finished arrives. The flush installs it as it
 * sends the client's flight, so between the Finished and that flush (the rest
 * of the same read, a revocation check that waits, the caller's policy) an
 * alert would otherwise go out under a key the server does not read: in the
 * clear, or, with early data, under the early key, which after accepting it
 * the server reads application data and EndOfEarlyData under, and after
 * rejecting it skips. Whether it did would turn on how the server's records
 * were split into reads. So the alert path moves to the handshake key as the
 * flush would: after the dummy change_cipher_spec in compatibility mode
 * (appendix D.4, unless it went before the early data), and after
 * EndOfEarlyData when early data was accepted. Through the same helpers as
 * the flush, without failing the connection, which is failing already: if a
 * step cannot be made, the alert goes under the key in use.
 */
static void alert_key13(GTLS_Conn * c) {
  if (c->role != GTLS_ROLE_CLIENT || c->version != 0x0304u || !c->server_finished_read) {
    return;
  }
  if (c->wr_epoch == GTLS_EPOCH_EARLY) {
    if (c->early_status == GTLS_EARLY_ACCEPTED && !c->context->omit_end_of_early_data &&
        !end_early_once(c)) {
      return;
    }
  } else if (c->wr_epoch == GTLS_EPOCH_INITIAL) {
    if (c->context->middlebox_compat && ccs_once(c) != GTLS_OK) {
      return;
    }
  } else {
    return;
  }
  (void)derive_keys(c, GTLS_EPOCH_HANDSHAKE, 1);
}

GTLS_Result gtls_stream_send_alert(GTLS_Conn * c, unsigned level, unsigned description) {
  unsigned char a[2];

  a[0] = (unsigned char)level;
  a[1] = (unsigned char)description;
  alert_key13(c);
  if (c->wr_epoch == GTLS_EPOCH_INITIAL) {
    return gtls_record_plain(GTLS_CT_ALERT, 0x0303, a, 2, &c->wire);
  }
  return seal(c, GTLS_CT_ALERT, a, 2);
}

/**
 * TLS 1.2: the warnings no_renegotiation owed, as many as fit. One that does
 * not fit waits for the next flush. None is sent after close_notify, or
 * under the key's last record number, which is close_notify's: from there
 * they are dropped, and the close that follows says more than they would.
 *
 * None goes out before this end's own flight has: a server can be handed the
 * client's Finished and a renegotiating ClientHello in one feed, and its
 * ChangeCipherSpec and Finished are still queued then. The warning is owed
 * until the flush that sends them, and only ever sealed under this end's 1.2
 * application keys, never in the clear ahead of them.
 */
static GTLS_Result send_owed12(GTLS_Conn * c) {
  GTLS_Result result;

  if (c->version != 0x0303u || c->wr_epoch != GTLS_EPOCH_APPLICATION ||
      c->out[GTLS_EPOCH_INITIAL].len != 0 || c->out[GTLS_EPOCH_HANDSHAKE].len != 0) {
    return GTLS_OK; /* owed: the flush that sends this end's flight sends it after */
  }
  while (c->noreneg_owed > 0) {
    if (c->local_closed || c->sec.wr.seq + 1u >= c->sec.wr.limit) {
      c->noreneg_owed = 0;
      return GTLS_OK;
    }
    result = gtls_stream_send_alert(c, GTLS_ALERT_WARNING, GTLS_ALERT_NO_RENEGOTIATION);
    if (result == GTLS_ERR_LIMIT && c->wire.len != 0) {
      return GTLS_OK; /* the output is full: the next flush sends it */
    }
    if (result != GTLS_OK) {
      return record_failed(c, result);
    }
    c->noreneg_owed--;
  }
  return GTLS_OK;
}

GTLS_Result gtls_stream_refuse_renegotiation(GTLS_Conn * c) {
  c->noreneg_owed++;
  return send_owed12(c);
}

GTLS_Result gtls_stream_pin_early(GTLS_Conn * c) {
  if (c->wr_epoch == GTLS_EPOCH_EARLY) {
    return GTLS_OK;
  }
  return install_keys(c, GTLS_EPOCH_EARLY, 1);
}

GTLS_Result gtls_stream_flush(GTLS_Conn * c) {
  GTLS_Buf * q;
  GTLS_Result result;

  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  /* The first flight, in the clear. A ClientHello's record says 1.0, for
   * the servers and middleboxes that look (section 5.1); the rest say 1.2. */
  q = &c->out[GTLS_EPOCH_INITIAL];
  while (q->len > 0) {
    size_t n = q->len < GTLS_RECORD_PLAIN_MAX ? q->len : GTLS_RECORD_PLAIN_MAX;
    unsigned version = c->role == GTLS_ROLE_CLIENT && !c->hello_flushed ? 0x0301u : 0x0303u;

    /* A client in compatibility mode sends its dummy record immediately
     * before its second flight (appendix D.4), which after a
     * HelloRetryRequest is the second ClientHello. */
    if (c->role == GTLS_ROLE_CLIENT && c->state == GTLS_STATE_WAIT_SH2 &&
        c->context->middlebox_compat) {
      result = put_ccs(c);
      if (result != GTLS_OK) {
        return result;
      }
    }
    result = put_plain(c, GTLS_CT_HANDSHAKE, version, q->data, n);
    if (result != GTLS_OK) {
      return result;
    }
    c->hello_flushed = 1;
    gtls_buf_consume(q, n);
    /* A server answering a client that asked for compatibility mode (a
     * non-empty legacy_session_id) sends the dummy record after its first
     * message, whether that is ServerHello or HelloRetryRequest. */
    if (c->role == GTLS_ROLE_SERVER && c->session_id_len != 0) {
      result = put_ccs(c);
      if (result != GTLS_OK) {
        return result;
      }
    }
  }
  /* A client that offers early data puts the dummy record right after its
   * ClientHello, ahead of the early records (appendix D.4). */
  if (c->role == GTLS_ROLE_CLIENT && c->early_status != GTLS_EARLY_NONE &&
      c->context->middlebox_compat && c->hello_flushed) {
    result = put_ccs(c);
    if (result != GTLS_OK) {
      return result;
    }
  }
  /* EndOfEarlyData is the last record under the early key (section 4.5). */
  q = &c->out[GTLS_EPOCH_EARLY];
  while (q->len > 0) {
    size_t n = q->len < GTLS_RECORD_PLAIN_MAX ? q->len : GTLS_RECORD_PLAIN_MAX;

    if (c->wr_epoch != GTLS_EPOCH_EARLY) {
      /* The client installed them as it queued EndOfEarlyData, while the secret
       * they come from still existed (gtls_stream_pin_early). */
      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
    }
    result = put_sealed(c, GTLS_CT_HANDSHAKE, q->data, n);
    if (result != GTLS_OK) {
      return result;
    }
    gtls_buf_consume(q, n);
  }
  q = &c->out[GTLS_EPOCH_HANDSHAKE];
  if (q->len > 0 && c->wr_epoch < GTLS_EPOCH_HANDSHAKE && c->version == 0x0303u) {
    /* TLS 1.2: the Finished is queued here, and ChangeCipherSpec goes ahead
     * of it, after ClientKeyExchange. Its keys were installed with the
     * flight; from here every record this end sends is under them. */
    static const unsigned char one = 1;

    result = put_plain(c, GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, &one, 1);
    if (result != GTLS_OK) {
      return result;
    }
    c->ccs_sent = 1;
    c->wr_epoch = GTLS_EPOCH_APPLICATION;
  }
  if (q->len > 0 && c->wr_epoch < GTLS_EPOCH_HANDSHAKE) {
    if (c->role == GTLS_ROLE_CLIENT && c->context->middlebox_compat) {
      result = put_ccs(c);
      if (result != GTLS_OK) {
        return result;
      }
    }
    result = install_keys(c, GTLS_EPOCH_HANDSHAKE, 1);
    if (result != GTLS_OK) {
      return result;
    }
  }
  while (q->len > 0) {
    size_t n = q->len < GTLS_RECORD_PLAIN_MAX ? q->len : GTLS_RECORD_PLAIN_MAX;

    result = put_sealed(c, GTLS_CT_HANDSHAKE, q->data, n);
    if (result != GTLS_OK) {
      return result;
    }
    gtls_buf_consume(q, n);
  }
  /* Once its Finished has gone, an end speaks under its application key:
   * the client's right after its Finished, and the server's right after its
   * flight, before the client's Finished has come back. An alert, or
   * close_notify, from then on is sealed under that key, which is the one
   * the peer reads with. */
  if (q->len == 0 && c->out[GTLS_EPOCH_HANDSHAKE].len == 0 &&
      c->wr_epoch == GTLS_EPOCH_HANDSHAKE && c->sec.schedule.stage >= 3 &&
      (c->state == GTLS_STATE_CONNECTED || c->state == GTLS_STATE_S_WAIT_FIN ||
          c->state == GTLS_STATE_S_WAIT_EOED || c->state == GTLS_STATE_S_WAIT_CERT ||
          c->state == GTLS_STATE_S_WAIT_CV)) {
    result = install_keys(c, GTLS_EPOCH_APPLICATION, 1);
    if (result != GTLS_OK) {
      return result;
    }
  }
  /* What is queued at the application epoch is, a message at a time,
   * KeyUpdate (sealed under the key it is replacing, and the key then moves),
   * NewSessionTicket (sealed under the key in use), and post-handshake
   * authentication's CertificateRequest and answer. A message longer than a
   * record goes in as many records as it needs, one after another (section
   * 5.1), as the handshake's do: a request with many CA names, or an answer
   * with a long chain and its staples, passes 2^14 bytes. */
  q = &c->out[GTLS_EPOCH_APPLICATION];
  if (q->len > 0 && c->wr_epoch < GTLS_EPOCH_APPLICATION) {
    result = install_keys(c, GTLS_EPOCH_APPLICATION, 1);
    if (result != GTLS_OK) {
      return result;
    }
  }
  while (q->len >= 4u) {
    size_t mlen = 4u + (((size_t)q->data[1] << 16) | ((size_t)q->data[2] << 8) | q->data[3]);
    unsigned type = q->data[0];

    size_t off;

    if (mlen > q->len) {
      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
    }
    for (off = 0; off < mlen;) {
      size_t n = mlen - off < GTLS_RECORD_PLAIN_MAX ? mlen - off : GTLS_RECORD_PLAIN_MAX;

      result = put_sealed(c, GTLS_CT_HANDSHAKE, q->data + off, n);
      if (result != GTLS_OK) {
        return result;
      }
      off += n;
    }
    gtls_buf_consume(q, mlen);
    if (type == GTLS_HS_KEY_UPDATE) {
      if (c->ku_queued > 0) {
        c->ku_queued--;
      }
      /* A flush seals the whole queue or fails the connection, so the
       * queue running empty is where no answer waits any longer. */
      if (c->ku_queued == 0) {
        c->ku_answer_queued = 0;
      }
      result = rotate(c, 1);
      if (result != GTLS_OK) {
        return result;
      }
    }
  }
  if (c->version == 0x0303u && c->state == GTLS_STATE_CONNECTED) {
    return send_owed12(c);
  }
  return GTLS_OK;
}

/* ------------------------------------------------------------------- input */

static GTLS_Result on_ccs(GTLS_Conn * c, const unsigned char * body, size_t n) {
  int allowed;

  /* Before the first ClientHello, or after the peer's Finished, it is an
   * unexpected record; between them it is skipped (appendix D.4). */
  if (c->role == GTLS_ROLE_CLIENT) {
    allowed = c->state >= GTLS_STATE_WAIT_SH && c->state < GTLS_STATE_CONNECTED;
  } else {
    allowed = c->state == GTLS_STATE_S_WAIT_CH2 || c->state == GTLS_STATE_S_WAIT_FIN ||
        c->state == GTLS_STATE_S_WAIT_EOED || c->state == GTLS_STATE_S_WAIT_CERT ||
        c->state == GTLS_STATE_S_WAIT_CV;
  }
  if (!allowed || n != 1u || body[0] != 1u || ++c->ccs_seen > GTLS_CCS_MAX) {
    return gtls_conn_unexpected(c);
  }
  return GTLS_OK;
}

/**
 * TLS 1.2's ChangeCipherSpec, which is not a dummy: it switches the read side
 * to the keys the client's flight installed. Once, after that flight, and
 * nowhere else; one any earlier (CVE-2014-0224) or a second one is refused.
 */
static GTLS_Result on_ccs12(GTLS_Conn * c, const unsigned char * body, size_t n) {
  const int client = c->role == GTLS_ROLE_CLIENT;

  if (c->state != (client ? GTLS_STATE_WAIT_CCS12 : GTLS_STATE_S_WAIT_CCS12) ||
      c->in.len != 0 || n != 1u || body[0] != 1u) {
    return gtls_conn_unexpected(c);
  }
  c->ccs_seen++;
  c->rd_epoch = GTLS_EPOCH_HANDSHAKE;
  c->state = client ? GTLS_STATE_WAIT_FIN12 : GTLS_STATE_S_WAIT_FIN12;
  return GTLS_OK;
}

/**
 * 1 for an alert type TLS 1.2 lets a peer send as a warning and carry on
 * after: the certificate complaints and user_canceled (RFC 5246 section
 * 7.2.2) and unrecognized_name (RFC 6066 section 3). Every type those RFCs
 * call always fatal, every type they do not name, and no_renegotiation (this
 * library never asks to renegotiate, as client or server, so it can only be
 * an answer to nothing) are not.
 */
static int tls12_warning_ignorable(unsigned type) {
  switch (type) {
    case 42u: /* bad_certificate */
    case 43u: /* unsupported_certificate */
    case GTLS_ALERT_CERTIFICATE_REVOKED:
    case 45u: /* certificate_expired */
    case 46u: /* certificate_unknown */
    case GTLS_ALERT_USER_CANCELED:
    case GTLS_ALERT_UNRECOGNIZED_NAME:
      return 1;
    default:
      return 0;
  }
}

/** Ignore one warning alert; but only so many, or ignoring is a loop a peer can drive. */
static GTLS_Result ignore_warning(GTLS_Conn * c) {
  if (++c->warnings > c->limits.max_warning_alerts) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  return GTLS_OK;
}

/**
 * 1 when alert levels mean something: under TLS 1.2, at either end, and on a
 * client that offered 1.2 before the server has chosen (a server warns while
 * it reads the ClientHello, ahead of its ServerHello). A retry means 1.3. A
 * server has chosen before its peer has anything to warn about.
 */
static int tls12_alert_levels(const GTLS_Conn * c) {
  return c->version == 0x0303u ||
      (c->role == GTLS_ROLE_CLIENT && c->version == 0u && !c->retried &&
          (c->context->versions & GTLS_VERSION_TLS12) != 0);
}

static GTLS_Result on_alert(GTLS_Conn * c, const unsigned char * body, size_t n,
    int authenticated) {
  if (n == 0) {
    /* An empty alert record is unexpected_message (RFC 8446 section 5.4),
     * as an empty handshake record is; under TLS 1.2 neither may be sent
     * (RFC 5246 section 6.2.1), and the same answer serves. */
    return gtls_conn_unexpected(c);
  }
  if (n != 2u) {
    /* An alert is one record of two bytes, never split. */
    return gtls_conn_fail(c, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  }
  if (tls12_alert_levels(c) && body[0] == GTLS_ALERT_WARNING &&
      tls12_warning_ignorable(body[1])) {
    /* TLS 1.2 has alert levels that mean something, and a server may warn
     * and go on: an unrecognized_name at the warning level in the clear,
     * ahead of the ServerHello, is ordinary (RFC 6066 section 3). Ignored,
     * so it needs no authentication; and counted. */
    return ignore_warning(c);
  }
  if (!authenticated) {
    /* Nobody vouched for this record. It can end the handshake, which anyone
     * on the path can do by closing the connection, but it can neither be a
     * clean close (that would be a truncation nobody could tell from the
     * peer's own) nor be ignored. */
    c->peer_alert = body[1];
    return gtls_conn_fail(c, GTLS_ERR_ALERT, GTLS_ALERT_NONE);
  }
  if (body[1] == 0) {
    c->peer_closed = 1; /* close_notify */
    return GTLS_OK;
  }
  if (body[1] == GTLS_ALERT_USER_CANCELED && c->version != 0x0303u) {
    /* A warning that closure follows (section 6.1), ignored and counted.
     * TLS 1.2's warnings are above: a fatal user_canceled there is fatal. */
    return ignore_warning(c);
  }
  /* Every other alert is fatal, whatever its level says (section 6). Under
   * 1.2 that includes an always-fatal type sent as a warning, and a warning
   * no_renegotiation: this end never asks. */
  c->peer_alert = body[1];
  return gtls_conn_fail(c, GTLS_ERR_ALERT, GTLS_ALERT_NONE);
}

static GTLS_Result open_failed(GTLS_Conn * c, GTLS_Result result) {
  switch (result) {
    case GTLS_ERR_MISMATCH:
      return gtls_conn_fail(c, result, GTLS_ALERT_BAD_RECORD_MAC);
    case GTLS_ERR_LIMIT:
      return gtls_conn_fail(c, result, GTLS_ALERT_RECORD_OVERFLOW);
    case GTLS_ERR_PROTOCOL:
      return gtls_conn_fail(c, result, GTLS_ALERT_UNEXPECTED_MESSAGE);
    default:
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
}

/**
 * Discard one record of early data that was offered and not accepted. Only
 * the number of bytes is kept: they never reach the application, and the cap
 * is what keeps a peer from sending them for ever. The cap and the allowances
 * are in plaintext bytes, so a record costs the plaintext it can hold (its body
 * less the inner type and the tag, 17 bytes; an empty one costs one, as it does
 * when it is accepted), and the budget is the larger of the limit and the
 * context's own allowance: a client that stays within the allowance a server
 * would have given is not failed for having been refused.
 */
static GTLS_Result skip_early(GTLS_Conn * c, size_t body_len) {
  size_t cost = body_len > GTLS_RECORD_TAG + 1u ? body_len - (GTLS_RECORD_TAG + 1u) : 1u;
  size_t budget = c->limits.max_early_skip_bytes;

  if (c->context->max_early_data > budget) {
    budget = c->context->max_early_data;
  }
  if (c->in.len != 0) {
    /* A handshake message is in pieces: only its next piece may follow
     * (RFC 8446 section 5.1), and early data is not that. */
    return gtls_conn_unexpected(c);
  }
  if (cost > budget - c->early_skipped) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  c->early_skipped += cost;
  return GTLS_OK;
}

/**
 * A record that did not open under the early key while the server waits for
 * EndOfEarlyData: does it open under the handshake key? Then it is the
 * client's Finished (or what follows it) and the client left out the
 * EndOfEarlyData that must come first, which is unexpected_message and not a
 * bad MAC. The keys are a copy for this one look and are wiped.
 */
static int opens_under_handshake(GTLS_Conn * c, const unsigned char * header,
    const unsigned char * body, size_t blen) {
  size_t plain_len = 0;
  unsigned inner = 0;
  int opened = 0;

  if (c->sec.schedule.stage < 2) {
    return 0;
  }
  memcpy(c->scratch.secret, c->sec.schedule.c_hs, c->sec.schedule.hlen);
  if (gtls_record_keys_from_secret(&c->scratch.keys, (uint32_t)c->suite, c->scratch.secret, 0) == GTLS_OK) {
    /* The plaintext goes to the record buffer, which process_record wipes. */
    opened = gtls_record_open(&c->scratch.keys, header, body, blen, c->limits.max_record_padding,
        c->rec_scratch, &plain_len, &inner) == GTLS_OK;
  }
  (void)gsec_wipe(&c->scratch.keys, sizeof c->scratch.keys);
  (void)gsec_wipe(c->scratch.secret, sizeof c->scratch.secret);
  return opened;
}

/**
 * A record of application data under the early key, on a server that accepted
 * early data. Counted against the ticket's allowance (an empty record costs
 * one, so a flood of them ends too) and kept apart from ordinary data.
 */
static GTLS_Result on_early_data(GTLS_Conn * c, const unsigned char * pt, size_t n) {
  size_t cost = n != 0 ? n : 1u;
  GTLS_Result result;

  if (c->in.len != 0) {
    return gtls_conn_unexpected(c);
  }
  if (cost > c->early_max - c->early_used) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  c->early_used += (uint32_t)cost;
  result = gtls_buf_append(&c->early_in, pt, n);
  if (result != GTLS_OK) {
    /* The room was the allowance, which the check above kept. */
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

/** A record of application data, under the application keys. */
static GTLS_Result on_app_data(GTLS_Conn * c, const unsigned char * pt, size_t pt_len) {
  GTLS_Result result;

  /* Under TLS 1.3 nothing may come between the pieces of a handshake
   * message (RFC 8446 section 5.1); TLS 1.2 lets record types interleave
   * (RFC 5246 section 6.2.1). */
  if (c->state != GTLS_STATE_CONNECTED ||
      (c->in.len != 0 && c->version != 0x0303u)) {
    return gtls_conn_unexpected(c);
  }
  /* A client's answer to a post-handshake request comes whole, with nothing
   * between its messages (RFC 8446 section 4.6.2); before it begins, data is
   * what a server must be ready for. */
  if (gtls_conn_pha_answer_open(c)) {
    return gtls_conn_unexpected(c);
  }
  if (pt_len == 0) {
    /* Allowed, and worth nothing: a run of them is capped, and it does
     * not end a run of KeyUpdates, or empty records would launder a
     * KeyUpdate flood. */
    if (++c->empty_run > c->limits.max_empty_records) {
      return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
    }
    return GTLS_OK;
  }
  c->ku_run = 0; /* data between updates: they are not a flood */
  c->empty_run = 0;
  result = gtls_buf_append(&c->app_in, pt, pt_len);
  if (result != GTLS_OK) {
    /* The room was checked before the record was read. */
    result = gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return result;
}

static GTLS_Result ensure_rec_scratch(GTLS_Conn * c) {
  if (c->rec_scratch == NULL) {
    c->rec_scratch = gcu_allocator_calloc(c->allocator, 1, GTLS_RECORD_CIPHERTEXT_MAX);
    if (c->rec_scratch == NULL) {
      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
    }
  }
  return GTLS_OK;
}

/**
 * One whole record of a TLS 1.2 connection is in rbuf. Until the server's
 * ChangeCipherSpec the records are in the clear; after it every one is
 * protected, and the type in its header is the real one (RFC 5246 section
 * 6.2.3.3), which the open authenticates.
 */
static GTLS_Result process_record12(GTLS_Conn * c, int64_t now) {
  const unsigned char * header = c->rbuf.data;
  const unsigned char * body = header + GTLS_RECORD_HEADER;
  size_t blen = c->rbuf.len - GTLS_RECORD_HEADER;
  unsigned type = header[0];
  int keyed = c->rd_epoch != GTLS_EPOCH_INITIAL;
  const unsigned char * pt = body;
  size_t pt_len = blen;
  GTLS_Result result;

  if (type == GTLS_CT_CHANGE_CIPHER_SPEC) {
    /* Keys are read only after the one ChangeCipherSpec, which has moved the
     * state on, so on_ccs12 refuses a second one, protected or not. */
    return on_ccs12(c, body, blen);
  }
  if (keyed) {
    result = ensure_rec_scratch(c);
    if (result != GTLS_OK) {
      return result;
    }
    result = gtls_record12_open(&c->sec.rd, header, body, blen, c->rec_scratch, &pt_len);
    if (result != GTLS_OK) {
      return open_failed(c, result);
    }
    pt = c->rec_scratch;
  }
  switch (type) {
    case GTLS_CT_HANDSHAKE:
      if (pt_len == 0) {
        return gtls_conn_unexpected(c);
      }
      return gtls_conn_feed_stream(c, gtls_conn_expected_epoch(c->state), pt, pt_len, now);
    case GTLS_CT_ALERT:
      /* An alert may come between the pieces of a handshake message (RFC
       * 5246 section 6.2.1: record types may interleave). Before the
       * ChangeCipherSpec nothing is authenticated, alerts included. */
      return on_alert(c, pt, pt_len, keyed);
    case GTLS_CT_APPLICATION_DATA:
      return on_app_data(c, pt, pt_len);
    default:
      return gtls_conn_unexpected(c);
  }
}

/** One whole record is in rbuf. */
static GTLS_Result process_record_inner(GTLS_Conn * c, int64_t now) {
  const unsigned char * header = c->rbuf.data;
  const unsigned char * body = header + GTLS_RECORD_HEADER;
  size_t blen = c->rbuf.len - GTLS_RECORD_HEADER;
  unsigned type = header[0];
  GTLS_Epoch epoch = gtls_conn_expected_epoch(c->state);
  unsigned char * scratch;
  const unsigned char * pt;
  size_t pt_len;
  unsigned inner;
  GTLS_Result result;

  if (c->version == 0x0303u) {
    return process_record12(c, now);
  }
  if (c->in.len != 0 && (type == GTLS_CT_CHANGE_CIPHER_SPEC || type == GTLS_CT_ALERT)) {
    /* A handshake message is in pieces: only its next piece may follow
     * (RFC 8446 section 5.1). */
    return gtls_conn_unexpected(c);
  }
  if (type == GTLS_CT_CHANGE_CIPHER_SPEC) {
    return on_ccs(c, body, blen);
  }
  if (type == GTLS_CT_ALERT && epoch != GTLS_EPOCH_INITIAL) {
    /* A peer that fails before it has sent a protected record sends its
     * alert in the clear, and this end may already be reading under keys. An
     * alert nobody authenticated can only end the handshake, which anyone
     * on the path can do by closing it. */
    return on_alert(c, body, blen, 0);
  }
  if (c->early_skip && epoch == GTLS_EPOCH_INITIAL && type == GTLS_CT_APPLICATION_DATA) {
    /* After a HelloRetryRequest the client's early records arrive before
     * its second ClientHello, and no key exists to try them with. */
    return skip_early(c, blen);
  }
  if (epoch == GTLS_EPOCH_INITIAL) {
    pt = body;
    pt_len = blen;
    inner = type;
  } else {
    if (c->rd_epoch != epoch) {
      result = install_keys(c, epoch, 0);
      if (result != GTLS_OK) {
        return result;
      }
    }
    result = ensure_rec_scratch(c);
    if (result != GTLS_OK) {
      return result;
    }
    scratch = c->rec_scratch;
    result = gtls_record_open(&c->sec.rd, header, body, blen,
        c->limits.max_record_padding, scratch, &pt_len, &inner);
    if (result == GTLS_ERR_MISMATCH && c->early_skip && type == GTLS_CT_APPLICATION_DATA) {
      /* Early data, which was offered and not accepted, is encrypted under a
       * key this server never had: a record that does not open is skipped
       * (RFC 8446 section 4.2.10). The counter did not move. */
      return skip_early(c, blen);
    }
    if (result == GTLS_ERR_MISMATCH && c->state == GTLS_STATE_S_WAIT_EOED &&
        opens_under_handshake(c, header, body, blen)) {
      return gtls_conn_unexpected(c); /* the Finished, with no EndOfEarlyData before it */
    }
    if (result != GTLS_OK) {
      return open_failed(c, result);
    }
    c->early_skip = 0; /* a record that opens ends the early data */
    pt = scratch;
  }
  switch (inner) {
    case GTLS_CT_HANDSHAKE:
      if (pt_len == 0) {
        result = gtls_conn_unexpected(c);
      } else {
        result = gtls_conn_feed_stream(c, epoch, pt, pt_len, now);
      }
      break;
    case GTLS_CT_ALERT:
      if (c->in.len != 0) {
        result = gtls_conn_unexpected(c);
        break;
      }
      result = on_alert(c, pt, pt_len, epoch != GTLS_EPOCH_INITIAL);
      break;
    case GTLS_CT_APPLICATION_DATA:
      if (c->state == GTLS_STATE_S_WAIT_EOED) {
        result = on_early_data(c, pt, pt_len);
      } else {
        result = on_app_data(c, pt, pt_len);
      }
      break;
    default:
      result = gtls_conn_unexpected(c);
      break;
  }
  return result;
}

/** One whole record is in rbuf. */
static GTLS_Result process_record(GTLS_Conn * c, int64_t now) {
  GTLS_Result result = process_record_inner(c, now);

  /* The one place the plaintext of a record is wiped, on every path out. */
  if (c->rec_scratch != NULL) {
    (void)gsec_wipe(c->rec_scratch, GTLS_RECORD_CIPHERTEXT_MAX);
  }
  return result;
}

/** The header of a record is in rbuf: refuse what no record may be, early. */
static GTLS_Result check_header(GTLS_Conn * c) {
  const unsigned char * h = c->rbuf.data;
  unsigned type = h[0];
  size_t len = ((size_t)h[3] << 8) | h[4];
  GTLS_Epoch epoch = gtls_conn_expected_epoch(c->state);

  if (type != GTLS_CT_CHANGE_CIPHER_SPEC && type != GTLS_CT_ALERT &&
      type != GTLS_CT_HANDSHAKE && type != GTLS_CT_APPLICATION_DATA) {
    return gtls_conn_unexpected(c);
  }
  if (h[1] != 3u || (c->version == 0x0303u && h[2] != 3u)) {
    /* After a 1.2 ServerHello every record says 1.2 (RFC 5246 appendix E.1). */
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_PROTOCOL_VERSION);
  }
  if (c->version == 0x0303u) {
    /* The type in the header is the real one, under keys or not. */
    size_t cap = c->rd_epoch == GTLS_EPOCH_INITIAL ? GTLS_RECORD_PLAIN_MAX
                                                   : GTLS_RECORD_CIPHERTEXT_MAX;

    if (len > cap) {
      return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_RECORD_OVERFLOW);
    }
    if (type == GTLS_CT_CHANGE_CIPHER_SPEC && len != 1u) {
      return gtls_conn_unexpected(c); /* a protected one among them */
    }
    return GTLS_OK;
  }
  if (len > GTLS_RECORD_CIPHERTEXT_MAX ||
      (epoch == GTLS_EPOCH_INITIAL && len > GTLS_RECORD_PLAIN_MAX &&
          !(c->early_skip && type == GTLS_CT_APPLICATION_DATA))) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_RECORD_OVERFLOW);
  }
  if (type == GTLS_CT_CHANGE_CIPHER_SPEC && len != 1u) {
    return gtls_conn_unexpected(c);
  }
  /* Under keys, every record says it is application data: the real type is
   * inside (section 5.2). The plaintext exceptions are the dummy CCS and,
   * until the handshake is done, an alert of the right size. */
  if (epoch != GTLS_EPOCH_INITIAL && type != GTLS_CT_APPLICATION_DATA &&
      type != GTLS_CT_CHANGE_CIPHER_SPEC &&
      !(type == GTLS_CT_ALERT && c->state != GTLS_STATE_CONNECTED && len == 2u)) {
    return gtls_conn_unexpected(c);
  }
  return GTLS_OK;
}

static GTLS_Result stream_ready(GTLS_Conn * c) {
  if (c->mode == GTLS_MODE_MESSAGE || c->context->omit_end_of_early_data) {
    return GTLS_ERR_INVALID;
  }
  c->mode = GTLS_MODE_STREAM;
  return GTLS_OK;
}

/**
 * Take records from @p p (@p len bytes) into the state machine, as far as
 * the application buffer has room; *@p consumed says how far. A record that
 * suspends the handshake for revocation evidence has the rest held
 * (gtls_conn_hold), all of it consumed.
 */
static GTLS_Result stream_take(GTLS_Conn * c, const unsigned char * p, size_t len,
    int64_t unix_time, size_t * consumed) {
  size_t pos = 0;
  GTLS_Result result;

  *consumed = 0;
  while (pos < len) {
    size_t have;
    size_t want;
    size_t take;
    int crossing;

    if (c->peer_closed) {
      pos = len; /* anything after a closure alert is ignored (section 6.1) */
      break;
    }
    if (gtls_conn_suspended(c)) {
      /* Waiting for revocation evidence: the rest is held unread, and
       * processed in order once the handshake resumes. */
      result = gtls_conn_hold(c, GTLS_EPOCH_COUNT, p + pos, len - pos);
      *consumed = result == GTLS_OK ? len : pos;
      return result;
    }
    /* Room for what the next record could hold, or no more bytes taken. */
    if (c->app_in.len != 0 && c->app_in.len + GTLS_RECORD_PLAIN_MAX > c->app_in.max) {
      break;
    }
    have = c->rbuf.len;
    if (have < GTLS_RECORD_HEADER) {
      want = GTLS_RECORD_HEADER - have;
    } else {
      want = GTLS_RECORD_HEADER + (((size_t)c->rbuf.data[3] << 8) | c->rbuf.data[4]) - have;
    }
    take = len - pos < want ? len - pos : want;
    crossing = have < GTLS_RECORD_HEADER && have + take >= GTLS_RECORD_HEADER;
    result = gtls_buf_append(&c->rbuf, p + pos, take);
    if (result != GTLS_OK) {
      *consumed = pos;
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
    pos += take;
    if (crossing) {
      result = check_header(c);
      if (result != GTLS_OK) {
        *consumed = pos;
        return result;
      }
    }
    if (c->rbuf.len < GTLS_RECORD_HEADER ||
        c->rbuf.len < GTLS_RECORD_HEADER + (((size_t)c->rbuf.data[3] << 8) | c->rbuf.data[4])) {
      continue;
    }
    result = process_record(c, unix_time);
    c->rbuf.len = 0;
    if (result != GTLS_OK) {
      *consumed = pos;
      return result;
    }
  }
  *consumed = pos;
  return GTLS_OK;
}

GTLS_Result gtls_stream_replay_held(GTLS_Conn * c, int64_t now) {
  size_t used = 0;
  size_t max = c->app_in.max;
  GTLS_Result result;

  if (c->held_rec.len == 0) {
    return GTLS_OK;
  }
  /* All of it, now: what was held is already bounded (gtls_conn_hold), so
   * the application buffer takes it past its own bound, and stops taking
   * new bytes until the caller has read below that again. Nothing is left
   * for a later feed, or for the end of the stream, to find. */
  c->app_in.max = SIZE_MAX;
  result = stream_take(c, c->held_rec.data, c->held_rec.len, now, &used);
  c->app_in.max = max;
  if (c->state == GTLS_STATE_FAILED) {
    return result; /* the failure freed what was held */
  }
  if (result == GTLS_OK && used != c->held_rec.len) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  gtls_buf_free(&c->held_rec); /* wiped */
  c->held_charge = 0;
  c->held_mark = 0;
  return result;
}

GTLS_Result gtls_conn_stream_feed(GTLS_Conn * c, const void * data, size_t len,
    int64_t unix_time, size_t * consumed) {
  if (c == NULL || consumed == NULL || (data == NULL && len != 0)) {
    return GTLS_ERR_INVALID;
  }
  *consumed = 0;
  if (stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state == GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  return stream_take(c, data, len, unix_time, consumed);
}

GTLS_Result gtls_conn_stream_eof(GTLS_Conn * c) {
  if (c == NULL || stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->peer_closed) {
    return GTLS_OK;
  }
  /* No close_notify: the end may be the peer's, or someone's who cut the
   * stream. There is no one to send an alert to. */
  return gtls_conn_fail(c, GTLS_ERR_TRUNCATED, GTLS_ALERT_NONE);
}

GTLS_Result gtls_conn_stream_output(GTLS_Conn * c, const unsigned char ** data,
    size_t * len) {
  GTLS_Result result = GTLS_OK;

  if (c == NULL || data == NULL || len == NULL || stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state != GTLS_STATE_FAILED && c->state != GTLS_STATE_NEW) {
    /* A flush that cannot be done (an allocation refused while a record
     * is written, say) has failed the connection already, and is this
     * call's result: a caller told GTLS_OK with nothing to send would wait
     * for a peer that is waiting for it. */
    result = gtls_stream_flush(c);
  }
  *data = c->wire.data;
  *len = c->wire.len;
  return result;
}

GTLS_Result gtls_conn_stream_consume(GTLS_Conn * c, size_t n) {
  if (c == NULL || stream_ready(c) != GTLS_OK || n > c->wire.len) {
    return GTLS_ERR_INVALID;
  }
  gtls_buf_consume(&c->wire, n);
  return GTLS_OK;
}

/* ----------------------------------------------------------- application data */

/** Queue a KeyUpdate; it is sealed, and the write key moved, when the output is next flushed. */
static GTLS_Result queue_key_update(GTLS_Conn * c, unsigned request) {
  GTLS_Buf m;
  GTLS_Result result;

  gtls_buf_init(&m, c->allocator, 16u);
  result = gtls_msg_build_key_update(request, &m);
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, GTLS_EPOCH_APPLICATION, m.data, m.len);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->ku_queued++;
  if (request == 0u) {
    c->ku_answer_queued = 1;
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_on_key_update(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  unsigned request = 0;
  GTLS_Result result;

  result = gtls_msg_parse_key_update(msg + 4, msg_len - 4u, &request);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  c->key_updates++;
  if (++c->ku_run > c->limits.max_key_updates) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  result = rotate(c, 0);
  if (result != GTLS_OK) {
    return result;
  }
  /* A request is answered before the next application data, with a
   * KeyUpdate that asks for nothing back (section 4.6.3). One such already
   * waiting to go is the answer; one this end queued asking for an update
   * in return is not. */
  if (request == 1u && !c->ku_answer_queued && !c->local_closed) {
    return queue_key_update(c, 0);
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_key_update(GTLS_Conn * c, int request_peer) {
  GTLS_Result result;

  if (c == NULL || stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state != GTLS_STATE_CONNECTED || c->version == 0x0303u) {
    return GTLS_ERR_INVALID; /* TLS 1.2 has no KeyUpdate */
  }
  if (c->local_closed) {
    return GTLS_ERR_CLOSED;
  }
  /* Anything queued ahead of it goes first, under the key it was meant for. */
  result = gtls_stream_flush(c);
  if (result != GTLS_OK) {
    return result;
  }
  return queue_key_update(c, request_peer != 0 ? 1u : 0u);
}

/**
 * TLS 1.2 has no KeyUpdate: the last number a write key may use carries
 * close_notify, and the caller reconnects. ::GTLS_ERR_LIMIT once it has gone,
 * this end then closed; and also for a key with no number left at all, which
 * can say nothing more, close_notify included, and so is closed as it is.
 * When the output has no room for the close, @p full is set and ::GTLS_OK
 * returned: the next write, or ::gtls_conn_close, sends it.
 */
static GTLS_Result end_of_key12(GTLS_Conn * c, int * full) {
  GTLS_Result result;

  *full = 0;
  if (c->sec.wr.limit <= c->sec.wr.seq) {
    c->local_closed = 1;
    return GTLS_ERR_LIMIT;
  }
  result = gtls_stream_send_alert(c, GTLS_ALERT_WARNING, 0);
  if (result == GTLS_ERR_LIMIT && c->wire.len != 0) {
    *full = 1;
    return GTLS_OK;
  }
  if (result != GTLS_OK) {
    return record_failed(c, result);
  }
  c->local_closed = 1;
  return GTLS_ERR_LIMIT;
}

GTLS_Result gtls_conn_write(GTLS_Conn * c, const void * data, size_t len,
    size_t * written) {
  const unsigned char * p = data;
  GTLS_Result result;

  if (c == NULL || written == NULL || (data == NULL && len != 0)) {
    return GTLS_ERR_INVALID;
  }
  *written = 0;
  if (stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state != GTLS_STATE_CONNECTED) {
    return GTLS_ERR_INVALID;
  }
  if (c->local_closed) {
    return GTLS_ERR_CLOSED;
  }
  if (c->limits.max_records_per_key < 2u) {
    return GTLS_ERR_LIMIT; /* no room for a record and the KeyUpdate that follows */
  }
  /* A client's Finished (and a KeyUpdate waiting) go before any data. */
  result = gtls_stream_flush(c);
  if (result != GTLS_OK) {
    return result;
  }
  if (c->wr_epoch != GTLS_EPOCH_APPLICATION) {
    result = install_keys(c, GTLS_EPOCH_APPLICATION, 1);
    if (result != GTLS_OK) {
      return result;
    }
  }
  if (c->version == 0x0303u && len == 0 && c->sec.wr.seq + 1u >= c->sec.wr.limit) {
    /* A close the output had no room for goes on the next write, even one
     * of nothing. */
    int full = 0;

    result = end_of_key12(c, &full);
    return full ? GTLS_OK : result;
  }
  while (len > 0 && c->wire.len < c->limits.max_output_bytes) {
    size_t n = len < GTLS_RECORD_PLAIN_MAX ? len : GTLS_RECORD_PLAIN_MAX;

    if (c->version == 0x0303u && c->sec.wr.seq + 1u >= c->sec.wr.limit) {
      int full = 0;

      result = end_of_key12(c, &full);
      if (full) {
        break; /* the output is full: the close goes on the next write */
      }
      return result;
    }
    /* The last number this key may use is for its own replacement. */
    if (c->sec.wr.seq + 1u >= c->sec.wr.limit) {
      result = queue_key_update(c, 0);
      if (result == GTLS_OK) {
        result = gtls_stream_flush(c);
      }
      if (result != GTLS_OK) {
        return result;
      }
    }
    result = seal(c, GTLS_CT_APPLICATION_DATA, p, n);
    if (result == GTLS_ERR_LIMIT && c->wire.len != 0) {
      break; /* the output is full */
    }
    if (result != GTLS_OK) {
      return record_failed(c, result);
    }
    p += n;
    len -= n;
    *written += n;
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_read(GTLS_Conn * c, void * out, size_t cap, size_t * n) {
  size_t take;

  if (c == NULL || n == NULL || (out == NULL && cap != 0)) {
    return GTLS_ERR_INVALID;
  }
  *n = 0;
  if (stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->app_in.len == 0) {
    return c->peer_closed ? GTLS_ERR_CLOSED : GTLS_OK;
  }
  take = c->app_in.len < cap ? c->app_in.len : cap;
  memcpy(out, c->app_in.data, take);
  gtls_buf_consume(&c->app_in, take);
  *n = take;
  return GTLS_OK;
}

GTLS_Result gtls_conn_write_early(GTLS_Conn * c, const void * data, size_t len,
    size_t * written) {
  const unsigned char * p = data;
  GTLS_Result result;

  if (c == NULL || written == NULL || (data == NULL && len != 0)) {
    return GTLS_ERR_INVALID;
  }
  *written = 0;
  if (stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  /* Only a client that offered it, before the server has said anything: the
   * ClientHello has been built (WAIT_SH) and no answer has come. */
  if (c->role != GTLS_ROLE_CLIENT || c->early_status != GTLS_EARLY_PENDING ||
      c->state != GTLS_STATE_WAIT_SH) {
    return GTLS_ERR_INVALID;
  }
  if (len > c->early_max - c->early_used) {
    return GTLS_ERR_LIMIT;
  }
  if (len == 0) {
    return GTLS_OK;
  }
  /* The ClientHello goes first, and the dummy record after it. */
  result = gtls_stream_flush(c);
  if (result != GTLS_OK) {
    return result;
  }
  if (c->wr_epoch != GTLS_EPOCH_EARLY) {
    result = install_keys(c, GTLS_EPOCH_EARLY, 1);
    if (result != GTLS_OK) {
      return result;
    }
  }
  while (len > 0 && c->wire.len < c->limits.max_output_bytes) {
    size_t n = len < GTLS_RECORD_PLAIN_MAX ? len : GTLS_RECORD_PLAIN_MAX;

    result = gtls_record_seal(&c->sec.wr, GTLS_CT_APPLICATION_DATA, p, n, 0, &c->wire);
    if (result == GTLS_ERR_LIMIT && c->wire.len != 0) {
      break; /* the output is full */
    }
    if (result != GTLS_OK) {
      return record_failed(c, result);
    }
    /* Kept to hand back; the room is the allowance, which was checked. */
    result = gtls_buf_append(&c->early_sent, p, n);
    if (result != GTLS_OK) {
      return record_failed(c, result);
    }
    p += n;
    len -= n;
    *written += n;
    c->early_used += (uint32_t)n;
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_read_early(GTLS_Conn * c, void * out, size_t cap, size_t * n) {
  size_t take;

  if (c == NULL || n == NULL || (out == NULL && cap != 0)) {
    return GTLS_ERR_INVALID;
  }
  *n = 0;
  if (c->role != GTLS_ROLE_SERVER || stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  take = c->early_in.len < cap ? c->early_in.len : cap;
  if (take != 0) {
    size_t keep = c->early_in.len - take;

    memcpy(out, c->early_in.data, take);
    gtls_buf_consume(&c->early_in, take);
    /* What was handed over is not kept: after the move, its stale copy is the
     * `take` bytes that begin where the rest now ends. */
    (void)gsec_wipe(c->early_in.data + keep, take);
  }
  *n = take;
  return GTLS_OK;
}

size_t gtls_conn_early_pending(const GTLS_Conn * c) {
  /* A client keeps none, and a failure drops what was kept. */
  return c != NULL ? c->early_in.len : 0;
}

GTLS_Result gtls_conn_early_status(const GTLS_Conn * c, GTLS_EarlyStatus * status) {
  if (c == NULL || status == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  *status = c->early_status;
  return c->early_status == GTLS_EARLY_REJECTED ? GTLS_ERR_EARLY_REJECTED : GTLS_OK;
}

GTLS_Result gtls_conn_early_resend(GTLS_Conn * c, void * out, size_t cap, size_t * n) {
  size_t take;

  if (c == NULL || n == NULL || (out == NULL && cap != 0)) {
    return GTLS_ERR_INVALID;
  }
  *n = 0;
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->role != GTLS_ROLE_CLIENT || c->early_status != GTLS_EARLY_REJECTED) {
    return GTLS_ERR_INVALID;
  }
  take = c->early_sent.len < cap ? c->early_sent.len : cap;
  if (take != 0) {
    size_t keep = c->early_sent.len - take;

    memcpy(out, c->early_sent.data, take);
    gtls_buf_consume(&c->early_sent, take);
    (void)gsec_wipe(c->early_sent.data + keep, take); /* the stale copy the move left */
  }
  *n = take;
  return GTLS_OK;
}

GTLS_Result gtls_conn_close(GTLS_Conn * c) {
  GTLS_Result result;

  if (c == NULL || stream_ready(c) != GTLS_OK) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state == GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  if (c->local_closed) {
    return GTLS_OK;
  }
  if (gtls_conn_suspended(c)) {
    /* Nothing is sent while the handshake waits for revocation evidence:
     * the caller resumes it, or frees the connection. */
    return GTLS_ERR_INVALID;
  }
  if (c->wr_epoch == GTLS_EPOCH_EARLY && c->state != GTLS_STATE_CONNECTED) {
    /* The early key carries application data only (RFC 8446 section 2.3), and
     * the server reads nothing else under it: a close_notify sealed there is
     * not one. The handshake is not complete, so there is no key to say it
     * under either: this end is ended, locally, with what was not yet sent
     * dropped, and the caller is told. The peer sees the stream end. */
    size_t i;

    wipe_buf(&c->wire);
    c->wire.len = 0;
    for (i = 0; i < GTLS_EPOCH_COUNT; i++) {
      wipe_buf(&c->out[i]);
      c->out[i].len = 0;
    }
    c->local_closed = 1;
    return gtls_conn_fail(c, GTLS_ERR_CLOSED, GTLS_ALERT_NONE);
  }
  result = gtls_stream_flush(c);
  if (result != GTLS_OK) {
    return result;
  }
  if (c->version == 0x0303u && c->sec.wr.seq >= c->sec.wr.limit) {
    /* A TLS 1.2 key with no number left cannot carry close_notify either:
     * this end is closed as it is, and says so once. */
    c->local_closed = 1;
    return GTLS_ERR_LIMIT;
  }
  result = gtls_stream_send_alert(c, GTLS_ALERT_WARNING, 0);
  if (result != GTLS_OK) {
    return result; /* the close_notify did not fit: this end is not closed */
  }
  c->local_closed = 1;
  return GTLS_OK;
}

int gtls_conn_peer_closed(const GTLS_Conn * c) {
  return c != NULL && c->peer_closed;
}

unsigned gtls_conn_peer_alert(const GTLS_Conn * c) {
  return c == NULL ? 0u : c->peer_alert;
}
