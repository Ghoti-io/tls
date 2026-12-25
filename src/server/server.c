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
 * @file server.c
 *
 * The server's side of the TLS 1.3 handshake: the ClientHello is read and
 * judged, an identity, a suite, a group, a signature scheme and an ALPN
 * protocol are chosen, and the whole flight (ServerHello through Finished)
 * is built, signed and queued. RFC 8446 sections 4 and 7 and appendix A.2.
 *
 * Every failure goes through gtls_conn_fail(), as the client's do, so none
 * leaves a secret behind. A server whose context asks for client
 * certificates adds the context's CertificateRequest to its flight (the
 * checks of the answer are in clientauth.c, as is the request a TLS 1.3
 * server may make after the handshake). A server without TLS 1.2 refuses
 * anything that does not offer TLS 1.3 with the alert that says so.
 *
 * Tickets (RFC 8446 sections 4.2.9 to 4.2.11 and 4.6.1). After the client's
 * Finished the server sends NewSessionTicket messages sealed under the
 * caller's keyring and keeps nothing. A ClientHello's pre_shared_key is
 * opened: a ticket that is not ours, is expired, is for another name, suite or
 * ALPN protocol, or whose age is off, is passed over and the handshake is
 * the full one it would have been without the offer; one that is good has
 * its binder checked, and a binder that is wrong is fatal. A good offer gives
 * the abbreviated handshake: ServerHello with the selected identity,
 * EncryptedExtensions, Finished.
 *
 * Early data (RFC 8446 sections 2.3 and 4.2.10). An early_data offer is
 * accepted only when every check that can be made here holds and the caller's
 * replay callback says yes (accept_early); anything else is a rejection, and
 * the client's early records are skipped. On acceptance the early records are
 * opened under client_early_traffic_secret, kept apart from ordinary data, and
 * the handshake waits for EndOfEarlyData before the client's Finished.
 */

#include <ghoti.io/tls/macros.h>

#include <ghoti.io/tls/conn.h>

#include "../core/core_internal.h"
#include "../client/client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

/* ----------------------------------------------------------------- creation */

GTLS_Result gtls_conn_new_server(const GTLS_Context * context, GTLS_Conn ** out) {
  if (context == NULL || out == NULL || context->role != GTLS_ROLE_SERVER) {
    return GTLS_ERR_INVALID;
  }
  return gtls_conn_alloc(context, out);
}

GTLS_Result gtls_server_start(GTLS_Conn * c) {
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->state != GTLS_STATE_NEW) {
    return GTLS_ERR_INVALID;
  }
  c->state = GTLS_STATE_S_WAIT_CH;
  return GTLS_OK;
}

void gtls_conn_set_server_hooks(GTLS_Conn * c, GTLS_SignFn sign_fn,
    void * sign_user, const unsigned char * const * chain,
    const size_t * chain_len, size_t chain_count, unsigned scheme,
    const unsigned char * ee_prefix, size_t ee_prefix_len) {
  c->sign_fn = sign_fn;
  c->sign_user = sign_user;
  c->seam_chain = chain;
  c->seam_chain_len = chain_len;
  c->seam_chain_count = chain_count;
  c->seam_scheme = scheme;
  c->seam_ee_prefix = ee_prefix;
  c->seam_ee_prefix_len = ee_prefix_len;
}

/* ------------------------------------------------------------ what was chosen */

static unsigned char lower(unsigned char ch) {
  return ch >= 'A' && ch <= 'Z' ? (unsigned char)(ch + ('a' - 'A')) : ch;
}

/** Equal, ignoring ASCII case. Names are public, so this may branch. */
static int names_equal(const unsigned char * a, const unsigned char * b, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    if (lower(a[i]) != lower(b[i])) {
      return 0;
    }
  }
  return 1;
}

/**
 * Does the identity's name @p pat serve @p host. A leading "*." stands for
 * exactly one label, as in a certificate (RFC 9525 section 6.3).
 */
static int name_serves(const unsigned char * pat, size_t plen,
    const unsigned char * host, size_t hlen) {
  size_t i;

  if (plen > 2u && pat[0] == '*' && pat[1] == '.') {
    for (i = 0; i < hlen && host[i] != '.'; i++) {
    }
    if (i == 0 || i >= hlen) {
      return 0;
    }
    return plen - 1u == hlen - i && names_equal(pat + 1, host + i, plen - 1u);
  }
  return plen == hlen && names_equal(pat, host, plen);
}

static int has_u16(const uint16_t * list, size_t n, unsigned v) {
  size_t i;

  for (i = 0; i < n; i++) {
    if (list[i] == v) {
      return 1;
    }
  }
  return 0;
}

/** What a ClientHello offers, read once. Views into the message. */
typedef struct Offer {
  GTLS_ClientHello ch;
  uint16_t groups[GTLS_CH_LIST_MAX];
  size_t group_count;
  uint16_t sigs[GTLS_CH_LIST_MAX];
  size_t sig_count;
  GTLS_ClientShare shares[GTLS_CH_SHARES_MAX];
  size_t share_count;
  GTLS_Name alpn[GTLS_CH_NAMES_MAX];
  size_t alpn_count;
  int has_alpn;
  GTLS_Name host;   /* the host_name, as take_host leaves it; empty: none */
  int sni_unusable; /* server_name was sent, and named no host take_host keeps */
  int early_data;   /* early_data was offered */
  int pha;          /* post_handshake_auth was offered (section 4.2.6) */
  int psk;          /* pre_shared_key was offered */
  int psk_dhe;      /* ... with psk_dhe_ke among the modes */
  GTLS_PskOffer psk_offer;
  size_t psk_trunc; /* bytes of the message before the binders list */
  uint16_t sigs_cert[GTLS_CH_LIST_MAX]; /* signature_algorithms_cert, read when it can decide something */
  size_t sig_cert_count;
  int has_sigs_cert;
  unsigned version; /* 0x0304 or 0x0303: what the hello settles on */
  GTLS_ClientHello12 t12; /* TLS 1.2: what the hello says to a 1.2 server */
} Offer;

static GTLS_Result missing(GTLS_Conn * c) {
  return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION);
}

/**
 * The version a ClientHello settles on (RFC 8446 section 4.2.1 and appendix
 * D.2). With supported_versions, that list alone counts: 1.3 when it is
 * offered and enabled, else 1.2 when it is offered and enabled. Without it,
 * the client is a 1.2 one (or older), and legacy_version says which. Anything
 * else is protocol_version, which covers a client below 1.2 (RFC 8996). A
 * second ClientHello, which answers a HelloRetryRequest, cannot settle on 1.2
 * (RFC 8446 section 4.1.4): the retry was 1.3's.
 */
static GTLS_Result settle_version(GTLS_Conn * c, const GTLS_ClientHello * ch,
    unsigned * version) {
  const unsigned enabled = c->context->versions;
  const GTLS_Ext * e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SUPPORTED_VERSIONS);
  int tls13 = 0;
  int tls12 = 0;
  GTLS_Result result;

  if (e != NULL) {
    result = gtls_msg_parse_ch_versions(e, &tls13, &tls12);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
  } else {
    tls12 = ch->legacy_version >= 0x0303u;
  }
  if (tls13 && (enabled & GTLS_VERSION_TLS13) != 0) {
    *version = 0x0304u;
  } else if (tls12 && (enabled & GTLS_VERSION_TLS12) != 0) {
    *version = 0x0303u;
  } else {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_PROTOCOL_VERSION);
  }
  if (*version == 0x0303u && c->state == GTLS_STATE_S_WAIT_CH2) {
    return gtls_conn_illegal(c);
  }
  return GTLS_OK;
}

static int name_rank(const GTLS_ServerIdentity * id, const unsigned char * host, size_t hlen);

/**
 * The server's two settings for the client's server_name, once the hello has
 * been read whole, a second hello compared with the first (check_retry), and
 * the name kept for gtls_conn_server_name, and before anything is chosen (a
 * ticket included). Without a name: refused under require_server_name, with
 * missing_extension under TLS 1.3 (RFC 8446 section 9.2) and
 * handshake_failure under TLS 1.2, which answers every other missing
 * required extension that way (read_offer12); a server_name extension that
 * names no host is there and of no use, so illegal_parameter in either
 * version. With a name: refused under strict_server_name when no identity's
 * names serve it, with a fatal unrecognized_name (RFC 9325 section 3.7).
 * Under strict_server_name alone, a hello without a usable name is not
 * refused (it may be served by the default identity).
 */
static GTLS_Result check_server_name(GTLS_Conn * c, const Offer * o) {
  const GTLS_Context * x = c->context;
  size_t i;

  if (o->host.len == 0) {
    if (x->require_server_name && o->sni_unusable) {
      return gtls_conn_fail(c, GTLS_ERR_SERVER_NAME, GTLS_ALERT_ILLEGAL_PARAMETER);
    }
    if (x->require_server_name) {
      return gtls_conn_fail(c, GTLS_ERR_SERVER_NAME, o->version == 0x0303u
          ? GTLS_ALERT_HANDSHAKE_FAILURE : GTLS_ALERT_MISSING_EXTENSION);
    }
    return GTLS_OK;
  }
  if (!x->strict_server_name) {
    return GTLS_OK;
  }
  for (i = 0; i < x->identity_count; i++) {
    if (name_rank(&x->identities[i], o->host.p, o->host.len) != 0) {
      return GTLS_OK;
    }
  }
  return gtls_conn_fail(c, GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
}

/**
 * The host_name as the server uses it, everywhere (the settings, the choice
 * of identity, a ticket's name, gtls_conn_server_name). One trailing dot is
 * dropped: RFC 6066 section 3 sends the name without one, and a client that
 * keeps the dot of an absolute name means the same host. An IP literal,
 * IPv4 or IPv6, in brackets or not, is no name at all (section 3: "Literal
 * IPv4 and IPv6 addresses are not permitted in HostName"), so it is taken as
 * if the client had sent none: never acknowledged, served by the default
 * under strict_server_name, refused under require_server_name. What is left
 * of an extension that named no host (only a dot, or no host_name entry) is
 * marked unusable.
 */
static void take_host(Offer * o) {
  if (o->host.len != 0 && o->host.p[o->host.len - 1u] == '.') {
    o->host.len--;
  }
  if (o->host.len != 0 && gtls_name_is_ip_literal(o->host.p, o->host.len)) {
    o->host.len = 0;
    return;
  }
  o->sni_unusable = o->host.len == 0;
}

/**
 * server_name and ALPN, which both versions read alike, and
 * signature_algorithms_cert, read when it can decide something: when there
 * are identities to choose among (with one, a list in the wrong shape is
 * left unread, as it always was).
 */
static GTLS_Result read_names(GTLS_Conn * c, Offer * o) {
  const GTLS_ClientHello * ch = &o->ch;
  const GTLS_Ext * e;
  GTLS_Result result;
  size_t i;

  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SERVER_NAME);
  if (e != NULL) {
    result = gtls_msg_parse_ch_server_name(e, &o->host);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    for (i = 0; i < o->host.len; i++) {
      if (o->host.p[i] == 0 || o->host.p[i] > 0x7fu) {
        return gtls_conn_illegal(c);
      }
    }
    if (o->host.len > 255u) {
      return gtls_conn_illegal(c);
    }
    take_host(o);
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_ALPN);
  if (e != NULL) {
    result = gtls_msg_parse_ch_alpn(e, o->alpn, &o->alpn_count);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    o->has_alpn = 1;
  }
  /* status_request (RFC 6066 section 8), in either version: an ocsp one asks
   * for the identity's staples; another status_type is as if absent. The
   * extension is parsed whole, so malformed bytes are decode_error, but the
   * responders and request extensions are not used (a staple answers no
   * request of the client's), so a well-formed list longer than the parser
   * keeps (GTLS_ERR_LIMIT, only of type ocsp) still asks. */
  c->status_asked = 0;
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_STATUS_REQUEST);
  if (e != NULL) {
    GTLS_StatusRequest sr;

    result = gtls_msg_parse_ch_status_request(e, &sr);
    if (result == GTLS_ERR_LIMIT) {
      c->status_asked = 1;
    } else if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    } else {
      c->status_asked = sr.ocsp;
    }
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT);
  if (e != NULL && c->context->identity_count > 1u) {
    result = gtls_msg_parse_ch_u16_list(e, o->sigs_cert, GTLS_CH_LIST_MAX, &o->sig_cert_count);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    o->has_sigs_cert = 1;
  }
  return GTLS_OK;
}

/**
 * The rest of a ClientHello that settled on TLS 1.2 (RFC 5246 section
 * 7.4.1.2 under RFC 9325). What 1.3 alone defines (key_share,
 * pre_shared_key, psk_key_exchange_modes, early_data, cookie,
 * post_handshake_auth) is ignored, as a 1.2 server ignores any extension it
 * does not know; nothing is accepted as early data.
 *
 * Required: extended_master_secret (RFC 7627 section 5.3, which lets a server
 * abort a full handshake without it), the renegotiation signal in either form
 * (RFC 5746 section 3.6, RFC 9325 section 3.5), signature_algorithms (RFC
 * 9155 section 2), and supported_groups (every suite here is ECDHE, and RFC
 * 8422 section 5.1 forbids an ECC suite the server cannot hold to the
 * client's curves). Missing, each is handshake_failure.
 */
static GTLS_Result read_offer12(GTLS_Conn * c, Offer * o) {
  const GTLS_ClientHello * ch = &o->ch;
  const GTLS_Ext * e;
  GTLS_Result result;

  result = gtls_msg_parse_ch_tls12(ch, &o->t12);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  if (!o->t12.null_compression) {
    return gtls_conn_illegal(c); /* RFC 5246 section 7.4.1.2: null must be among them */
  }
  if (!o->t12.ems) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  c->ems12 = 1; /* the ServerHello always echoes it */
  if (!o->t12.renegotiation && !o->t12.renegotiation_scsv) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  /* With both forms, the extension governs: a first handshake's
   * renegotiated_connection is empty, else handshake_failure (section 3.6). */
  if (o->t12.renegotiation && o->t12.renegotiation_len != 0) {
    return gtls_conn_fail(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  if (o->t12.point_formats && !o->t12.point_uncompressed) {
    return gtls_conn_illegal(c); /* RFC 8422 section 5.1.2 */
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SUPPORTED_GROUPS);
  if (e == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  result = gtls_msg_parse_ch_u16_list(e, o->groups, GTLS_CH_LIST_MAX, &o->group_count);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS);
  if (e == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  result = gtls_msg_parse_ch_u16_list(e, o->sigs, GTLS_CH_LIST_MAX, &o->sig_count);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  return read_names(c, o);
}

/**
 * Read and judge a ClientHello: the version, the extensions that must be
 * there, the ones this server refuses, and the shape of each one it reads.
 * Nothing is chosen yet.
 */
static GTLS_Result read_offer(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, Offer * o) {
  const GTLS_Ext * e;
  const GTLS_ClientHello * ch = &o->ch;
  GTLS_Result result;
  size_t i;

  memset(o, 0, sizeof *o);
  result = gtls_msg_parse_client_hello(msg + 4, msg_len - 4u, &c->limits, &o->ch);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  /* TLS 1.3 wants exactly the null method (RFC 8446 section 4.1.2); TLS 1.2
   * wants it among the client's (RFC 5246 section 7.4.1.2), which
   * read_offer12 judges. A server without 1.2 judges every hello by 1.3's
   * rule before anything else, as it always has; one with 1.2 judges by the
   * version the hello settles on. */
  if ((c->context->versions & GTLS_VERSION_TLS12) == 0 &&
      (ch->compression_len != 1u || ch->compression[0] != 0)) {
    return gtls_conn_illegal(c);
  }
  result = settle_version(c, ch, &o->version);
  if (result != GTLS_OK) {
    return result;
  }
  if (o->version == 0x0303u) {
    return read_offer12(c, o);
  }
  if (ch->compression_len != 1u || ch->compression[0] != 0) {
    return gtls_conn_illegal(c);
  }
  /* A PSK offer is validated here and judged later (try_resume, and the
   * binder once the transcript is known). What section 4.2.11 requires of
   * the shape is enforced at once, so a malformed offer is called that:
   * pre_shared_key last, psk_key_exchange_modes present, as many binders as
   * identities. */
  /* The modes are read with an offer or without: they also say whether a
   * ticket would be any use to this client (section 4.2.9). */
  {
    const GTLS_Ext * modes = gtls_msg_find_ext(ch->exts, ch->ext_count,
        GTLS_EXT_PSK_KEY_EXCHANGE_MODES);

    if (modes != NULL) {
      result = gtls_msg_parse_ch_psk_modes(modes, &o->psk_dhe);
      if (result != GTLS_OK) {
        return gtls_conn_fail_parse(c, result);
      }
    }
    e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_PRE_SHARED_KEY);
    if (e != NULL && ch->exts[ch->ext_count - 1u].type != GTLS_EXT_PRE_SHARED_KEY) {
      return gtls_conn_illegal(c);
    }
    if (e != NULL && modes == NULL) {
      return missing(c);
    }
  }
  if (e != NULL) {
    result = gtls_msg_parse_ch_psk_offer(e, &c->limits, &o->psk_offer);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    o->psk_trunc = (size_t)(e->data - msg) + o->psk_offer.binders_off;
    o->psk = 1;
  }
  /* early_data is rejected by not echoing it in EncryptedExtensions (section
   * 4.2.10). Its body is checked either way, but the client's early records
   * are skipped only when a PSK was offered with it: early data is encrypted
   * under a key derived from a PSK, so without one nothing was sent that this
   * server could be expected to skip, and a bad record stays fatal. */
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_EARLY_DATA);
  if (e != NULL) {
    result = gtls_msg_parse_ch_early_data(e);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    o->early_data = 1;
  }
  /* Whether this server may ask for a certificate after the handshake
   * (sections 4.2.6 and 4.6.2). An extension with a body is malformed. */
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_POST_HANDSHAKE_AUTH);
  if (e != NULL) {
    result = gtls_msg_parse_ch_post_handshake_auth(e);
    if (result != GTLS_OK) {
      return gtls_conn_fail_parse(c, result);
    }
    o->pha = 1;
  }
  /* The only cookie this server could be sent is one it issued, and it
   * issues none. */
  if (gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_COOKIE) != NULL) {
    return gtls_conn_illegal(c);
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SUPPORTED_GROUPS);
  if (e == NULL) {
    return missing(c);
  }
  result = gtls_msg_parse_ch_u16_list(e, o->groups, GTLS_CH_LIST_MAX,
      &o->group_count);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS);
  if (e == NULL) {
    return missing(c);
  }
  result = gtls_msg_parse_ch_u16_list(e, o->sigs, GTLS_CH_LIST_MAX, &o->sig_count);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_KEY_SHARE);
  if (e == NULL) {
    return missing(c);
  }
  result = gtls_msg_parse_ch_key_shares(e, o->shares, &o->share_count);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  for (i = 0; i < o->share_count; i++) {
    /* RFC 8446 section 4.2.8: a share for a group not listed is illegal. */
    if (!has_u16(o->groups, o->group_count, o->shares[i].group)) {
      return gtls_conn_illegal(c);
    }
  }
  return read_names(c, o);
}

/**
 * 1 when a second ClientHello may leave out this identity of the first's
 * pre_shared_key: RFC 8446 section 4.1.2 allows only a PSK incompatible with
 * the suite the HelloRetryRequest named, which is one of another hash. A
 * ticket this server cannot open (another server's, or one under a key it no
 * longer holds) has a hash it cannot know, so leaving it out is the client's
 * call and is allowed.
 */
static int retry_may_drop(GTLS_Conn * c, const unsigned char * id,
    size_t id_len, int64_t now) {
  const GTLS_Context * x = c->context;
  GTLS_TicketPlain * t = &c->scratch.opened;
  int drop = 1;
  GTLS_Result opened = gtls_ticket_open(x->ticket_keys, x->ticket_key_count, now, 0x0304u, id,
      id_len, t, &c->scratch.ticket, c->allocator);

  if (opened == GTLS_OK) {
    drop = gtls_suite_hash(t->suite) !=
        gtls_suite_hash((uint32_t)c->suite);
  } else if (opened == GTLS_ERR_OOM) {
    drop = -1;
  }
  gtls_ticket_plain_release(c->allocator, t);
  (void)gsec_wipe(t, sizeof *t);
  return drop;
}

/**
 * The second ClientHello's PSK identities must be the first's, in the same
 * order, with only those retry_may_drop allows left out: none added, none
 * swapped, none reordered, and a usable one kept. @p second is NULL when the
 * second hello has no pre_shared_key. The ages and binders are not compared;
 * they are recomputed (section 4.1.2).
 */
static GTLS_Result check_retry_psk(GTLS_Conn * c, const GTLS_Ext * first,
    const GTLS_Ext * second, int64_t now) {
  size_t at_first = 0;
  size_t at_second = 0;
  const unsigned char * a = NULL;
  const unsigned char * b = NULL;
  size_t a_len = 0;
  size_t b_len = 0;
  int more = second != NULL &&
      gtls_msg_psk_identity_next(second, &at_second, &b, &b_len);

  while (gtls_msg_psk_identity_next(first, &at_first, &a, &a_len)) {
    if (more && a_len == b_len && gsec_equal(a, b, a_len) == GSEC_OK) {
      more = gtls_msg_psk_identity_next(second, &at_second, &b, &b_len);
    } else {
      int drop = retry_may_drop(c, a, a_len, now);

      if (drop < 0) {
        return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
      }
      if (!drop) {
        return gtls_conn_illegal(c);
      }
    }
  }
  /* One left over in the second is one the first did not have. */
  return more ? gtls_conn_illegal(c) : GTLS_OK;
}

/**
 * The second ClientHello must be the first, changed only where RFC 8446
 * section 4.1.2 allows: the key_share, the padding, early_data dropped, and
 * a pre_shared_key brought up to date (the binders and ages change with the
 * transcript, and an identity for another hash may go: check_retry_psk).
 * Anything else is illegal_parameter, a change in the order of the
 * extensions included ("the same ClientHello without modification"), and so
 * is early_data in the second hello (section 4.2.10): the walk below passes
 * over the first hello's early_data and only the second's padding, so an
 * early_data there has nothing to match.
 */
static GTLS_Result check_retry(GTLS_Conn * c, const Offer * o, int64_t now) {
  GTLS_ClientHello first;
  GTLS_Limits l = gtls_conn_own_limits(c);
  size_t i;
  size_t j;
  int psk_kept;
  const GTLS_Ext * first_psk;
  const GTLS_Ext * second_psk;
  GTLS_Result result;

  if (gtls_msg_parse_client_hello(c->hello.data + 4, c->hello.len - 4u, &l,
          &first) != GTLS_OK) {
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (first.legacy_version != o->ch.legacy_version ||
      gsec_equal(first.random, o->ch.random, 32) != GSEC_OK ||
      first.session_id_len != o->ch.session_id_len ||
      gsec_equal(first.session_id, o->ch.session_id, first.session_id_len) != GSEC_OK ||
      first.suites_len != o->ch.suites_len ||
      gsec_equal(first.suites, o->ch.suites, first.suites_len) != GSEC_OK ||
      first.compression_len != o->ch.compression_len ||
      gsec_equal(first.compression, o->ch.compression, first.compression_len) != GSEC_OK) {
    return gtls_conn_illegal(c);
  }
  /* The extensions, in the same order: the padding may come, go or change
   * anywhere, early_data may be gone, the key_share keeps its place with a
   * new share, and the pre_shared_key keeps its place with new ages and
   * binders, or is gone when every identity was dropped as unusable with the
   * suite chosen. Nothing may be added (a cookie would be, but this server
   * sends none). */
  first_psk = gtls_msg_find_ext(first.exts, first.ext_count,
      GTLS_EXT_PRE_SHARED_KEY);
  second_psk = gtls_msg_find_ext(o->ch.exts, o->ch.ext_count,
      GTLS_EXT_PRE_SHARED_KEY);
  psk_kept = second_psk != NULL;
  if (first_psk != NULL) {
    result = check_retry_psk(c, first_psk, second_psk, now);
    if (result != GTLS_OK) {
      return result;
    }
  }
  i = 0;
  j = 0;
  for (;;) {
    const GTLS_Ext * a;
    const GTLS_Ext * b;

    while (i < first.ext_count &&
           (first.exts[i].type == GTLS_EXT_PADDING ||
               first.exts[i].type == GTLS_EXT_EARLY_DATA ||
               (first.exts[i].type == GTLS_EXT_PRE_SHARED_KEY && !psk_kept))) {
      i++;
    }
    while (j < o->ch.ext_count && o->ch.exts[j].type == GTLS_EXT_PADDING) {
      j++;
    }
    if (i == first.ext_count || j == o->ch.ext_count) {
      break;
    }
    a = &first.exts[i++];
    b = &o->ch.exts[j++];
    if (a->type != b->type) {
      return gtls_conn_illegal(c);
    }
    if (a->type == GTLS_EXT_KEY_SHARE || a->type == GTLS_EXT_PRE_SHARED_KEY) {
      continue;
    }
    if (a->len != b->len || gsec_equal(a->data, b->data, a->len) != GSEC_OK) {
      return gtls_conn_illegal(c);
    }
  }
  if (i != first.ext_count || j != o->ch.ext_count) {
    return gtls_conn_illegal(c); /* one ran out before the other */
  }
  return GTLS_OK;
}

static GTLS_Result copy_sni(GTLS_Conn * c, const GTLS_Name * host) {
  unsigned char * copy = NULL;

  if (host->len != 0) {
    copy = gcu_allocator_malloc(c->allocator, host->len);
    if (copy == NULL) {
      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
    }
    memcpy(copy, host->p, host->len);
  }
  if (c->client_sni != NULL) {
    (void)gsec_wipe(c->client_sni, c->client_sni_len);
  }
  gcu_allocator_free(c->allocator, c->client_sni);
  c->client_sni = copy;
  c->client_sni_len = host->len;
  return GTLS_OK;
}

/** 2 when one of the identity's names is exactly @p host, 1 when a wildcard one serves it, else 0. */
static int name_rank(const GTLS_ServerIdentity * id, const unsigned char * host, size_t hlen) {
  size_t off = 0;
  size_t j;
  int best = 0;

  for (j = 0; j < id->name_count; j++) {
    const unsigned char * pat = id->names + off;
    size_t plen = id->name_len[j];

    if (plen == hlen && names_equal(pat, host, plen)) {
      return 2;
    }
    if (name_serves(pat, plen, host, hlen)) {
      best = 1;
    }
    off += plen;
  }
  return best;
}

/** The scheme this identity would sign with for this client, or 0. */
static unsigned scheme_for(const GTLS_Conn * c, const Offer * o, const GTLS_ServerIdentity * id) {
  const GTLS_Context * x = c->context;
  size_t i;

  if (c->seam_scheme != 0) {
    return c->seam_scheme;
  }
  for (i = 0; i < x->sig_alg_count; i++) {
    unsigned s = (unsigned)x->sig_algs[i];

    if (gtls_cv_scheme_ok(s) && has_u16(o->sigs, o->sig_count, s) &&
        gcert_key_scheme_fits((GCERT_SigScheme)s, id->key_kind) && gtls_identity_key_can_sign(id, s)) {
      return s;
    }
  }
  return 0;
}

/**
 * Does every signature on the identity's chain below the anchor map to a
 * scheme the client listed for certificates: in signature_algorithms_cert,
 * or in signature_algorithms when it sent none (RFC 8446 sections 4.2.3 and
 * 4.4.2.2, RFC 5246 section 7.4.2 as RFC 8446 updates it), as the version
 * reads it. The schemes were worked out when the context was made
 * (GTLS_ServerIdentity); a chain that did not parse is listed by nothing.
 */
static int chain_listed(const Offer * o, const GTLS_ServerIdentity * id, int tls12) {
  const uint16_t * list = o->has_sigs_cert ? o->sigs_cert : o->sigs;
  size_t count = o->has_sigs_cert ? o->sig_cert_count : o->sig_count;
  const uint16_t * schemes = tls12 ? id->schemes12 : id->schemes13;
  size_t i;

  if (!id->schemes_known) {
    return 0;
  }
  for (i = 0; i < id->scheme_count; i++) {
    if (schemes[i] == 0 || !has_u16(list, count, schemes[i])) {
      return 0; /* a signature no scheme names is listed by nothing, 0x0000 included */
    }
  }
  return 1;
}

/**
 * The scheme an identity would sign a TLS 1.2 ServerKeyExchange with under
 * @p suite, or 0 when it cannot serve the suite: its key must be of the
 * suite's kind, an ECDSA key's curve must be one the client offered (RFC 8422
 * section 5.1.3), and the scheme is the first of the server's that the client
 * offered and the key can make as TLS 1.2 reads it (which is never MD5, SHA-1
 * or SHA-224).
 */
static unsigned scheme_for12(const GTLS_Conn * c, const Offer * o, const GTLS_ServerIdentity * id,
    uint32_t suite) {
  const GTLS_Context * x = c->context;
  size_t i;

  if (!gtls_tls12_key_fits_suite(suite, id->key_kind) ||
      (id->key_kind == GCERT_X509_P256 &&
          !has_u16(o->groups, o->group_count, GTLS_GROUP_SECP256R1)) ||
      (id->key_kind == GCERT_X509_P384 &&
          !has_u16(o->groups, o->group_count, GTLS_GROUP_SECP384R1))) {
    return 0;
  }
  if (c->seam_scheme != 0) {
    return c->seam_scheme;
  }
  for (i = 0; i < x->sig_alg_count; i++) {
    unsigned s = (unsigned)x->sig_algs[i];

    if (has_u16(o->sigs, o->sig_count, s) &&
        gcert_key_scheme_fits_tls12((GCERT_SigScheme)s, id->key_kind) && gtls_identity_key_can_sign(id, s)) {
      return s;
    }
  }
  return 0;
}

/* ------------------------------------------------------------- resumption */


static int offered_suite(const Offer * o, uint32_t suite) {
  size_t j;

  for (j = 0; j + 1u < o->ch.suites_len; j += 2u) {
    if ((((uint32_t)o->ch.suites[j] << 8) | o->ch.suites[j + 1u]) == suite) {
      return 1;
    }
  }
  return 0;
}

static int context_suite(const GTLS_Context * x, uint32_t suite) {
  size_t i;

  for (i = 0; i < x->suite_count; i++) {
    if ((uint32_t)x->suites[i] == suite) {
      return 1;
    }
  }
  return 0;
}

static int offered_alpn(const Offer * o, const unsigned char * name, size_t len) {
  size_t k;

  for (k = 0; k < o->alpn_count; k++) {
    if (o->alpn[k].len == len && gsec_equal(o->alpn[k].p, name, len) == GSEC_OK) {
      return 1;
    }
  }
  return 0;
}

/** 1 when a ticket was issued for the server name the hello names (none for none). */
static int ticket_names_match(const GTLS_TicketPlain * t, const Offer * o) {
  return t->sni_len == o->host.len && names_equal(t->sni, o->host.p, t->sni_len);
}

/**
 * 0 when a ticket issued at or before now is as old as this server's current
 * ::GTLS_ContextConfig::ticket_lifetime or older, in either version: lowering
 * the setting shortens the tickets already out, so the setting bounds the age
 * of every session the server resumes (RFC 9325 section 3.4). A ticket issued
 * after now is left to each version's own rule.
 */
static int within_server_lifetime(const GTLS_TicketPlain * t, const GTLS_Context * x,
    int64_t now) {
  return now < t->issued || (uint64_t)now - (uint64_t)t->issued < x->ticket_lifetime;
}

/**
 * Look for an identity of the offer that this server can resume. Every way a
 * ticket can fail to qualify is quiet: the offer is passed over and the
 * handshake is the full one (RFC 8446 section 4.2.11). That includes the
 * client's identity (gtls_server_identity_resumable): under
 * ::GTLS_CLIENT_AUTH_REQUIRE a ticket without one is passed over, and the
 * handshake is the full one with its CertificateRequest. The binder is not
 * looked at here; it needs the transcript, and a wrong one is fatal. A good
 * ticket's identity block moves into @p r; GTLS_ERR_OOM has failed the
 * connection.
 */
static GTLS_Result try_resume(GTLS_Conn * c, const Offer * o, int64_t now, GTLS_Resume * r) {
  const GTLS_Context * x = c->context;
  GTLS_TicketPlain * t = &c->scratch.opened;
  GTLS_Result result = GTLS_OK;
  size_t i;

  memset(r, 0, sizeof *r);
  /* A ticket_count of 0 issues none and accepts none (context.h), as under 1.2. */
  if (!o->psk || !o->psk_dhe || x->ticket_key_count == 0 || x->ticket_count == 0) {
    return GTLS_OK; /* psk_ke alone is not built: it falls back to full */
  }
  for (i = 0; i < o->psk_offer.stored; i++) {
    const GTLS_PskEntry * en = &o->psk_offer.entries[i];
    int good;

    result = gtls_ticket_open(x->ticket_keys, x->ticket_key_count, now, 0x0304u, en->identity,
        en->identity_len, t, &c->scratch.ticket, c->allocator);
    if (result == GTLS_ERR_OOM) {
      break;
    }
    if (result != GTLS_OK) {
      result = GTLS_OK;
      continue;
    }
    good = offered_suite(o, t->suite) && context_suite(x, t->suite) &&
        gtls_ticket_fresh(t, now, en->age, x->ticket_age_window * 1000u) &&
        within_server_lifetime(t, x, now) &&
        ticket_names_match(t, o) &&
        (t->alpn_len == 0 || offered_alpn(o, t->alpn, t->alpn_len)) &&
        gtls_server_identity_resumable(c, t, now);
    if (good) {
      r->active = 1;
      r->index = i;
      r->plain = *t;
      t->id_block = NULL; /* now r's */
      break;
    }
    gtls_ticket_plain_release(c->allocator, t);
  }
  /* The one place the opened ticket is wiped: a good one is copied into r first. */
  (void)gsec_wipe(t, sizeof *t);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

static GTLS_Result choose_alpn(GTLS_Conn * c, const Offer * o);
static void choose_identity_by_name(GTLS_Conn * c, const Offer * o);

/**
 * Choose what the connection will use from what the client offered:
 * the identity (by SNI, else the default), the suite, the group, the
 * signature scheme and the ALPN protocol. @p group and @p share come out; a
 * NULL @p share means no share fits and a HelloRetryRequest is needed.
 */
static GTLS_Result choose(GTLS_Conn * c, const Offer * o, int second,
    const GTLS_Resume * r, GTLS_Group * group, const GTLS_ClientShare ** share) {
  const GTLS_Context * x = c->context;
  size_t i;
  size_t j;
  size_t k;

  /* The suite: the server's preference among the client's, except that a
   * ticket is for one suite and the hash of its PSK is the hash of the
   * handshake (section 4.2.11), and that the one a HelloRetryRequest named
   * is the one the ServerHello must name. */
  /* Tickets are sent only to a client that can resume with them: this
   * server resumes with psk_dhe_ke alone (section 4.2.9). The hello that
   * decides is the last one. */
  c->tickets_wanted = o->psk_dhe;
  c->pha_offered = o->pha;
  if (second) {
    /* c->suite is the retry's */
  } else if (r->active) {
    c->suite = (GTLS_Suite)r->plain.suite;
  } else {
    c->suite = GTLS_SUITE_NONE;
  }
  for (i = 0; i < x->suite_count && c->suite == GTLS_SUITE_NONE; i++) {
    for (j = 0; j + 1u < o->ch.suites_len; j += 2u) {
      if ((((unsigned)o->ch.suites[j] << 8) | o->ch.suites[j + 1u]) ==
          (unsigned)x->suites[i]) {
        c->suite = x->suites[i];
        break;
      }
    }
  }
  if (c->suite == GTLS_SUITE_NONE) {
    return gtls_conn_fail(c, GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);
  }

  /* The group. A share the client already sent saves a round trip, so a
   * group with a share is chosen over a more preferred one without; except
   * that a hybrid group is not traded for one without ML-KEM: when the first
   * of the server's groups the client lists is a hybrid, only a hybrid's
   * share is taken, and without one the retry asks for that first group. */
  *group = GTLS_GROUP_NONE;
  *share = NULL;
  if (second) {
    if (o->share_count == 0) {
      /* The retry would need another retry, which RFC 8446 does not allow. */
      return gtls_conn_unexpected(c);
    }
    if (o->share_count != 1u || o->shares[0].group != (unsigned)c->hrr_group) {
      return gtls_conn_illegal(c);
    }
    *group = c->hrr_group;
    *share = &o->shares[0];
  } else {
    int hybrid_only = 0;

    for (i = 0; i < x->group_count; i++) {
      if (has_u16(o->groups, o->group_count, (unsigned)x->groups[i])) {
        hybrid_only = gtls_group_is_hybrid((unsigned)x->groups[i]);
        break;
      }
    }
    for (i = 0; i < x->group_count && *share == NULL; i++) {
      if (!has_u16(o->groups, o->group_count, (unsigned)x->groups[i]) ||
          (hybrid_only && !gtls_group_is_hybrid((unsigned)x->groups[i]))) {
        continue;
      }
      for (k = 0; k < o->share_count; k++) {
        if (o->shares[k].group == (unsigned)x->groups[i]) {
          *group = x->groups[i];
          *share = &o->shares[k];
          break;
        }
      }
    }
    for (i = 0; i < x->group_count && *group == GTLS_GROUP_NONE; i++) {
      if (has_u16(o->groups, o->group_count, (unsigned)x->groups[i])) {
        *group = x->groups[i];
      }
    }
    if (*group == GTLS_GROUP_NONE) {
      return gtls_conn_fail(c, GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);
    }
  }

  /* The identity and the signature scheme with it. The identity is the best
   * match for the client's server_name (an exact name before a wildcard),
   * and one that cannot sign with anything the client listed is passed over
   * for the next match; then the default is tried. The scheme is the first
   * of the server's own that TLS 1.3 allows in CertificateVerify, that the
   * client listed, and that the key signs. */
  c->identity_index = x->default_identity;
  c->sni_matched = 0;
  c->scheme = 0;
  {
    int rank;
    int pass;
    int found = 0;

    /* Among identities that tie on the name, one whose chain the client
     * listed the signatures of is preferred; failing that, any (RFC 8446
     * section 4.4.2.2). With one identity there is nothing to prefer. */
    for (rank = 2; rank >= 1 && !found && o->host.len != 0; rank--) {
      for (pass = x->identity_count > 1u ? 0 : 1; pass < 2 && !found; pass++) {
        for (i = 0; i < x->identity_count; i++) {
          unsigned s;

          if (name_rank(&x->identities[i], o->host.p, o->host.len) != rank ||
              (pass == 0 && !chain_listed(o, &x->identities[i], 0))) {
            continue;
          }
          s = scheme_for(c, o, &x->identities[i]);
          if (s != 0) {
            c->identity_index = i;
            c->sni_matched = 1;
            c->scheme = s;
            found = 1;
            break;
          }
        }
      }
    }
    if (!found && x->strict_server_name && o->host.len != 0) {
      /* A recognized name (check_server_name refused any other) is served
       * only by an identity it names, the best of them, and with no scheme:
       * a resumption signs nothing and goes ahead; a full handshake none of
       * them can sign is refused just below for want of one, never given
       * the default's certificate for another name. */
      choose_identity_by_name(c, o);
      found = 1;
    }
    if (!found) {
      c->identity_index = x->default_identity;
      c->scheme = scheme_for(c, o, &x->identities[x->default_identity]);
      c->sni_matched = o->host.len != 0 &&
          name_rank(&x->identities[x->default_identity], o->host.p, o->host.len) != 0;
    }
  }
  if (c->scheme == 0 && !r->active) {
    /* A resumed handshake signs nothing, so it needs no scheme. */
    return gtls_conn_fail(c, GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  return choose_alpn(c, o);
}

/**
 * The ALPN protocol, for both versions, into c->alpn_selected: the first of
 * the server's list that the client offered, or none for a client that
 * offered none or a server with none. Under TLS 1.2 the server's list is
 * without the names it selects only under TLS 1.3. 0 when both lists are
 * present and do not overlap; nothing is failed here.
 */
static int select_alpn(GTLS_Conn * c, const Offer * o) {
  const GTLS_Context * x = c->context;
  size_t k;

  c->alpn_selected_len = 0;
  if (x->alpn_len != 0 && o->has_alpn) {
    int narrowed = o->version == 0x0303u && x->alpn12_differs;
    const unsigned char * list = narrowed ? x->alpn12 : x->alpn;
    size_t list_len = narrowed ? x->alpn12_len : x->alpn_len;
    size_t off = 0;

    while (off < list_len && c->alpn_selected_len == 0) {
      size_t n = list[off];

      for (k = 0; k < o->alpn_count; k++) {
        if (o->alpn[k].len == n && gsec_equal(o->alpn[k].p, list + off + 1u, n) == GSEC_OK) {
          memcpy(c->alpn_selected, list + off + 1u, n);
          c->alpn_selected_len = n;
          break;
        }
      }
      off += 1u + n;
    }
    if (c->alpn_selected_len == 0) {
      return 0;
    }
  }
  return 1;
}

/**
 * ALPN, for both versions (select_alpn). Both lists present and no overlap
 * is fatal (RFC 7301 section 3.2).
 */
static GTLS_Result choose_alpn(GTLS_Conn * c, const Offer * o) {
  if (!select_alpn(c, o)) {
    return gtls_conn_fail(c, GTLS_ERR_ALPN, GTLS_ALERT_NO_APPLICATION_PROTOCOL);
  }
  return GTLS_OK;
}

/**
 * One set of candidate identities for TLS 1.2: those whose names rank
 * @p rank for the client's server_name, or the default when @p rank is 0.
 * The server's suites are walked in its order, and the first that some
 * candidate can serve (scheme_for12) is taken, with that candidate and its
 * scheme; candidates go in their configured order. As under 1.3, one whose
 * chain the client listed the signatures of is preferred, and failing that,
 * any (RFC 8446 section 4.4.2.2). 1 when something was chosen.
 */
static int choose12_among(GTLS_Conn * c, const Offer * o, int rank) {
  const GTLS_Context * x = c->context;
  int pass;
  size_t si;
  size_t i;

  for (pass = x->identity_count > 1u ? 0 : 1; pass < 2; pass++) {
    for (si = 0; si < x->tls12_suite_count; si++) {
      uint32_t suite = (uint32_t)x->tls12_suites[si];

      if (!offered_suite(o, suite)) {
        continue;
      }
      for (i = 0; i < x->identity_count; i++) {
        const GTLS_ServerIdentity * id = &x->identities[i];
        unsigned s;

        if ((rank == 0 ? i != x->default_identity
                       : name_rank(id, o->host.p, o->host.len) != rank) ||
            (pass == 0 && !chain_listed(o, id, 1))) {
          continue;
        }
        s = scheme_for12(c, o, id, suite);
        if (s != 0) {
          c->identity_index = i;
          c->suite12 = (GTLS_Tls12Suite)suite;
          c->scheme = s;
          return 1;
        }
      }
    }
  }
  return 0;
}

/**
 * The TLS 1.2 choice (RFC 5246 section 7.4.1.3, RFC 8422 section 5.1): the
 * group, the first of the server's that the client offered; then the
 * identity, the suite and the scheme together, since the suite names the
 * kind of key that signs. The candidates are the identities whose names rank
 * best for the client's server_name, then the next best, then the default,
 * as under 1.3; a set none of which can serve gives way to the next. Then
 * ALPN.
 */
static GTLS_Result choose12(GTLS_Conn * c, const Offer * o) {
  const GTLS_Context * x = c->context;
  int rank;
  int found = 0;
  size_t i;

  c->group = GTLS_GROUP_NONE;
  for (i = 0; i < x->group_count; i++) {
    /* A hybrid group is TLS 1.3's alone (RFC 10024). */
    if (!gtls_group_is_hybrid((unsigned)x->groups[i]) &&
        has_u16(o->groups, o->group_count, (unsigned)x->groups[i])) {
      c->group = x->groups[i];
      break;
    }
  }
  if (c->group == GTLS_GROUP_NONE) {
    return gtls_conn_fail(c, GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  c->identity_index = x->default_identity;
  c->sni_matched = 0;
  c->scheme = 0;
  for (rank = 2; rank >= 1 && !found && o->host.len != 0; rank--) {
    if (choose12_among(c, o, rank)) {
      found = 1;
      c->sni_matched = 1;
    }
  }
  /* The default, as itself: had its names matched, it was tried with that
   * rank above and could not serve, so what serves here is never a match and
   * sni_matched stays 0. (1.3's fallback differs: a resumption needs no
   * scheme, so a matching default that cannot sign can still be used.) */
  /* Under strict_server_name a recognized name (check_server_name refused
   * any other) is served only by an identity it names: no default. */
  if (!found && !(x->strict_server_name && o->host.len != 0) &&
      choose12_among(c, o, 0)) {
    found = 1;
  }
  if (!found) {
    return gtls_conn_fail(c, GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  return choose_alpn(c, o);
}

/**
 * The identity of a resumed TLS 1.2 handshake, which signs nothing and sends
 * no certificate: the best match for the client's server_name (an exact name
 * before a wildcard), else the default, as a 1.3 resumption chooses. It is
 * what ::gtls_conn_identity reports.
 */
static void choose_identity_by_name(GTLS_Conn * c, const Offer * o) {
  const GTLS_Context * x = c->context;
  int rank;
  size_t i;

  c->identity_index = x->default_identity;
  c->sni_matched = 0;
  c->scheme = 0;
  for (rank = 2; rank >= 1 && o->host.len != 0; rank--) {
    for (i = 0; i < x->identity_count; i++) {
      if (name_rank(&x->identities[i], o->host.p, o->host.len) == rank) {
        c->identity_index = i;
        c->sni_matched = 1;
        return;
      }
    }
  }
}

/** 1 for a TLS 1.2 suite the context enables. */
static int context_suite12(const GTLS_Context * x, uint32_t suite) {
  size_t i;

  for (i = 0; i < x->tls12_suite_count; i++) {
    if ((uint32_t)x->tls12_suites[i] == suite) {
      return 1;
    }
  }
  return 0;
}

/**
 * Whether the ticket in a TLS 1.2 ClientHello's session_ticket resumes (RFC
 * 5077 section 3.4): it opens under an unexpired key as a 1.2 state; it was
 * issued no later than now and is younger than its own lifetime and this
 * server's (RFC 9325 section 3.4: the key's window and the lifetime bound its
 * age); its suite is one the client offers and this server enables; it was
 * issued for the server_name the hello names; and ALPN on this hello selects
 * its protocol, or none for none. Every way it can fail is quiet, and the
 * handshake is the full one. RFC 7627 section 5.3 requires an extended master
 * secret on both sides of a resumption: the hello's extended_master_secret is
 * required of every 1.2 hello already, and the ticket's state must say its
 * session had one (this server seals only such states, but the check does not
 * rest on that).
 * 1 with the state in c->scratch.opened; -1 when there was no memory to open
 * it; the caller releases and wipes it.
 */
static int try_resume12(GTLS_Conn * c, const Offer * o, int64_t now) {
  const GTLS_Context * x = c->context;
  GTLS_TicketPlain * t = &c->scratch.opened;
  GTLS_Result opened;

  if (!o->t12.session_ticket || o->t12.ticket_len == 0 || x->ticket_key_count == 0 ||
      x->ticket_count == 0) {
    return 0;
  }
  opened = gtls_ticket_open(x->ticket_keys, x->ticket_key_count, now, 0x0303u, o->t12.ticket,
      o->t12.ticket_len, t, &c->scratch.ticket, c->allocator);
  if (opened == GTLS_ERR_OOM) {
    return -1;
  }
  if (opened != GTLS_OK) {
    return 0;
  }
  if (t->ems != 1) {
    return 0; /* RFC 7627 section 5.3: only a session with an extended master secret resumes */
  }
  /* And, as under 1.3, the client's identity (gtls_server_identity_resumable):
   * under ::GTLS_CLIENT_AUTH_REQUIRE a ticket without one is passed over. */
  return t->issued <= now && (uint64_t)now - (uint64_t)t->issued < t->lifetime &&
      within_server_lifetime(t, x, now) &&
      offered_suite(o, t->suite) && context_suite12(x, t->suite) &&
      ticket_names_match(t, o) && t->alpn_len == c->alpn_selected_len &&
      (t->alpn_len == 0 || gsec_equal(t->alpn, c->alpn_selected, t->alpn_len) == GSEC_OK) &&
      gtls_server_identity_resumable(c, t, now);
}

/* ---------------------------------------------------------------- the flight */

/**
 * Queue a built message at @p epoch and absorb it into the transcript (and
 * the TLS 1.2 raw transcript, while it is held).
 */
static GTLS_Result emit(GTLS_Conn * c, GTLS_Epoch epoch, GTLS_Buf * m) {
  GTLS_Result result = m->err;

  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_conn_absorb(c, m->data, m->len);
  if (result == GTLS_OK) {
    result = gtls_conn_queue(c, epoch, m->data, m->len);
  }
  return result; /* either has failed the connection on an error */
}

static GTLS_Result sign_cv(GTLS_Conn * c, const unsigned char * content,
    size_t n, unsigned char * sig, size_t cap, size_t * sig_len) {
  GTLS_Result result;

  if (c->sign_fn != NULL) {
    result = c->sign_fn(c->sign_user, c, c->scheme, content, n, sig, cap,
        sig_len);
    if (result == GTLS_OK && (*sig_len == 0 || *sig_len > cap)) {
      return GTLS_ERR_INTERNAL; /* a signer that claims more than it was given room for */
    }
    return result;
  }
  switch ((c->version == 0x0303u ? gcert_key_sign_tls12 : gcert_key_sign)(
      c->context->identities[c->identity_index].key,
      (GCERT_SigScheme)c->scheme, content, n, sig, cap, sig_len)) {
    case GCERT_OK:
      result = GTLS_OK;
      break;
    case GCERT_ERR_OOM:
      result = GTLS_ERR_OOM; /* ML-DSA allocates while it signs */
      break;
    case GCERT_ERR_IO:
      result = GTLS_ERR_IO; /* the kernel generator, for RSA's salt or blinding */
      break;
    default:
      result = GTLS_ERR_INTERNAL; /* the scheme fits the key, and the room is the key's */
      break;
  }
  return result;
}

/**
 * Sign @p content with the identity's key and build the message around the
 * signature into @p m, which is initialized here and freed by the caller
 * whatever the result: a CertificateVerify, or with @p params a TLS 1.2
 * ServerKeyExchange. The signature is made in @p k, or in a buffer of the
 * key's own length when that is longer (SLH-DSA).
 */
static GTLS_Result build_signed(GTLS_Conn * c, GTLS_FlightScratch * k,
    const unsigned char * content, size_t n, const GTLS_Buf * params, GTLS_Buf * m) {
  const size_t cap = gtls_sig_cap(c->context->identities[c->identity_index].key);
  unsigned char * big = NULL;
  unsigned char * sig = k->sig;
  size_t sig_len = 0;
  GTLS_Result result;

  gtls_buf_init(m, c->allocator, GTLS_CV_MSG_LEN(cap) + (params != NULL ? GTLS_KX_MAX + 4u : 0u));
  if (cap > sizeof k->sig) {
    big = gcu_allocator_malloc(c->allocator, cap);
    if (big == NULL) {
      return GTLS_ERR_OOM;
    }
    sig = big;
  }
  result = sign_cv(c, content, n, sig, cap, &sig_len);
  if (result == GTLS_OK) {
    result = params != NULL
        ? gtls_msg_build_server_key_exchange(params->data, params->len, c->scheme, sig, sig_len,
            m)
        : gtls_msg_build_certificate_verify(c->scheme, sig, sig_len, m);
  }
  if (big != NULL) {
    (void)gsec_wipe(big, cap);
    gcu_allocator_free(c->allocator, big);
  }
  return result;
}

/**
 * ServerHello, then the encrypted flight: EncryptedExtensions, Certificate,
 * CertificateVerify, Finished. Leaves the connection waiting for the
 * client's Finished, with the application secrets derived.
 */


/** Certificate and CertificateVerify, the part of the flight a resumed handshake leaves out. */
static GTLS_Result send_authentication(GTLS_Conn * c, GTLS_FlightScratch * k, GTLS_Hash hash,
    size_t hlen, int64_t now) {
  const GTLS_Context * x = c->context;
  const GTLS_ServerIdentity * id = &x->identities[c->identity_index];
  GTLS_Buf m;
  size_t n;
  const unsigned char * ptr[GTLS_CERT_MAX];
  size_t lens[GTLS_CERT_MAX];
  const unsigned char * const * chain_ptr;
  const size_t * chain_len;
  size_t chain_count;
  size_t off = 0;
  size_t i;
  size_t used;
  GTLS_StapleSet * staples = &k->staples;
  GTLS_Result result;

  memset(ptr, 0, sizeof ptr);
  memset(lens, 0, sizeof lens);
  /* Certificate. */
  if (c->seam_chain != NULL) {
    chain_ptr = c->seam_chain;
    chain_len = c->seam_chain_len;
    chain_count = c->seam_chain_count;
  } else {
    for (i = 0; i < id->chain_count; i++) {
      ptr[i] = id->chain + off;
      lens[i] = id->chain_len[i];
      off += id->chain_len[i];
    }
    chain_ptr = ptr;
    chain_len = lens;
    chain_count = id->chain_count;
  }
  /* The identity's staples (RFC 8446 section 4.4.2.1), each in its own
   * entry, in the room the flight leaves: what is queued, this Certificate
   * without them, and what context.c keeps beside a Certificate for the
   * CertificateVerify and Finished. */
  used = c->out[GTLS_EPOCH_HANDSHAKE].len + gtls_flight_reserve(id->key_kind) + 4u + 1u + 3u;
  for (i = 0; i < chain_count && i < GTLS_CERT_MAX; i++) {
    used += 3u + chain_len[i] + 2u;
  }
  gtls_staples_choose(c, chain_ptr, chain_len, chain_count,
      c->seam_chain == NULL && id->must_staple, 0,
      used < c->limits.max_output_bytes ? c->limits.max_output_bytes - used : 0, now, staples);
  gtls_buf_init(&m, c->allocator, c->limits.max_output_bytes);
  result = gtls_msg_build_certificate_staples(NULL, 0, chain_ptr, chain_len, staples->der,
      staples->len, chain_count, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_HANDSHAKE, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* CertificateVerify, over the transcript through Certificate. */
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, k->th);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  n = gtls_cv_content(1, k->th, hlen, k->content);
  result = build_signed(c, k, k->content, n, NULL, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_HANDSHAKE, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  return GTLS_OK;
}

static GTLS_Result send_flight_inner(GTLS_Conn * c, const Offer * o, const GTLS_Resume * r,
    GTLS_Group group, const GTLS_ClientShare * share, int early, int64_t now,
    GTLS_FlightScratch * k) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  const int resumed = r->active;
  GTLS_ServerHelloParams sp;
  GTLS_KeyShare mine;
  GTLS_EeParams ee;
  GTLS_Buf m;
  size_t ecdhe_len = 0;
  GTLS_Result result;

  memset(&sp, 0, sizeof sp);
  memset(&mine, 0, sizeof mine);
  c->group = group;
  c->resumed = resumed;
  if (early) {
    /* Only the ClientHello is in the transcript now; the ServerHello is not
     * part of what the early traffic secret covers. */
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, k->th_ch);
    if (result != GTLS_OK) {
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
  }
  result = gtls_conn_draw(c, sp.random, 32);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_conn_server_share(c, group, share->kx, share->kx_len, &mine, k->ecdhe,
      &ecdhe_len);
  if (result == GTLS_ERR_PROTOCOL) {
    /* A share of the wrong length, a point that is not on the curve or is
     * too small, or an encapsulation key that fails its check. */
    return gtls_conn_illegal(c);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  sp.session_id = o->ch.session_id;
  sp.session_id_len = o->ch.session_id_len;
  sp.suite = (unsigned)c->suite;
  sp.group = (unsigned)group;
  sp.key_exchange = mine.pub;
  sp.key_exchange_len = mine.pub_len;
  sp.psk = resumed;
  sp.psk_identity = (unsigned)r->index;
  c->version = 0x0304u;
  gtls_buf_init(&m, c->allocator, 4096u);
  result = gtls_msg_build_server_hello(&sp, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, k->th);
  if (result == GTLS_OK) {
    result = resumed ? gtls_schedule_early_psk(&c->sec.schedule, hash, r->plain.psk, r->plain.psk_len)
                     : gtls_schedule_early(&c->sec.schedule, hash);
  }
  if (result == GTLS_OK && early) {
    result = gtls_schedule_early_traffic(&c->sec.schedule, k->th_ch);
  }
  if (result == GTLS_OK) {
    result = gtls_schedule_handshake(&c->sec.schedule, k->ecdhe, ecdhe_len, k->th);
  }
  gtls_conn_wipe_kx(c);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* EncryptedExtensions. */
  memset(&ee, 0, sizeof ee);
  ee.prefix = c->seam_ee_prefix;
  ee.prefix_len = c->seam_ee_prefix_len;
  c->sni_acknowledged = c->client_sni_len != 0 && (c->sni_matched || c->seam_chain != NULL);
  ee.ack_server_name = c->sni_acknowledged;
  ee.alpn = c->alpn_selected_len != 0 ? c->alpn_selected : NULL;
  ee.alpn_len = c->alpn_selected_len;
  ee.early_data = early;
  gtls_buf_init(&m, c->allocator, c->limits.max_output_bytes);
  result = gtls_msg_build_encrypted_extensions(&ee, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_HANDSHAKE, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* CertificateRequest (RFC 8446 section 4.3.2), built when the context was:
   * after EncryptedExtensions, and never in a handshake the PSK
   * authenticates. It asks for the client's staples (status_request). */
  if (!resumed && c->context->client_auth != GTLS_CLIENT_AUTH_NONE) {
    result = gtls_transcript_update(&c->sec.transcript, c->context->cr_msg,
        c->context->cr_len);
    if (result != GTLS_OK) {
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
    result = gtls_conn_queue(c, GTLS_EPOCH_HANDSHAKE, c->context->cr_msg, c->context->cr_len);
    if (result != GTLS_OK) {
      return result; /* gtls_conn_queue() has already failed the connection */
    }
    c->cert_requested = 1;
    c->cr_status_asked = 1;
  }

  if (!resumed) {
    result = send_authentication(c, k, hash, hlen, now);
    if (result != GTLS_OK) {
      return result;
    }
  }

  /* Finished, over the transcript through CertificateVerify. */
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, k->th);
  if (result == GTLS_OK) {
    result = gtls_finished_verify_data(hash, c->sec.schedule.s_hs, k->th, k->verify,
        &c->scratch.mac);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  gtls_buf_init(&m, c->allocator, 4096u);
  result = gtls_msg_build_finished(k->verify, hlen, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_HANDSHAKE, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* The application secrets come from the transcript through this Finished. */
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, k->th);
  if (result == GTLS_OK) {
    result = gtls_schedule_master(&c->sec.schedule, k->th);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* Under QUIC nothing ends the early data by message (RFC 9001 section 8.3):
   * the next thing the client sends is its Finished. */
  c->state = early && !c->context->omit_end_of_early_data ? GTLS_STATE_S_WAIT_EOED
      : c->cert_requested ? GTLS_STATE_S_WAIT_CERT : GTLS_STATE_S_WAIT_FIN;
  return GTLS_OK;
}


static GTLS_Result send_flight(GTLS_Conn * c, const Offer * o, const GTLS_Resume * r,
    GTLS_Group group, const GTLS_ClientShare * share, int early, int64_t now) {
  GTLS_Result result = send_flight_inner(c, o, r, group, share, early, now, &c->scratch.flight);

  /* The one place the flight's temporaries are wiped, and its staples
   * released, on every path out; what was stapled is reported only for a
   * flight that went out whole. */
  if (result == GTLS_OK) {
    gtls_staples_commit(c, &c->scratch.flight.staples.report);
  }
  gtls_staples_release(c, &c->scratch.flight.staples);
  (void)gsec_wipe(c->scratch.flight.ecdhe, sizeof c->scratch.flight.ecdhe);
  (void)gsec_wipe(c->scratch.flight.th, sizeof c->scratch.flight.th);
  (void)gsec_wipe(c->scratch.flight.verify, sizeof c->scratch.flight.verify);
  (void)gsec_wipe(c->scratch.flight.content, sizeof c->scratch.flight.content);
  (void)gsec_wipe(c->scratch.flight.sig, sizeof c->scratch.flight.sig);
  (void)gsec_wipe(c->scratch.flight.th_ch, sizeof c->scratch.flight.th_ch);
  return result;
}

/* ------------------------------------------------------------ TLS 1.2 */

/** The PRF and transcript hash of the 1.2 suite chosen. */
static GTLS_Hash hash12(const GTLS_Conn * c) {
  GTLS_Hash hash = GTLS_HASH_NONE;

  (void)gtls_tls12_suite_params((uint32_t)c->suite12, &hash, NULL, NULL, NULL);
  return hash;
}

/** RFC 8446 section 4.1.3: what a server that can do 1.3 puts at the end of a 1.2 random. */
static const unsigned char downgrade12[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01};

/**
 * What opens every TLS 1.2 server flight: the transcript, on @p hash, starts
 * with the ClientHello; the server's random is drawn, with the downgrade
 * sentinel at its end when this server can do 1.3; and both randoms are kept.
 * The connection is failed on an error.
 */
static GTLS_Result begin12(GTLS_Conn * c, const Offer * o, GTLS_Hash hash,
    const unsigned char * msg, size_t msg_len, unsigned char * random) {
  GTLS_Result result = gtls_transcript_init(&c->sec.transcript);

  if (result == GTLS_OK) {
    result = gtls_transcript_select(&c->sec.transcript, hash);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_draw(c, random, GTLS_TLS12_RANDOM_LEN);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if ((c->context->versions & GTLS_VERSION_TLS13) != 0) {
    memcpy(random + GTLS_TLS12_RANDOM_LEN - sizeof downgrade12, downgrade12, sizeof downgrade12);
  }
  memcpy(c->server_random, random, GTLS_TLS12_RANDOM_LEN);
  memcpy(c->client_random, o->ch.random, GTLS_TLS12_RANDOM_LEN);
  return GTLS_OK;
}

/**
 * The record keys of both directions from c->sec.master12 and the two
 * randoms (RFC 5246 section 6.3). The read keys are used once the client's
 * ChangeCipherSpec has come; the write keys once this server's has gone.
 * The caller wipes c->scratch.keys12.
 */
static GTLS_Result install_keys12(GTLS_Conn * c, uint32_t suite) {
  GTLS_Result result = gtls_tls12_traffic_keys_in(suite, c->sec.master12, c->client_random,
      c->server_random, &c->scratch.keys12, &c->scratch.prf12);

  if (result == GTLS_OK) {
    result = gtls_record12_keys_install(&c->sec.rd, suite, &c->scratch.keys12, 1, 0);
  }
  if (result == GTLS_OK) {
    result = gtls_record12_keys_install(&c->sec.wr, suite, &c->scratch.keys12, 0,
        c->limits.max_records_per_key);
  }
  return result;
}

/**
 * This server's Finished (RFC 5246 section 7.4.9), over the transcript so
 * far, absorbed into it and queued at the handshake epoch, behind which the
 * stream sends the ChangeCipherSpec. The connection is failed on an error.
 * The caller wipes c->scratch.th, verify and fin.
 */
static GTLS_Result queue_finished12(GTLS_Conn * c, GTLS_Hash hash) {
  GTLS_Result result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);

  if (result == GTLS_OK) {
    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 0, c->scratch.th,
        c->scratch.verify, &c->scratch.prf12);
  }
  if (result == GTLS_OK) {
    c->scratch.fin[0] = GTLS_HS_FINISHED;
    c->scratch.fin[1] = 0;
    c->scratch.fin[2] = 0;
    c->scratch.fin[3] = GTLS_TLS12_VERIFY_LEN;
    memcpy(c->scratch.fin + 4, c->scratch.verify, GTLS_TLS12_VERIFY_LEN);
    result = gtls_transcript_update(&c->sec.transcript, c->scratch.fin,
        4u + GTLS_TLS12_VERIFY_LEN);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* gtls_conn_queue() fails the connection itself. */
  return gtls_conn_queue(c, GTLS_EPOCH_HANDSHAKE, c->scratch.fin, 4u + GTLS_TLS12_VERIFY_LEN);
}

/**
 * The server's TLS 1.2 flight (RFC 5246 section 7.3): ServerHello,
 * Certificate, ServerKeyExchange and ServerHelloDone, all in the clear. The
 * ephemeral private key is kept for the client's ClientKeyExchange, and the
 * connection waits for it.
 */
static GTLS_Result send_flight12_inner(GTLS_Conn * c, const Offer * o,
    const unsigned char * msg, size_t msg_len, int64_t now, GTLS_FlightScratch * k) {
  const GTLS_Context * x = c->context;
  const GTLS_ServerIdentity * id = &x->identities[c->identity_index];
  GTLS_Hash hash = hash12(c);
  GTLS_ServerHello12Params sp;
  GTLS_KeyShare mine;
  GTLS_Buf m;
  GTLS_Buf params;
  unsigned char content[GTLS_SKE_SIGNED_MAX];
  const unsigned char * ptr[GTLS_CERT_MAX];
  size_t lens[GTLS_CERT_MAX];
  const unsigned char * const * chain_ptr;
  const size_t * chain_len;
  size_t chain_count;
  size_t off = 0;
  size_t used;
  size_t n;
  size_t i;
  GTLS_StapleSet * staples = &k->staples;
  GTLS_Result result;

  memset(&sp, 0, sizeof sp);
  memset(&mine, 0, sizeof mine);
  memset(ptr, 0, sizeof ptr);
  memset(lens, 0, sizeof lens);
  result = begin12(c, o, hash, msg, msg_len, sp.random);
  if (result != GTLS_OK) {
    return result;
  }
  /* A server that will ask for a certificate keeps the handshake's bytes
   * from the ClientHello, for the client's CertificateVerify that signs them
   * (RFC 5246 section 7.4.8). */
  if (x->client_auth != GTLS_CLIENT_AUTH_NONE) {
    result = gtls_conn_raw_start(c, msg, msg_len);
    if (result != GTLS_OK) {
      return result; /* the connection has been failed */
    }
  }

  if (c->seam_chain != NULL) {
    chain_ptr = c->seam_chain;
    chain_len = c->seam_chain_len;
    chain_count = c->seam_chain_count;
  } else {
    for (i = 0; i < id->chain_count; i++) {
      ptr[i] = id->chain + off;
      lens[i] = id->chain_len[i];
      off += id->chain_len[i];
    }
    chain_ptr = ptr;
    chain_len = lens;
    chain_count = id->chain_count;
  }
  /* The leaf's staple goes in a CertificateStatus (RFC 6066 section 8), and
   * the ServerHello acknowledges status_request only when one will: the
   * choice comes first. Its room is what the flight leaves: what is queued,
   * the ServerHello at its largest, the Certificate, the request, and what
   * context.c keeps beside a Certificate for the rest. */
  used = c->out[GTLS_EPOCH_INITIAL].len + GTLS_SERVER_HELLO12_MAX +
      gtls_flight_reserve(id->key_kind) + 4u + 3u +
      (x->client_auth != GTLS_CLIENT_AUTH_NONE ? x->cr12_len : 0u);
  for (i = 0; i < chain_count && i < GTLS_CERT_MAX; i++) {
    used += 3u + chain_len[i];
  }
  gtls_staples_choose(c, chain_ptr, chain_len, chain_count,
      c->seam_chain == NULL && id->must_staple, 1,
      used < c->limits.max_output_bytes ? c->limits.max_output_bytes - used : 0, now, staples);

  /* ServerHello. The version is reported from here on, which is what the
   * signing seam reads to know which content it signs. */
  c->version = 0x0303u;
  c->sni_acknowledged = c->client_sni_len != 0 && (c->sni_matched || c->seam_chain != NULL);
  sp.ack_status_request = staples->der[0] != NULL;
  sp.suite = (unsigned)c->suite12;
  sp.point_formats = o->t12.point_formats;
  sp.alpn = c->alpn_selected_len != 0 ? c->alpn_selected : NULL;
  sp.alpn_len = c->alpn_selected_len;
  sp.ack_server_name = c->sni_acknowledged;
  sp.ack_session_ticket = c->ticket12_acked;
  gtls_buf_init(&m, c->allocator, GTLS_SERVER_HELLO12_MAX);
  result = gtls_msg_build_server_hello12(&sp, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* Certificate, and the CertificateStatus when the ServerHello said one
   * follows. */
  gtls_buf_init(&m, c->allocator, c->limits.max_output_bytes);
  result = gtls_msg_build_certificate12(chain_ptr, chain_len, chain_count, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result == GTLS_OK && staples->der[0] != NULL) {
    gtls_buf_init(&m, c->allocator, staples->len[0] + 8u);
    result = gtls_msg_build_certificate_status(staples->der[0], staples->len[0], &m);
    if (result == GTLS_OK) {
      result = emit(c, GTLS_EPOCH_INITIAL, &m);
    }
    gtls_buf_free(&m);
  }
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* ServerKeyExchange: a fresh point on the group, signed with the two
   * randoms (RFC 8422 section 5.4, RFC 5246 section 7.4.3). */
  result = gtls_conn_gen_share(c, c->group, &mine);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  gtls_buf_init(&params, c->allocator, 4u + GTLS_KX_MAX);
  result = gtls_msg_build_ecdh_params((unsigned)c->group, mine.pub, mine.pub_len, &params);
  if (result == GTLS_OK && params.len > GTLS_SKE_SIGNED_MAX - 2u * GTLS_TLS12_RANDOM_LEN) {
    result = GTLS_ERR_INTERNAL; /* a point is at most 97 bytes */
  }
  if (result != GTLS_OK) {
    gtls_buf_free(&params);
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  memcpy(content, c->client_random, GTLS_TLS12_RANDOM_LEN);
  memcpy(content + GTLS_TLS12_RANDOM_LEN, c->server_random, GTLS_TLS12_RANDOM_LEN);
  memcpy(content + 2u * GTLS_TLS12_RANDOM_LEN, params.data, params.len);
  n = 2u * GTLS_TLS12_RANDOM_LEN + params.len;
  result = build_signed(c, k, content, n, &params, &m);
  gtls_buf_free(&params);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }

  /* CertificateRequest (RFC 5246 section 7.4.4), built when the context
   * was: after the ServerKeyExchange, in a full handshake only. */
  if (x->client_auth != GTLS_CLIENT_AUTH_NONE) {
    result = gtls_conn_absorb(c, x->cr12_msg, x->cr12_len);
    if (result == GTLS_OK) {
      result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, x->cr12_msg, x->cr12_len);
    }
    if (result != GTLS_OK) {
      return result; /* either has failed the connection */
    }
    c->cert_requested = 1;
  }

  /* ServerHelloDone. */
  gtls_buf_init(&m, c->allocator, 16u);
  result = gtls_msg_build_server_hello_done(&m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* RFC 5246 section 7.4.6: asked, the client's Certificate comes first. */
  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT12 : GTLS_STATE_S_WAIT_CKE;
  return GTLS_OK;
}

static GTLS_Result send_flight12(GTLS_Conn * c, const Offer * o, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = send_flight12_inner(c, o, msg, msg_len, now, &c->scratch.flight);

  /* The one place the flight's temporaries are wiped, and its staples
   * released, on every path out; what was stapled is reported only for a
   * flight that went out whole. */
  if (result == GTLS_OK) {
    gtls_staples_commit(c, &c->scratch.flight.staples.report);
  }
  gtls_staples_release(c, &c->scratch.flight.staples);
  (void)gsec_wipe(c->scratch.flight.sig, sizeof c->scratch.flight.sig);
  return result;
}

/**
 * The abbreviated TLS 1.2 flight (RFC 5246 section 7.3) under the ticket in
 * c->scratch.opened: a ServerHello that echoes the client's session id (RFC
 * 5077 section 3.4) with the ticket's suite, then this server's
 * ChangeCipherSpec and Finished, queued at the handshake epoch so that the
 * stream puts the ChangeCipherSpec between them. No certificate, no key
 * exchange, no new ticket (no renewal: a renewed ticket would carry a session
 * past the age its first ticket allowed), and no server_name
 * acknowledgement (RFC 6066 section 3). The connection then waits for the
 * client's ChangeCipherSpec and Finished.
 */
static GTLS_Result send_abbreviated12(GTLS_Conn * c, const Offer * o,
    const unsigned char * msg, size_t msg_len) {
  const GTLS_TicketPlain * t = &c->scratch.opened;
  uint32_t suite = t->suite;
  GTLS_Hash hash = GTLS_HASH_NONE;
  GTLS_ServerHello12Params sp;
  GTLS_Buf m;
  GTLS_Result result;

  memset(&sp, 0, sizeof sp);
  c->suite12 = (GTLS_Tls12Suite)suite;
  (void)gtls_tls12_suite_params(suite, &hash, NULL, NULL, NULL);
  result = begin12(c, o, hash, msg, msg_len, sp.random);
  if (result != GTLS_OK) {
    return result;
  }
  c->version = 0x0303u;
  c->resumed = 1;
  c->sni_acknowledged = 0;
  sp.session_id = o->ch.session_id;
  sp.session_id_len = o->ch.session_id_len;
  sp.suite = (unsigned)suite;
  sp.point_formats = o->t12.point_formats;
  sp.alpn = c->alpn_selected_len != 0 ? c->alpn_selected : NULL;
  sp.alpn_len = c->alpn_selected_len;
  gtls_buf_init(&m, c->allocator, 4096u);
  result = gtls_msg_build_server_hello12(&sp, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The keys of the session's master secret and the two new randoms. */
  memcpy(c->sec.master12, t->master, sizeof c->sec.master12);
  result = install_keys12(c, suite);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The server's Finished, over the ClientHello and the ServerHello. */
  result = queue_finished12(c, hash);
  if (result != GTLS_OK) {
    return result;
  }
  c->state = GTLS_STATE_S_WAIT_CCS12;
  return GTLS_OK;
}

/**
 * A ClientHello that settled on TLS 1.2. Nothing of 1.3's applies: nothing
 * is early data, and no session is kept here (no session-id cache). A ticket
 * in session_ticket that resumes gives the abbreviated handshake; otherwise
 * the handshake is the full one, with its session id empty, and with a
 * ticket to come when the client asked for one and this server issues them
 * (a keyring with a key that seals now, and a ticket_count above 0).
 */
static GTLS_Result on_client_hello12(GTLS_Conn * c, const Offer * o,
    const unsigned char * msg, size_t msg_len, int64_t now) {
  const GTLS_Context * x = c->context;
  GTLS_Result result;
  int resume;

  c->early_status = GTLS_EARLY_NONE;
  c->early_skip = 0;
  c->session_id_len = 0;
  result = copy_sni(c, &o->host);
  if (result == GTLS_OK) {
    result = check_server_name(c, o);
  }
  if (result != GTLS_OK) {
    return result;
  }
  /* The ticket's protocol has to be the one this hello selects, so it is
   * selected first, without an alert: a hello that does not resume meets the
   * full handshake's refusals in their own order (choose12 chooses the
   * protocol last). */
  resume = select_alpn(c, o) ? try_resume12(c, o, now) : 0;
  if (resume < 0) {
    result = gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  } else if (resume) {
    choose_identity_by_name(c, o);
    /* The client's identity, if the session had one: reported once the
     * client's Finished has shown it holds the master secret, and the policy
     * callback has seen it again (on_client_finished12). */
    result = gtls_server_resume_identity(c, &c->scratch.opened);
    if (result == GTLS_OK) {
      result = send_abbreviated12(c, o, msg, msg_len);
    }
  }
  /* The one place the opened ticket is released and wiped, on every path out. */
  gtls_ticket_plain_release(c->allocator, &c->scratch.opened);
  (void)gsec_wipe(&c->scratch.opened, sizeof c->scratch.opened);
  (void)gsec_wipe(&c->scratch.keys12, sizeof c->scratch.keys12);
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);
  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);
  if (resume) {
    return result;
  }
  c->ticket12_acked = o->t12.session_ticket && x->ticket_count != 0 &&
      gtls_ticket_sealing_key(x->ticket_keys, x->ticket_key_count, now) != NULL;
  result = choose12(c, o);
  if (result == GTLS_OK) {
    result = send_flight12(c, o, msg, msg_len, now);
  }
  return result;
}

static GTLS_Result send_retry(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, const Offer * o, GTLS_Group group) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  GTLS_ServerHelloParams sp;
  GTLS_Buf m;
  GTLS_Result result;

  memset(&sp, 0, sizeof sp);
  sp.is_hrr = 1;
  sp.session_id = o->ch.session_id;
  sp.session_id_len = o->ch.session_id_len;
  sp.suite = (unsigned)c->suite;
  sp.group = (unsigned)group;
  result = gtls_buf_append(&c->hello, msg, msg_len);
  if (result == GTLS_OK) {
    result = gtls_transcript_init(&c->sec.transcript);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_select(&c->sec.transcript, hash);
  }
  if (result == GTLS_OK) {
    result = gtls_transcript_restart(&c->sec.transcript, hash);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  gtls_buf_init(&m, c->allocator, 4096u);
  result = gtls_msg_build_server_hello(&sp, &m);
  if (result == GTLS_OK) {
    result = emit(c, GTLS_EPOCH_INITIAL, &m);
  }
  gtls_buf_free(&m);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  c->retried = 1;
  c->hrr_group = group;
  c->state = GTLS_STATE_S_WAIT_CH2;
  return GTLS_OK;
}

/**
 * The binder of the identity the server means to resume, over the transcript
 * so far (nothing, or the retry's) and the ClientHello cut before its binders
 * list. A binder that is wrong, or is the wrong length for the PSK, is fatal:
 * whoever sent the ticket did not hold the PSK (section 4.2.11.2).
 */
static GTLS_Result verify_binder(GTLS_Conn * c, const Offer * o, const GTLS_Resume * r,
    const unsigned char * msg) {
  const GTLS_PskEntry * en = &o->psk_offer.entries[r->index];
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  GTLS_Result result;

  result = gtls_binder_transcript(&c->sec.transcript, msg, o->psk_trunc, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_binder_check(hash, r->plain.psk, r->plain.psk_len, c->scratch.th,
        en->binder, en->binder_len, &c->scratch.mac);
  }
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, result == GTLS_ERR_MISMATCH
        ? GTLS_ALERT_DECRYPT_ERROR : GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

/**
 * A TLS 1.3 resumption whose ticket carries the client's identity: once the
 * binder has shown the client holds the PSK, the identity is the
 * connection's, the caller's policy callback sees it again (with the resumed
 * flag, the leaf alone and no path), and then it is reported, before any
 * early data is taken, so that the early data is the identity's. A refusal
 * is fatal (::GTLS_ERR_POLICY, access_denied), as it is after a full
 * handshake. A ticket without an identity changes nothing.
 */
static GTLS_Result resume_identity13(GTLS_Conn * c, GTLS_Resume * r) {
  GTLS_Result result;

  if (!r->plain.identity) {
    return GTLS_OK;
  }
  c->resumed = 1;
  result = gtls_server_resume_identity(c, &r->plain);
  if (result == GTLS_OK) {
    result = gtls_conn_run_peer_policy(c);
    if (result != GTLS_OK) {
      c->cauth = GTLS_CLIENT_AUTH_REFUSED;
      return result;
    }
  }
  if (result == GTLS_OK) {
    c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;
  }
  return result;
}

/**
 * Does this server accept the early data on offer? Yes only when the ClientHello
 * offered it, its PSK was accepted and the binder verified (the caller's
 * position), the context allows it, no HelloRetryRequest was sent, the ticket
 * carries an allowance, the PSK selected is the first one offered, the suite is
 * the ticket's, the ALPN protocol selected is the ticket's (section 4.2.10), and
 * last, the caller's callback says so. That the ticket's age is inside the window was settled in try_resume. The callback
 * is the last because it is the one with a side effect: it is called only for a
 * ticket nothing else rules out, and so only once for it.
 */
static int accept_early(const GTLS_Conn * c, const Offer * o, const GTLS_Resume * r,
    int64_t now) {
  const GTLS_Context * x = c->context;
  const GTLS_PskEntry * en;
  GTLS_EarlyOffer offer;
  int verdict;

  /* Only the first identity may carry early data (section 4.2.10): the client
   * keyed its early records to the first PSK it offered.
   *
   * What is not asked here is settled before this is called, and a test for it
   * would have nothing to fail: a Resume that is not active is all zero, so
   * its allowance (asked below) is 0; a second ClientHello that carries
   * early_data is refused by check_retry, so none gets here after a retry;
   * a context has a replay callback exactly when it has an allowance
   * (gtls_context_new refuses either alone), so asking for the callback is
   * asking for both; and the suite of a resumed handshake is the ticket's
   * (choose pins it, and a retry that names another wipes the Resume). */
  if (!o->early_data || r->index != 0 || x->anti_replay == NULL ||
      r->plain.max_early_data == 0 ||
      r->plain.alpn_len != c->alpn_selected_len ||
      gsec_equal(r->plain.alpn, c->alpn_selected, c->alpn_selected_len) != GSEC_OK) {
    return 0;
  }
  en = &o->psk_offer.entries[r->index];
  memset(&offer, 0, sizeof offer);
  offer.size = sizeof offer;
  if (gsec_sha256(en->identity, en->identity_len, offer.ticket_id) != GSEC_OK) {
    return 0;
  }
  offer.issued = r->plain.issued;
  offer.age_ms = en->age - r->plain.age_add;
  offer.now = now;
  offer.alpn = c->alpn_selected_len != 0 ? c->alpn_selected : NULL;
  offer.alpn_len = c->alpn_selected_len;
  verdict = x->anti_replay(x->anti_replay_user, &offer);
  return verdict == 1;
}

static GTLS_Result on_client_hello_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now, GTLS_Resume * r) {
  const int second = c->state == GTLS_STATE_S_WAIT_CH2;
  Offer o;
  GTLS_Group group = GTLS_GROUP_NONE;
  const GTLS_ClientShare * share = NULL;
  GTLS_Result result;

  result = read_offer(c, msg, msg_len, &o);
  if (result != GTLS_OK) {
    return result;
  }
  if (o.version == 0x0303u) {
    return on_client_hello12(c, &o, msg, msg_len, now);
  }
  if (second) {
    result = check_retry(c, &o, now);
    if (result != GTLS_OK) {
      return result;
    }
    /* The early data came before the retry was answered, so none follows. */
    c->early_skip = 0;
  } else {
    /* Offered and, until accept_early says otherwise, rejected. */
    c->early_status = o.early_data ? GTLS_EARLY_REJECTED : GTLS_EARLY_NONE;
    if (o.early_data && o.psk) {
      c->early_skip = 1;
    }
  }
  /* After the comparison, so a second hello that changed or dropped the name
   * is illegal_parameter under every setting; after the copy, so a refused
   * name can still be read. */
  result = copy_sni(c, &o.host);
  if (result == GTLS_OK) {
    result = check_server_name(c, &o);
  }
  if (result != GTLS_OK) {
    return result;
  }
  memcpy(c->session_id, o.ch.session_id, o.ch.session_id_len);
  c->session_id_len = o.ch.session_id_len;
  result = try_resume(c, &o, now, r);
  if (result != GTLS_OK) {
    return result;
  }
  if (second && r->active && r->plain.suite != (uint32_t)c->suite) {
    /* The retry named a suite and the ticket is for another: the ServerHello
     * must name the retry's, and a PSK of another hash is not used. */
    gtls_ticket_plain_release(c->allocator, &r->plain);
    (void)gsec_wipe(r, sizeof *r);
  }
  result = choose(c, &o, second, r, &group, &share);
  if (result != GTLS_OK) {
    return result;
  }
  if (share == NULL) {
    return send_retry(c, msg, msg_len, &o, group);
  }
  if (!second) {
    result = gtls_transcript_init(&c->sec.transcript);
    if (result == GTLS_OK) {
      result = gtls_transcript_select(&c->sec.transcript,
          gtls_suite_hash((uint32_t)c->suite));
    }
    if (result != GTLS_OK) {
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
  }
  /* The binder covers the transcript before this hello and the hello without
   * its binders, so it is checked before the hello is absorbed. */
  if (r->active) {
    result = verify_binder(c, &o, r, msg);
    if (result == GTLS_OK) {
      result = resume_identity13(c, r);
    }
    if (result != GTLS_OK) {
      return result;
    }
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (accept_early(c, &o, r, now)) {
    uint32_t cap = r->plain.max_early_data < c->context->max_early_data
        ? r->plain.max_early_data : c->context->max_early_data;

    c->early_status = GTLS_EARLY_ACCEPTED;
    c->early_skip = 0; /* the records that follow are opened, not skipped */
    c->early_max = cap;
    c->early_in.max = cap;
    result = gtls_buf_reserve(&c->early_in, cap); /* once: taking early records never allocates */
    if (result != GTLS_OK) {
      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
    return send_flight(c, &o, r, group, share, 1, now);
  }
  return send_flight(c, &o, r, group, share, 0, now);
}

static GTLS_Result on_client_hello(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Resume * r = &c->scratch.resume;
  GTLS_Result result;

  memset(r, 0, sizeof *r);
  result = on_client_hello_inner(c, msg, msg_len, now, r);
  /* The one place what the tickets gave is released and wiped, on every path
   * out (an identity the connection took is no longer r's). */
  gtls_ticket_plain_release(c->allocator, &r->plain);
  (void)gsec_wipe(r, sizeof *r);
  return result;
}

/**
 * The client's identity, into the state of a ticket c->scratch.issue is
 * becoming: nothing for a connection whose client is not AUTHENTICATED (an
 * ordinary ticket); for one that is, the leaf, the earliest notAfter on its
 * path, the policy set and this server's configuration fingerprint, from the
 * full handshake's checks or the ticket it resumed. 0 when an authenticated
 * client has no path to bound it (a test's verdict stood in for the check,
 * or the path's notAfter could not be read):
 * then no ticket is issued, since one without the identity would resume the
 * client as anonymous. When there is a revocation to seal (a configured
 * check, or one that decided anything from a staple) the identity carries
 * the check's bound and the path's identifiers too (revocation.c), and 0
 * when there are none (a configured check that has not run, or a
 * certificate that could not be identified): never sealed without them.
 */
static int ticket_identity(const GTLS_Conn * c, GTLS_TicketPlain * p) {
  if (c->cauth != GTLS_CLIENT_AUTH_AUTHENTICATED) {
    return 1;
  }
  if ((!c->peer_not_after_known && !c->peer_from_ticket) || c->leaf == NULL) {
    return 0;
  }
  if ((c->context->rev_configured && !c->rev_ready) ||
      (c->rev_seals && (c->rev_unidentified || c->rev_id_count == 0))) {
    return 0;
  }
  p->identity = 1;
  p->not_after = c->peer_not_after;
  memcpy(p->fingerprint, c->context->cauth_fp, sizeof p->fingerprint);
  p->policies = c->peer_policies;
  p->leaf = c->leaf;
  p->leaf_len = c->leaf_len;
  if (c->rev_seals) {
    p->rev = 1;
    p->rev_bound = c->rev_bound;
    p->rev_ids = c->rev_ids;
    p->rev_id_count = c->rev_id_count;
  }
  return 1;
}

/**
 * Seal c->scratch.issue under a fresh nonce, into c->scratch.ticket_wire or,
 * for a ticket with a client's identity that is longer, into a block of its
 * own (*@p wire and *@p wire_len say which; drop_wire wipes and frees it).
 * GTLS_ERR_LIMIT for a ticket longer than this connection's ticket limit,
 * before anything is drawn or sealed, or than a NewSessionTicket can carry
 * (gtls_ticket_seal's refusal, for a limit above 65535): the caller withholds
 * it. The caller wipes the plaintext and the nonce.
 */
static GTLS_Result seal_ticket(GTLS_Conn * c, int64_t now, size_t * ticket_len,
    unsigned char ** wire, size_t * wire_len) {
  const GTLS_Context * x = c->context;
  const size_t need = gtls_ticket_sealed_len(&c->scratch.issue);
  GTLS_Result result;

  *wire = c->scratch.ticket_wire;
  *wire_len = sizeof c->scratch.ticket_wire;
  if (need > c->limits.max_ticket_bytes) {
    return GTLS_ERR_LIMIT;
  }
  if (need > sizeof c->scratch.ticket_wire) {
    *wire = gcu_allocator_malloc(c->allocator, need);
    if (*wire == NULL) {
      *wire = c->scratch.ticket_wire;
      return GTLS_ERR_OOM;
    }
    *wire_len = need;
  }
  result = gtls_conn_draw(c, c->scratch.iv, sizeof c->scratch.iv);
  if (result == GTLS_OK) {
    result = gtls_ticket_seal(x->ticket_keys, x->ticket_key_count, now, c->scratch.iv,
        &c->scratch.issue, *wire, need, ticket_len, &c->scratch.ticket);
  }
  return result;
}

/** Wipe the ticket seal_ticket made, and free its block when it had one. */
static void drop_wire(GTLS_Conn * c, unsigned char * wire, size_t len) {
  if (wire != c->scratch.ticket_wire) {
    (void)gsec_wipe(wire, len);
    gcu_allocator_free(c->allocator, wire);
  }
  (void)gsec_wipe(c->scratch.ticket_wire, sizeof c->scratch.ticket_wire);
}

/**
 * Send the tickets (section 4.6.1): each stands for its own PSK, derived from
 * the resumption master secret and a nonce of its own, sealed with the state
 * a resumption needs. They go out under the application keys, queued at that
 * epoch. A server with no key valid now sends none, nor does one whose
 * ticket_count is 0, nor one whose client's last hello listed no psk_dhe_ke
 * mode: this server resumes with psk_dhe_ke alone, and RFC 8446 section
 * 4.2.9 says not to send a ticket the client cannot use under the modes it
 * advertised.
 *
 * A ticket of a session whose client was authenticated carries the client's
 * identity (ticket_identity). One longer than this connection's
 * max_ticket_bytes (or than a NewSessionTicket carries), which only a client
 * certificate makes, is withheld: none is sent, the connection goes on, and
 * ::gtls_conn_ticket_withheld says so. Tickets are optional (section 4.6.1).
 */
GTLS_Result gtls_server_issue_tickets(GTLS_Conn * c, int64_t now) {
  const GTLS_Context * x = c->context;
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  unsigned i;

  if (c->version == 0x0303u) {
    return GTLS_ERR_INVALID; /* 1.2 issues its one ticket in the handshake */
  }
  if (x->ticket_count == 0 || !c->tickets_wanted ||
      gtls_ticket_sealing_key(x->ticket_keys, x->ticket_key_count, now) == NULL) {
    return GTLS_OK;
  }
  if (!c->sec.schedule.has_res) {
    /* Reached only after the client's Finished, which kept the secret. */
    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
  for (i = 0; i < x->ticket_count; i++) {
    GTLS_TicketPlain * p = &c->scratch.issue;
    GTLS_NewSessionTicket t;
    /* Every ticket of a connection has a nonce of its own (section 4.6.1),
     * those issued after a post-handshake authentication included: a count,
     * one byte up to 255 and two bytes after, so no two are the same
     * string. */
    unsigned char nonce[2];
    size_t nonce_len = c->tickets_issued < 256u ? 1u : 2u;
    unsigned char * wire = c->scratch.ticket_wire;
    size_t wire_len = sizeof c->scratch.ticket_wire;
    size_t ticket_len = 0;
    int withheld = 0;
    GTLS_Buf m;
    GTLS_Result result;

    if (c->tickets_issued > 0xffffu) {
      /* At most the handshake's tickets and one more set, after the one
       * post-handshake authentication a connection can make: 510. */
      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
    }
    memset(p, 0, sizeof *p);
    if (!ticket_identity(c, p)) {
      c->ticket_withheld = 1;
      return GTLS_OK;
    }
    memset(&t, 0, sizeof t);
    p->version = 0x0304u;
    p->suite = (uint32_t)c->suite;
    p->psk_len = hlen;
    if (nonce_len == 1u) {
      nonce[0] = (unsigned char)c->tickets_issued;
    } else {
      nonce[0] = (unsigned char)(c->tickets_issued >> 8);
      nonce[1] = (unsigned char)c->tickets_issued;
    }
    result = gtls_resumption_psk(hash, c->sec.schedule.res, nonce, nonce_len, p->psk);
    if (result == GTLS_OK) {
      result = gtls_conn_draw(c, c->scratch.age, sizeof c->scratch.age);
    }
    if (result == GTLS_OK) {
      p->age_add = ((uint32_t)c->scratch.age[0] << 24) | ((uint32_t)c->scratch.age[1] << 16) |
          ((uint32_t)c->scratch.age[2] << 8) | c->scratch.age[3];
      p->issued = now;
      p->lifetime = x->ticket_lifetime;
      p->max_early_data = x->max_early_data;
      memcpy(p->alpn, c->alpn_selected, c->alpn_selected_len);
      p->alpn_len = c->alpn_selected_len;
      if (c->client_sni_len != 0) {
        memcpy(p->sni, c->client_sni, c->client_sni_len);
      }
      p->sni_len = c->client_sni_len;
      result = seal_ticket(c, now, &ticket_len, &wire, &wire_len);
      withheld = result == GTLS_ERR_LIMIT;
    }
    if (result == GTLS_OK) {
      t.lifetime = p->lifetime;
      t.age_add = p->age_add;
      t.early_data = p->max_early_data != 0;
      t.max_early_data = p->max_early_data;
      t.nonce = nonce;
      t.nonce_len = nonce_len;
      t.ticket = wire;
      t.ticket_len = ticket_len;
      gtls_buf_init(&m, c->allocator, 4096u + ticket_len);
      result = gtls_msg_build_new_session_ticket(&t, &m);
      if (result == GTLS_OK) {
        result = gtls_conn_queue(c, GTLS_EPOCH_APPLICATION, m.data, m.len);
      }
      gtls_buf_free(&m);
    }
    (void)gsec_wipe(p, sizeof *p);
    drop_wire(c, wire, wire_len);
    (void)gsec_wipe(c->scratch.iv, sizeof c->scratch.iv);
    (void)gsec_wipe(c->scratch.age, sizeof c->scratch.age);
    if (withheld) {
      /* Every ticket of this connection is as long: none is sent. */
      c->ticket_withheld = 1;
      return GTLS_OK;
    }
    if (result != GTLS_OK) {
      return c->state == GTLS_STATE_FAILED ? result
          : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
    }
    c->tickets_issued++;
  }
  return GTLS_OK;
}

/**
 * EndOfEarlyData ends the early records (section 4.5). It joins the transcript
 * the client's Finished covers; after it the keys are the handshake keys, so
 * nothing more is accepted under the early one.
 */
static GTLS_Result on_end_of_early_data(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  GTLS_Result result = gtls_msg_parse_end_of_early_data(msg + 4, msg_len - 4u);

  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The early key has done its work: nothing is read under it again. */
  (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);
  c->sec.schedule.has_e = 0;
  (void)gsec_wipe(&c->sec.rd, sizeof c->sec.rd);
  (void)gsec_wipe(c->sec.rd_secret, sizeof c->sec.rd_secret);
  c->rd_epoch = GTLS_EPOCH_INITIAL;
  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT : GTLS_STATE_S_WAIT_FIN;
  return GTLS_OK;
}

static GTLS_Result on_client_finished_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Hash hash = gtls_suite_hash((uint32_t)c->suite);
  size_t hlen = gtls_hash_len(hash);
  const unsigned char * got = NULL;
  GTLS_Result result;

  result = gtls_msg_parse_finished(msg + 4, msg_len - 4u, hlen, &got);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_finished_check(hash, c->sec.schedule.c_hs, c->scratch.th, got, hlen,
        &c->scratch.mac);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, result == GTLS_ERR_FINISHED
        ? GTLS_ALERT_DECRYPT_ERROR : GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  /* The resumption secret is over the transcript through the client's Finished. */
  if (result == GTLS_OK) {
    result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  }
  if (result == GTLS_OK) {
    result = gtls_schedule_keep_resumption(&c->sec.schedule, c->scratch.th);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* The client's certificate is trusted now, its Finished included, and the
   * caller's policy has the last word on it. Its revocation check may
   * suspend the handshake for evidence the caller fetches: then no ticket
   * goes out, and the connection is not connected, until the verdict is in
   * (the rest runs when it resumes). */
  result = gtls_server_finish_client_auth(c, now, GTLS_REV_SERVER13);
  if (result != GTLS_OK) {
    return result;
  }
  if (gtls_conn_suspended(c)) {
    return GTLS_OK;
  }
  c->state = GTLS_STATE_CONNECTED;
  return gtls_server_issue_tickets(c, now);
}

static GTLS_Result on_client_finished(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = on_client_finished_inner(c, msg, msg_len, now);

  /* The one place the hash is wiped, on every path out. */
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  return result;
}

GTLS_Result gtls_server13_after_revocation(GTLS_Conn * c, int64_t now) {
  GTLS_Result result = gtls_server_accept_client(c);

  if (result == GTLS_OK) {
    c->state = GTLS_STATE_CONNECTED;
    result = gtls_server_issue_tickets(c, now);
  }
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  return result;
}

/* ------------------------------------------------- TLS 1.2: the client's flight */

/**
 * ClientKeyExchange (RFC 8422 section 5.7): the client's point on the group
 * of the ServerKeyExchange, whole and uncompressed. Then the premaster
 * secret, the master secret over the session hash (RFC 7627 section 4), and
 * the record keys of both directions. The read keys are used once the
 * client's ChangeCipherSpec has come; the write keys once this server's has
 * gone, after the client's Finished.
 */
static GTLS_Result on_client_key_exchange_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  GTLS_Hash hash = hash12(c);
  uint32_t suite = (uint32_t)c->suite12;
  const unsigned char * point = NULL;
  size_t point_len = 0;
  GTLS_Result result;

  result = gtls_msg_parse_client_key_exchange(msg + 4, msg_len - 4u, &point, &point_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  if ((c->group == GTLS_GROUP_X25519 && point_len != 32u) ||
      (c->group == GTLS_GROUP_SECP256R1 && (point_len != 65u || point[0] != 4u)) ||
      (c->group == GTLS_GROUP_SECP384R1 && (point_len != 97u || point[0] != 4u))) {
    return gtls_conn_illegal(c);
  }
  result = gtls_conn_shared_secret(c, c->group, point, point_len, c->sec.pms12,
      &c->sec.pms12_len);
  gtls_conn_wipe_kx(c);
  if (result != GTLS_OK) {
    return gtls_conn_illegal(c); /* not a point, or one of small order */
  }
  result = gtls_conn_absorb(c, msg, msg_len);
  if (result != GTLS_OK) {
    return result; /* the connection has been failed */
  }
  /* The session hash is the transcript through ClientKeyExchange, a
   * client's Certificate included (RFC 7627 section 3). */
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_tls12_master_secret_in(hash, c->sec.pms12, c->sec.pms12_len, c->scratch.th,
        c->sec.master12, &c->scratch.prf12);
  }
  (void)gsec_wipe(c->sec.pms12, sizeof c->sec.pms12);
  c->sec.pms12_len = 0;
  if (result == GTLS_OK) {
    result = install_keys12(c, suite);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  /* A client that sent a chain proves it holds the key next (RFC 5246
   * section 7.4.8); a ChangeCipherSpec in its place is unexpected. */
  c->state = c->cert_requested && c->peer != NULL ? GTLS_STATE_S_WAIT_CV12
                                                  : GTLS_STATE_S_WAIT_CCS12;
  return GTLS_OK;
}

static GTLS_Result on_client_key_exchange(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len) {
  GTLS_Result result = on_client_key_exchange_inner(c, msg, msg_len);

  /* The one place the temporaries of the handler are wiped, on every path out. */
  (void)gsec_wipe(&c->scratch.keys12, sizeof c->scratch.keys12);
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  return result;
}

/**
 * The one NewSessionTicket of a full TLS 1.2 handshake whose ServerHello
 * acknowledged session_ticket (RFC 5077 section 3.3): a ticket sealing this
 * session's suite, master secret, server_name and ALPN protocol, with a
 * lifetime hint of ::GTLS_ContextConfig::ticket_lifetime, queued in the
 * clear ahead of the ChangeCipherSpec and absorbed into the transcript the
 * server's Finished covers. A session whose client was authenticated seals
 * the client's identity (ticket_identity). A ticket that cannot be sealed
 * now (the key ran out since the ClientHello) is sent empty, which RFC 5077
 * allows once the extension is acknowledged; so is one over this
 * connection's ticket limit, which only a client certificate makes, and one
 * whose identity has no path to bound it, and those are reported by
 * ::gtls_conn_ticket_withheld.
 */
static GTLS_Result send_ticket12(GTLS_Conn * c, int64_t now) {
  const GTLS_Context * x = c->context;
  GTLS_TicketPlain * p = &c->scratch.issue;
  unsigned char * wire = c->scratch.ticket_wire;
  size_t wire_len = sizeof c->scratch.ticket_wire;
  size_t ticket_len = 0;
  GTLS_Buf m;
  GTLS_Result result = GTLS_OK;

  memset(p, 0, sizeof *p);
  if (!ticket_identity(c, p)) {
    c->ticket_withheld = 1;
  } else if (gtls_ticket_sealing_key(x->ticket_keys, x->ticket_key_count, now) != NULL) {
    p->version = 0x0303u;
    p->suite = (uint32_t)c->suite12;
    memcpy(p->master, c->sec.master12, sizeof p->master);
    p->ems = 1;
    p->issued = now;
    p->lifetime = x->ticket_lifetime;
    memcpy(p->alpn, c->alpn_selected, c->alpn_selected_len);
    p->alpn_len = c->alpn_selected_len;
    if (c->client_sni_len != 0) {
      memcpy(p->sni, c->client_sni, c->client_sni_len);
    }
    p->sni_len = c->client_sni_len;
    result = seal_ticket(c, now, &ticket_len, &wire, &wire_len);
    if (result == GTLS_ERR_LIMIT) {
      result = GTLS_OK; /* sent empty */
      ticket_len = 0;
      c->ticket_withheld = 1;
    }
  }
  if (result == GTLS_OK) {
    gtls_buf_init(&m, c->allocator, 16u + ticket_len);
    result = gtls_msg_build_new_session_ticket12(x->ticket_lifetime, wire, ticket_len, &m);
    if (result == GTLS_OK) {
      result = emit(c, GTLS_EPOCH_INITIAL, &m);
    }
    gtls_buf_free(&m);
  }
  (void)gsec_wipe(p, sizeof *p);
  drop_wire(c, wire, wire_len);
  (void)gsec_wipe(c->scratch.iv, sizeof c->scratch.iv);
  if (result != GTLS_OK) {
    return c->state == GTLS_STATE_FAILED ? result
        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

/**
 * The client's Finished, read under its keys. After a full handshake, this
 * server's own follows (after a NewSessionTicket when one was promised):
 * queued at the handshake epoch, behind which the stream sends
 * ChangeCipherSpec, and sealed under the server's keys. After an abbreviated
 * one this server's went first, and the handshake is done. Either way the
 * master secret is not kept: a ticket has its own copy.
 */
static GTLS_Result server12_after_check(GTLS_Conn * c, int64_t now);

static GTLS_Result on_client_finished12_inner(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Hash hash = hash12(c);
  const unsigned char * verify = NULL;
  GTLS_Result result;

  result = gtls_msg_parse_finished(msg + 4, msg_len - 4u, GTLS_TLS12_VERIFY_LEN, &verify);
  if (result != GTLS_OK) {
    return gtls_conn_fail_parse(c, result);
  }
  /* Over the transcript through ClientKeyExchange (or a client's
   * CertificateVerify after it), or, resuming, through the server's
   * Finished. */
  result = gtls_transcript_snapshot(&c->sec.transcript, hash, c->scratch.th);
  if (result == GTLS_OK) {
    result = gtls_tls12_finished_check(hash, c->sec.master12, 1, c->scratch.th, verify,
        GTLS_TLS12_VERIFY_LEN, &c->scratch.prf12);
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, result == GTLS_ERR_FINISHED
        ? GTLS_ALERT_DECRYPT_ERROR : GTLS_ALERT_INTERNAL_ERROR);
  }
  result = gtls_transcript_update(&c->sec.transcript, msg, msg_len);
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (c->resumed) {
    (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);
    if (c->peer_from_ticket) {
      /* The session's client identity: the client's Finished has shown it
       * holds the session's master secret, and the caller's policy has the
       * last word on the identity again, with the resumed flag. */
      result = gtls_conn_run_peer_policy(c);
      if (result != GTLS_OK) {
        c->cauth = GTLS_CLIENT_AUTH_REFUSED;
        return result;
      }
      c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;
    }
    c->state = GTLS_STATE_CONNECTED;
    return GTLS_OK;
  }
  /* The client's certificate is trusted now, its Finished included, and the
   * caller's policy has the last word on it, before anything of this
   * server's follows. Its revocation check may suspend the handshake for
   * evidence the caller fetches: then nothing of this server's goes out
   * until the verdict is in (the rest runs when it resumes). */
  result = gtls_server_finish_client_auth(c, now, GTLS_REV_SERVER12);
  if (result != GTLS_OK || gtls_conn_suspended(c)) {
    return result;
  }
  return server12_after_check(c, now);
}

/**
 * The client's Finished has verified and its chain passed: the ticket when
 * one was promised, and this server's Finished.
 */
static GTLS_Result server12_after_check(GTLS_Conn * c, int64_t now) {
  GTLS_Hash hash = hash12(c);
  GTLS_Result result;

  if (c->ticket12_acked) {
    result = send_ticket12(c, now);
    if (result != GTLS_OK) {
      return result; /* the connection has been failed */
    }
  }
  /* The server's, over the transcript through the client's Finished (and
   * the NewSessionTicket). */
  result = queue_finished12(c, hash);
  (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);
  if (result != GTLS_OK) {
    return result;
  }
  c->state = GTLS_STATE_CONNECTED;
  return GTLS_OK;
}

/** The temporaries of the client's Finished's handler, wiped on every path out. */
static void client_finished12_wipe(GTLS_Conn * c) {
  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);
  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);
  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);
}

static GTLS_Result on_client_finished12(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  GTLS_Result result = on_client_finished12_inner(c, msg, msg_len, now);

  /* The one place the temporaries of the handler are wiped, on every path out. */
  client_finished12_wipe(c);
  return result;
}

GTLS_Result gtls_server12_after_revocation(GTLS_Conn * c, int64_t now) {
  GTLS_Result result = gtls_server_accept_client(c);

  if (result == GTLS_OK) {
    result = server12_after_check(c, now);
  }
  client_finished12_wipe(c);
  return result;
}

/**
 * A handshake message on a connected 1.2 connection. A ClientHello asks to
 * renegotiate, which this server never does: it is answered with a warning
 * no_renegotiation, the alert RFC 5246 section 7.2.2 defines for a server
 * answering a ClientHello after the handshake (refusing to renegotiate at
 * all is what RFC 5746 sections 4.3 and 5 recommend), and
 * discarded unread, so many times and no more, since each costs its sender
 * nothing. Anything else is unexpected.
 */
static GTLS_Result on_post_handshake12(GTLS_Conn * c, unsigned type) {
  if (type != GTLS_HS_CLIENT_HELLO) {
    return gtls_conn_unexpected(c);
  }
  if (++c->renegotiations > c->limits.max_renegotiations) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  return gtls_stream_refuse_renegotiation(c);
}

GTLS_Result gtls_server_on_message(GTLS_Conn * c, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  unsigned type = msg[0];

  switch (c->state) {
    case GTLS_STATE_S_WAIT_CH:
    case GTLS_STATE_S_WAIT_CH2:
      if (type != GTLS_HS_CLIENT_HELLO) {
        return gtls_conn_unexpected(c);
      }
      return on_client_hello(c, msg, msg_len, now);
    case GTLS_STATE_S_WAIT_EOED:
      if (type != GTLS_HS_END_OF_EARLY_DATA) {
        return gtls_conn_unexpected(c);
      }
      return on_end_of_early_data(c, msg, msg_len);
    case GTLS_STATE_S_WAIT_CERT:
      if (type != GTLS_HS_CERTIFICATE) {
        return gtls_conn_unexpected(c);
      }
      return gtls_server_on_client_certificate(c, msg, msg_len, now);
    case GTLS_STATE_S_WAIT_CV:
      if (type != GTLS_HS_CERTIFICATE_VERIFY) {
        return gtls_conn_unexpected(c);
      }
      return gtls_server_on_client_certificate_verify(c, msg, msg_len);
    case GTLS_STATE_S_WAIT_FIN:
      if (type != GTLS_HS_FINISHED) {
        return gtls_conn_unexpected(c);
      }
      return on_client_finished(c, msg, msg_len, now);
    case GTLS_STATE_S_WAIT_CERT12:
      if (type != GTLS_HS_CERTIFICATE) {
        /* RFC 5246 section 7.4.6: asked, the client answers with a
         * Certificate, empty or not, before anything else. */
        return gtls_conn_unexpected(c);
      }
      return gtls_server_on_client_certificate12(c, msg, msg_len, now);
    case GTLS_STATE_S_WAIT_CKE:
      if (type != GTLS_HS_CLIENT_KEY_EXCHANGE) {
        /* A Certificate where none was asked for, or a second one; a
         * CertificateVerify ahead of the ClientKeyExchange. */
        return gtls_conn_unexpected(c);
      }
      return on_client_key_exchange(c, msg, msg_len);
    case GTLS_STATE_S_WAIT_CV12:
      if (type != GTLS_HS_CERTIFICATE_VERIFY) {
        return gtls_conn_unexpected(c);
      }
      return gtls_server_on_client_certificate_verify12(c, msg, msg_len);
    case GTLS_STATE_S_WAIT_FIN12:
      if (type != GTLS_HS_FINISHED) {
        return gtls_conn_unexpected(c);
      }
      return on_client_finished12(c, msg, msg_len, now);
    case GTLS_STATE_CONNECTED:
      /* Only a 1.2 connection comes here connected; 1.3's are read in client.c. */
      return on_post_handshake12(c, type);
    case GTLS_STATE_S_WAIT_CCS12:
      /* The client's ChangeCipherSpec comes next, not a message. */
      return gtls_conn_unexpected(c);
    default:
      break;
  }
  return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
}

/* ---------------------------------------------------------------- accessors */

GTLS_Result gtls_conn_server_name(const GTLS_Conn * c, const unsigned char ** name,
    size_t * len) {
  if (c == NULL || name == NULL || len == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* A name refused by the server-name settings stays readable, to log. */
  if (c->state == GTLS_STATE_FAILED && c->failure != GTLS_ERR_SERVER_NAME) {
    return GTLS_ERR_FAILED;
  }
  if (c->role != GTLS_ROLE_SERVER) {
    return GTLS_ERR_INVALID;
  }
  *name = c->client_sni;
  *len = c->client_sni_len;
  return GTLS_OK;
}

GTLS_Result gtls_conn_identity(const GTLS_Conn * c, size_t * index) {
  if (c == NULL || index == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->role != GTLS_ROLE_SERVER) {
    return GTLS_ERR_INVALID;
  }
  if (c->state != GTLS_STATE_S_WAIT_FIN && c->state != GTLS_STATE_S_WAIT_EOED &&
      c->state != GTLS_STATE_S_WAIT_CERT && c->state != GTLS_STATE_S_WAIT_CV &&
      c->state != GTLS_STATE_S_WAIT_CKE && c->state != GTLS_STATE_S_WAIT_CCS12 &&
      c->state != GTLS_STATE_S_WAIT_FIN12 && c->state != GTLS_STATE_S_WAIT_CERT12 &&
      c->state != GTLS_STATE_S_WAIT_CV12 && c->state != GTLS_STATE_CONNECTED) {
    return GTLS_ERR_INVALID; /* not chosen yet */
  }
  *index = c->identity_index;
  return GTLS_OK;
}

GTLS_Result gtls_conn_local_certificate(const GTLS_Conn * c,
    const unsigned char ** der, size_t * len) {
  size_t index = 0;
  GTLS_Result result;

  if (der == NULL || len == NULL) {
    return GTLS_ERR_INVALID;
  }
  /* The identity accessor decides which states answer, so that the two can
   * never disagree about which identity this connection has. */
  result = gtls_conn_identity(c, &index);
  if (result != GTLS_OK) {
    return result;
  }
  /* The connection's own context, never one swapped in after it was made:
   * the context outlives the connection, so the pointer does too. */
  *der = c->context->identities[index].chain;
  *len = c->context->identities[index].chain_len[0];
  return GTLS_OK;
}
