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
 * The revocation check of the peer's validated path, both versions and both
 * roles: the staples kept, the call to ::gcert_revocation_check_path once
 * the peer has proven possession of its key, must-staple (RFC 7633 section
 * 4.3.3, enforced on a server's leaf only), the verdict's result and alert,
 * the report ::gtls_conn_revocation gives, and the suspension for evidence
 * the caller fetches (conn.h): the wants, the answers, and the resume that
 * runs the check again with them and goes on; and, after a refusal on old
 * evidence, what to fetch and the store's taking of it. Nothing is fetched
 * here.
 */

#include <ghoti.io/tls/macros.h>

#include "../core/core_internal.h"
#include "client_internal.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

/* A validated path is at most the intermediates a GCERT_Chain holds, the
 * leaf and the anchor, which is what the path check takes. */
#define REV_PATH_MAX (GCERT_X509_CHAIN_MAX + 2u)
/* What a check can name to fetch: three for each certificate but the anchor
 * (GCERT_RevocationResult::targets), and as many answers back. A second
 * suspension asks for fewer, and the last check takes the answers of both. */
#define REV_WANTS_MAX (3u * (REV_PATH_MAX - 1u))
#define REV_ANSWERS_MAX (2u * REV_WANTS_MAX)
_Static_assert(REV_ANSWERS_MAX <= GCERT_REVOCATION_ANSWERS_MAX, "every want's answer can be passed back");

_Static_assert(REV_PATH_MAX <= GTLS_REVOCATION_OUTCOMES_MAX, "a path fits the report");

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

int gtls_cert_must_staple(const GCERT_X509 * cert) {
  size_t cursor = 0;
  uint16_t feature = 0;
  GCERT_Result r;

  while ((r = gcert_x509_tls_feature_next(cert, &cursor, &feature)) == GCERT_OK) {
    if (feature == GTLS_EXT_STATUS_REQUEST) {
      return 1;
    }
  }
  return r == GCERT_ERR_FORMAT ? 0 : -1; /* FORMAT is the end of the list */
}

static GTLS_Result from_gcert(GCERT_Result r) {
  return r == GCERT_ERR_OOM ? GTLS_ERR_OOM
      : r == GCERT_ERR_LIMIT ? GTLS_ERR_LIMIT : GTLS_ERR_INTERNAL;
}

/* ------------------------------------------------------------ the path */

/** The peer's validated path, parsed, and the staples placed on it. */
typedef struct RevPath {
  GCERT_X509 * path;
  size_t n;
  GCERT_RevocationAnswer staples[REV_PATH_MAX];
  int stapled[REV_PATH_MAX];
  size_t staple_count;
  int64_t now;                    /* the time the check is for */
} RevPath;

static void rev_path_free(GTLS_Conn * c, RevPath * p) {
  if (p->path != NULL) {
    /* The parsed path holds the signatures' bytes, which TLS 1.3 protected. */
    (void)gsec_wipe(p->path, p->n * sizeof *p->path);
    gcu_allocator_free(c->allocator, p->path);
    p->path = NULL;
  }
}

/** Build the path, leaf first and the anchor last, and place the staples. */
static GTLS_Result rev_path(GTLS_Conn * c, RevPath * p, int64_t now) {
  const GTLS_Context * x = c->context;
  size_t recv[REV_PATH_MAX];
  const unsigned char * der = NULL;
  size_t der_len = 0;
  size_t n;
  size_t i;
  size_t j;

  memset(p, 0, sizeof *p);
  p->now = now;
  if (c->peer_path.mid_count > GCERT_X509_CHAIN_MAX) {
    return GTLS_ERR_INTERNAL;
  }
  n = c->peer_path.mid_count + 2u;
  p->path = gcu_allocator_calloc(c->allocator, n, sizeof *p->path);
  if (p->path == NULL) {
    return GTLS_ERR_OOM;
  }
  p->n = n;
  /* As GTLS_PeerChain::path has it: the chain lists the intermediates from
   * the anchor's side, as indices into the received certificates after the
   * leaf. */
  recv[0] = 0;
  for (i = 0; i < c->peer_path.mid_count; i++) {
    recv[1u + i] = 1u + c->peer_path.mid[c->peer_path.mid_count - 1u - i]; /* the leaf's side first */
  }
  for (i = 0; i + 1u < n; i++) {
    if (recv[i] >= c->peer_count) {
      return GTLS_ERR_INTERNAL;
    }
    der = received(c, recv[i], &der_len);
    if (gcert_x509_parse(der, der_len, &p->path[i]) != GCERT_OK) {
      return GTLS_ERR_INTERNAL; /* it was parsed when the path was built */
    }
  }
  if (gcert_trust_get(x->trust, c->peer_path.anchor, &der, &der_len) != GCERT_OK ||
      gcert_x509_parse(der, der_len, &p->path[n - 1u]) != GCERT_OK) {
    return GTLS_ERR_INTERNAL;
  }
  /* Each staple goes to the path certificate it came with, by the
   * certificate's identity (its DER), so that a chain that repeats a
   * certificate still finds its staple, and a staple on a certificate off
   * the path is ignored. */
  for (i = 0; i + 1u < n; i++) {
    for (j = 0; j < c->peer_count; j++) {
      const unsigned char * staple;
      const unsigned char * cert;
      size_t staple_len = 0;
      size_t cert_len = 0;
      GCERT_RevocationAnswer * a;

      staple = staple_of(c, j, &staple_len);
      if (staple == NULL) {
        continue;
      }
      cert = received(c, j, &cert_len);
      if (cert_len != p->path[i].der_len ||
          gsec_equal(cert, p->path[i].der, cert_len) != GSEC_OK) {
        continue;
      }
      a = &p->staples[p->staple_count++];
      a->position = i;
      a->kind = GCERT_EVIDENCE_OCSP;
      a->der = staple;
      a->len = staple_len;
      a->nonce = NULL;
      a->nonce_len = 0;
      p->stapled[i] = 1;
      break;
    }
  }
  return GTLS_OK;
}

/**
 * What the path check is asked over @p p, with @p fetched answers, spending
 * at most @p budget verifications (nonzero). @p policy is what @p in points
 * to for the context's policy.
 */
static void rev_ask(const GTLS_Conn * c, const RevPath * p, const GCERT_RevocationAnswer * fetched,
    size_t fetched_count, uint32_t budget, GCERT_RevocationPolicy * policy,
    GCERT_RevocationCheck * in) {
  const GTLS_Context * x = c->context;

  *policy = x->revocation_policy;
  policy->soft_fail = x->revocation_mode == GTLS_REVOCATION_SOFT;
  memset(in, 0, sizeof *in);
  in->path = p->path;
  in->path_len = p->n;
  in->staples = p->staple_count != 0 ? p->staples : NULL;
  in->staple_count = p->staple_count;
  in->fetched = fetched_count != 0 ? fetched : NULL;
  in->fetched_count = fetched_count;
  in->store = x->revocation_store;
  in->local_responders = x->revocation_responders;
  in->local_count = x->revocation_responder_count;
  in->pool = x->crl_issuer_ptr;
  in->pool_lens = x->crl_issuer_len;
  in->pool_count = x->crl_issuer_count;
  in->policy = policy;
  in->scope = x->revocation_scope == GTLS_REVOCATION_SCOPE_LEAF ? GCERT_SCOPE_LEAF : GCERT_SCOPE_PATH;
  in->max_revocation_checks = budget;
  in->limits = x->has_revocation_limits ? &x->revocation_limits : NULL;
  in->nonce = x->revocation_fetch == GTLS_REVOCATION_FETCH_NONCE;
  /* certificate wipes the result and the memory it keeps when it frees
   * them; the tests that scan freed blocks hold it to that. */
  in->alloc = c->allocator;
}

/** One run of the path check; the arguments are ::rev_ask's. */
static GTLS_Result rev_run(GTLS_Conn * c, const RevPath * p,
    const GCERT_RevocationAnswer * fetched, size_t fetched_count, uint32_t budget,
    int64_t now, GCERT_RevocationResult ** out) {
  GCERT_RevocationCheck in;
  GCERT_RevocationPolicy policy;
  GCERT_Result gr;

  *out = NULL;
  rev_ask(c, p, fetched, fetched_count, budget, &policy, &in);
  gr = gcert_revocation_check_path(&in, now, out);
  if (gr != GCERT_OK) {
    *out = NULL;
    return from_gcert(gr);
  }
  if ((*out)->outcome_count != p->n) {
    gcert_revocation_result_free(*out);
    *out = NULL;
    return GTLS_ERR_INTERNAL;
  }
  return GTLS_OK;
}

/* ------------------------------------------------------------ the verdict */

/** What ::rev_judge decided: go on, suspend for a fetch, or refuse. */
#define REV_GO_ON 0
#define REV_SUSPEND 1
#define REV_REFUSE 2

/**
 * Fill the connection's report from @p r and decide. With @p may_suspend,
 * a path left without usable evidence suspends rather than going on or
 * refusing; a revocation, an unsatisfactory staple, and a must-staple leaf
 * whose staple is absent or unsatisfactory refuse at once, since nothing
 * fetched could change them. On a refusal *@p result and *@p alert say why.
 */
static int rev_judge(GTLS_Conn * c, const RevPath * p, const GCERT_RevocationResult * r,
    int may_suspend, GTLS_Result * result, unsigned * alert) {
  GTLS_RevocationReport * report = c->revocation;
  GCERT_StapleStatus staple = GCERT_STAPLE_USABLE;
  int needs_staple;
  size_t n = p->n;
  size_t i;

  *result = GTLS_OK;
  *alert = GTLS_ALERT_NONE;
  needs_staple = gtls_cert_must_staple(&p->path[0]);
  if (needs_staple < 0) {
    *result = GTLS_ERR_INTERNAL; /* the parser checked the extension whole */
    return REV_REFUSE;
  }
  report->must_staple = needs_staple;
  /* RFC 7633 section 4.2.3 defines the requirement for a server's leaf: a
   * client's that lists status_request is reported, and judged like any
   * other. */
  if (c->role == GTLS_ROLE_SERVER) {
    needs_staple = 0;
  }
  report->count = n;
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
    out->stale = o->stale;
    out->delta_only = o->delta_only;
    out->unread = o->unread;
    out->stapled = i + 1u < n ? p->stapled[i] : 0;
    out->bad_staple = o->bad_staple;
    out->staple_reason = o->staple_reason;
    if (o->status == GCERT_OUTCOME_UNCHECKED && report->summary != GTLS_REVOCATION_BAD_STAPLE) {
      report->summary = GTLS_REVOCATION_PARTLY;
    }
    if (o->bad_staple || o->status == GCERT_OUTCOME_BAD_STAPLE) {
      report->summary = GTLS_REVOCATION_BAD_STAPLE;
    }
  }
  if (needs_staple && r->verdict != GCERT_PATH_REVOKED) {
    /* What the leaf's staple says on its own, whichever source decided the
     * leaf: the check read it with all its evidence, the store's word on a
     * delegated responder included. One the budget cut short already left
     * the leaf unchecked for the limit. One waiting on its responder's own
     * status leaves must-staple unmet even when another source vouched for
     * the leaf, and the leaf's outcome says so. */
    staple = r->outcomes[0].staple_status;
    if (staple == GCERT_STAPLE_PENDING) {
      GTLS_RevocationOutcome * leaf = &report->outcome[0];
      leaf->reason = r->outcomes[0].staple_reason; /* which status it waits on */
      if (report->summary == GTLS_REVOCATION_CHECKED) {
        report->summary = GTLS_REVOCATION_PARTLY;
      }
    }
  }
  /* From the most severe: a revocation anywhere; then an unsatisfactory
   * staple, in every mode (RFC 6066 section 8; a server's alert for a
   * client's is bad_certificate, since RFC 8446 section 6.2 defines
   * bad_certificate_status_response as sent by clients); then a must-staple leaf
   * without a usable staple (RFC 7633 section 4.3.3: the client MUST treat
   * it as a hard failure; section 4.2.3.1's allowance of other means is not
   * taken), whatever else vouched for it, refused as a bad staple when the
   * staple was absent or unsatisfactory; then, in every mode, a certificate
   * that evidence the budget left unread says is revoked. The handshake does
   * not wait for a fetch about any of those: a revocation on evidence that ought
   * to be replaced stands until it has been (rev_keep_refresh).
   * Then, when fetching is on and the check named something to fetch, the
   * suspension: for a certificate with no usable evidence, or a must-staple
   * staple that waits on its responder's status. Otherwise a must-staple
   * staple the budget left unjudged or still waiting is refused as
   * unchecked, and so, under hard fail, is a certificate with no usable
   * evidence. */
  if (r->verdict == GCERT_PATH_REVOKED) {
    *result = GTLS_ERR_CERT_REVOKED;
    *alert = GTLS_ALERT_CERTIFICATE_REVOKED;
  } else if (r->verdict == GCERT_PATH_BAD_STAPLE) {
    *result = GTLS_ERR_CERT_STATUS;
    *alert = c->role == GTLS_ROLE_SERVER ? GTLS_ALERT_BAD_CERTIFICATE
                                         : GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
  } else if (needs_staple && (staple == GCERT_STAPLE_NONE || staple == GCERT_STAPLE_BAD)) {
    *result = GTLS_ERR_CERT_STATUS;
    *alert = GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
  } else if (r->verdict == GCERT_PATH_UNREAD_REVOCATION) {
    /* The budget ran out before evidence that says revoked was read: not
     * shown revoked, and not to be let through for the amount of it. */
    *result = GTLS_ERR_CERT_UNCHECKED;
    *alert = GTLS_ALERT_CERTIFICATE_UNKNOWN;
  } else if (may_suspend && r->target_count != 0 &&
      (r->verdict == GCERT_PATH_UNCHECKED_SOFT || r->verdict == GCERT_PATH_UNCHECKED_HARD ||
          (needs_staple && staple == GCERT_STAPLE_PENDING))) {
    return REV_SUSPEND;
  } else if (needs_staple &&
      (staple == GCERT_STAPLE_UNJUDGED || staple == GCERT_STAPLE_PENDING)) {
    *result = GTLS_ERR_CERT_UNCHECKED;
    *alert = GTLS_ALERT_CERTIFICATE_UNKNOWN;
  } else if (r->verdict == GCERT_PATH_UNCHECKED_HARD) {
    *result = GTLS_ERR_CERT_UNCHECKED;
    *alert = GTLS_ALERT_CERTIFICATE_UNKNOWN;
  } else if (r->verdict != GCERT_PATH_CHECKED && r->verdict != GCERT_PATH_UNCHECKED_SOFT) {
    *result = GTLS_ERR_INTERNAL;
  }
  report->result = *result;
  return *result == GTLS_OK ? REV_GO_ON : REV_REFUSE;
}

/* ------------------------------------------------------ what is sealed */

_Static_assert(REV_PATH_MAX - 1u == GTLS_REV_IDS_MAX, "every certificate of a path but the anchor has its identifier");

/** @p now plus @p seconds, saturating. */
static int64_t rev_later(int64_t now, uint32_t seconds) {
  return now > INT64_MAX - (int64_t)seconds ? INT64_MAX : now + (int64_t)seconds;
}

/** 1 when @p report decided a certificate of @p p but the anchor from evidence. */
static int rev_decided(const RevPath * p, const GTLS_RevocationReport * report) {
  size_t i;

  for (i = 0; i + 1u < p->n && i < report->count; i++) {
    if (report->outcome[i].source != GCERT_SOURCE_NONE) {
      return 1;
    }
  }
  return 0;
}

/**
 * Once the check has let the path through at @p now (the check's time: the
 * resume's after a fetch, and a post-handshake check's own): what a ticket
 * or a session made on this connection seals of it (GTLS_Conn::rev_ready).
 * For a context whose check is not configured and decided nothing (no
 * staple), no bound and no identifiers (a session resumes as before
 * revocation was sealed). Otherwise (GTLS_Conn::rev_seals), the identifier
 * of each certificate but the anchor, and the bound: the earliest time the
 * evidence that found a certificate good stops being fresh, and, when a
 * certificate in scope was left unchecked (soft fail), no later than @p now
 * plus the recheck interval. Evidence with no nextUpdate has an expiry
 * too (certificate gives it thisUpdate plus the policy's max_age); a good
 * outcome with none (expires 0), which certificate does not report, is
 * bounded as an unchecked one rather than not at all. A certificate ::gcert_revocation_id cannot identify
 * leaves the connection nothing resumable to make
 * (GTLS_Conn::rev_unidentified); a failure of the call for want of memory
 * does too, since nothing about the path changes if it is tried again.
 */
static void rev_seal(GTLS_Conn * c, const RevPath * p, const GTLS_RevocationReport * report,
    int64_t now) {
  const GTLS_Context * x = c->context;
  const int64_t recheck = rev_later(now, x->rev_recheck);
  int64_t bound = INT64_MAX;
  int contributed = 0;
  size_t i;

  c->rev_ready = 1;
  c->rev_seals = 0;
  c->rev_unidentified = 0;
  c->rev_id_count = 0;
  memset(c->rev_ids, 0, sizeof c->rev_ids);
  c->rev_bound = INT64_MAX;
  if (!x->rev_configured && !rev_decided(p, report)) {
    return;
  }
  c->rev_seals = 1;
  /* Neither arm can be taken: a validated path (GCERT_Chain) is the leaf,
   * at most GCERT_X509_CHAIN_MAX intermediates and an anchor from the trust
   * store, never the leaf alone, so rev_path makes it mid_count + 2 long
   * and the identifiers fit GTLS_REV_IDS_MAX. Were one taken, nothing
   * resumable is made rather than something sealed short. */
  if (p->n < 2u || p->n - 1u > GTLS_REV_IDS_MAX) {
    c->rev_unidentified = 1;
    return;
  }
  for (i = 0; i + 1u < p->n; i++) {
    if (gcert_revocation_id(&p->path[i], &p->path[i + 1u], &c->rev_ids[i]) != GCERT_OK) {
      c->rev_unidentified = 1;
    }
  }
  c->rev_id_count = p->n - 1u;
  for (i = 0; i + 1u < p->n && i < report->count; i++) {
    const GTLS_RevocationOutcome * o = &report->outcome[i];
    int64_t until;

    if (o->status == GCERT_OUTCOME_NOT_CHECKED) {
      continue; /* outside the check's scope */
    }
    if (o->status != GCERT_OUTCOME_GOOD) {
      until = recheck; /* left unchecked, which only soft fail lets through */
    } else {
      until = o->expires != 0 ? o->expires : recheck; /* defensive: a good outcome always expires */
    }
    if (until < bound) {
      bound = until;
    }
    contributed = 1;
  }
  c->rev_bound = contributed ? bound : recheck;
}

/** Fail the connection on a refusal; a failure of the check itself reports nothing it found. */
static GTLS_Result rev_refuse(GTLS_Conn * c, GTLS_Result result, unsigned alert) {
  if (alert == GTLS_ALERT_NONE) {
    if (c->revocation != NULL) {
      memset(c->revocation, 0, sizeof *c->revocation);
    }
    alert = GTLS_ALERT_INTERNAL_ERROR;
  }
  return gtls_conn_fail(c, result, alert);
}

/* --------------------------------------------------------- the suspension */

/** What a want's answer is, once the caller has handed one in. */
typedef struct RevAnswer {
  unsigned char * der;
  size_t len;
  unsigned kind;
} RevAnswer;

/**
 * A handshake suspended for revocation evidence (GTLS_Conn::rev_wait). The
 * wants point into the result of the check that asked, which owns each
 * target's certificate, request, nonce and URLs, and into the connection's
 * kept chain and the trust store (the issuers); the URLs are this library's
 * copies of the result's, with its own judgment of what is fetchable.
 */
struct GTLS_RevWait {
  unsigned cont;                       /* GTLS_REV_*: how the handshake goes on */
  GCERT_RevocationResult * asked;      /* the result of the check that asked */
  uint32_t spent;                      /* what that check and those before it spent */
  struct GTLS_RevWait * earlier;       /* the first suspension, when this is the second */
  GTLS_RevocationWant * want;
  RevAnswer * answer;
  size_t count;
  size_t answer_bytes;                 /* what the answers copied in hold together */
  GTLS_RevocationUrl * urls;
  size_t url_count;
  unsigned char * msg;                 /* a 1.3 client's copy of the server's Finished */
  size_t msg_len;
};

static void rev_wait_free(GTLS_Conn * c, struct GTLS_RevWait * w) {
  size_t i;

  if (w == NULL) {
    return;
  }
  rev_wait_free(c, w->earlier);
  gcert_revocation_result_free(w->asked); /* wipes the certificates it copied */
  if (w->answer != NULL) {
    for (i = 0; i < w->count; i++) {
      if (w->answer[i].der != NULL) {
        (void)gsec_wipe(w->answer[i].der, w->answer[i].len);
        gcu_allocator_free(c->allocator, w->answer[i].der);
      }
    }
  }
  if (w->want != NULL) {
    (void)gsec_wipe(w->want, w->count * sizeof *w->want);
  }
  gcu_allocator_free(c->allocator, w->want);
  if (w->answer != NULL) {
    (void)gsec_wipe(w->answer, w->count * sizeof *w->answer);
  }
  gcu_allocator_free(c->allocator, w->answer);
  if (w->urls != NULL) {
    (void)gsec_wipe(w->urls, w->url_count * sizeof *w->urls);
  }
  gcu_allocator_free(c->allocator, w->urls);
  if (w->msg != NULL) {
    (void)gsec_wipe(w->msg, w->msg_len);
  }
  gcu_allocator_free(c->allocator, w->msg);
  (void)gsec_wipe(w, sizeof *w);
  gcu_allocator_free(c->allocator, w);
}

void gtls_conn_refresh_drop(GTLS_Conn * c) {
  rev_wait_free(c, c->rev_refresh);
  c->rev_refresh = NULL;
}

void gtls_conn_revocation_drop(GTLS_Conn * c) {
  rev_wait_free(c, c->rev_wait);
  c->rev_wait = NULL;
  /* gtls_buf_free wipes what it frees. */
  gtls_buf_free(&c->held_msg);
  gtls_buf_free(&c->held_rec);
  c->held_charge = 0;
  c->held_mark = 0;
}

int gtls_conn_suspended(const GTLS_Conn * c) {
  /* A post-handshake check's wait suspends no handshake: the connection is
   * connected, and what comes meanwhile is processed as it comes. */
  return c->rev_wait != NULL && c->rev_wait->cont != GTLS_REV_SERVER_PHA;
}

size_t gtls_conn_hold_bound(const GTLS_Conn * c) {
  size_t total = c->limits.max_handshake_total;
  size_t app = c->limits.max_app_buffer;

  return total > SIZE_MAX - app ? SIZE_MAX : total + app;
}

size_t gtls_conn_hold_room(const GTLS_Conn * c) {
  size_t bound = gtls_conn_hold_bound(c);

  /* Each piece is charged at least the framing it comes with (a message
   * feed's five bytes, a record's header), so the framing is at most as
   * much again; and a record whose header has not all come is charged
   * nothing yet. */
  return bound > (SIZE_MAX - GTLS_HOLD_CHARGE_MIN) / 2u ? SIZE_MAX
                                                        : 2u * bound + GTLS_HOLD_CHARGE_MIN;
}

/** Add @p n to what is held, or 0 when that passes the bound. */
static int hold_charge(GTLS_Conn * c, size_t n) {
  size_t bound = gtls_conn_hold_bound(c);

  if (n < GTLS_HOLD_CHARGE_MIN) {
    n = GTLS_HOLD_CHARGE_MIN;
  }
  if (c->held_charge > bound || n > bound - c->held_charge) {
    return 0;
  }
  c->held_charge += n;
  return 1;
}

GTLS_Result gtls_conn_hold(GTLS_Conn * c, unsigned epoch, const unsigned char * data,
    size_t len) {
  unsigned char header[5];
  size_t framing = epoch < GTLS_EPOCH_COUNT ? sizeof header : 0;
  GTLS_Buf * b = epoch < GTLS_EPOCH_COUNT ? &c->held_msg : &c->held_rec;
  GTLS_Result result;

  /* What is held unread is what the handshake and the application buffer
   * would have held had it been read: the payload, not its framing. Past
   * that the peer did nothing wrong; this end cannot wait with more, and
   * says so as for its own output's bound. */
  if (framing != 0 && !hold_charge(c, len)) {
    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_INTERNAL_ERROR);
  }
  if (framing != 0) {
    header[0] = (unsigned char)epoch;
    header[1] = (unsigned char)(len >> 24);
    header[2] = (unsigned char)(len >> 16);
    header[3] = (unsigned char)(len >> 8);
    header[4] = (unsigned char)len;
    result = gtls_buf_append(b, header, sizeof header);
    if (result == GTLS_OK) {
      result = gtls_buf_append(b, data, len);
    }
  } else {
    result = gtls_buf_append(b, data, len);
    /* Each record is charged its payload once its header has all come. */
    while (result == GTLS_OK && c->held_mark <= b->len &&
        b->len - c->held_mark >= GTLS_RECORD_HEADER) {
      const unsigned char * h = b->data + c->held_mark;
      size_t payload = ((size_t)h[3] << 8) | h[4];

      if (!hold_charge(c, payload)) {
        result = GTLS_ERR_LIMIT;
      }
      c->held_mark += GTLS_RECORD_HEADER + payload;
    }
  }
  if (result != GTLS_OK) {
    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);
  }
  return GTLS_OK;
}

/** 1 for a URL whose scheme is `http:`, without regard to case. */
static int http_url(const char * url, size_t len) {
  static const char scheme[] = "http:";
  size_t i;

  if (len < sizeof scheme - 1u) {
    return 0;
  }
  for (i = 0; i + 1u < sizeof scheme; i++) {
    char ch = url[i];

    if (ch >= 'A' && ch <= 'Z') {
      ch = (char)(ch - 'A' + 'a');
    }
    if (ch != scheme[i]) {
      return 0;
    }
  }
  return 1;
}

/** 1 for a URL that serves a CRL, complete or delta. */
static int crl_url(const GCERT_RevocationUrl * url) {
  return url->kind == GCERT_URL_CRL || url->kind == GCERT_URL_DELTA_CRL;
}

/**
 * Whether @p t, which the check after @p earlier's answers names, is asked for
 * in a second suspension: a path certificate that an OCSP answer was fetched
 * for, still left unchecked, with somewhere to get its CRL.
 */
static int follow_up(const struct GTLS_RevWait * earlier, const GCERT_RevocationResult * r,
    const GCERT_RevocationTarget * t) {
  size_t i;
  size_t k;

  if (t->depth != 0 || t->position >= r->outcome_count ||
      r->outcomes[t->position].status == GCERT_OUTCOME_GOOD ||
      r->outcomes[t->position].status == GCERT_OUTCOME_REVOKED) {
    return 0;
  }
  for (i = 0; i < earlier->count; i++) {
    if (earlier->want[i].depth == 0 && earlier->want[i].position == t->position &&
        earlier->want[i].state == GTLS_FETCH_ANSWERED &&
        earlier->answer[i].kind == GCERT_EVIDENCE_OCSP) {
      for (k = 0; k < t->url_count; k++) {
        if (crl_url(&t->urls[k])) {
          return 1;
        }
      }
    }
  }
  return 0;
}

/** How many of @p r's targets a second suspension after @p w would ask for. */
static size_t follow_ups(const struct GTLS_RevWait * w, const GCERT_RevocationResult * r) {
  size_t n = 0;
  size_t i;

  for (i = 0; i < r->target_count; i++) {
    n += (size_t)follow_up(w, r, &r->targets[i]);
  }
  return n;
}

/**
 * The wants from @p r into @p *out, which then holds @p r. After a suspension,
 * @p earlier, only the follow-ups, with their CRL URLs and no request;
 * @p earlier is the caller's until the caller links it. On failure nothing is
 * kept and @p r is still the caller's.
 */
static GTLS_Result rev_wait_new(GTLS_Conn * c, const RevPath * p, GCERT_RevocationResult * r,
    unsigned cont, const unsigned char * msg, size_t msg_len, const struct GTLS_RevWait * earlier,
    struct GTLS_RevWait ** out) {
  struct GTLS_RevWait * w;
  size_t count = 0;
  size_t urls = 0;
  size_t u = 0;
  size_t n = 0;
  size_t i;
  size_t k;

  /* certificate names at most three for each certificate but the anchor
   * (GCERT_RevocationResult::targets); a resume could not hand more back. */
  if (r->target_count > REV_WANTS_MAX) {
    return GTLS_ERR_INTERNAL;
  }
  for (i = 0; i < r->target_count; i++) {
    if (earlier != NULL && !follow_up(earlier, r, &r->targets[i])) {
      continue;
    }
    count++;
    for (k = 0; k < r->targets[i].url_count; k++) {
      urls += earlier == NULL || crl_url(&r->targets[i].urls[k]);
    }
  }
  w = gcu_allocator_calloc(c->allocator, 1, sizeof *w);
  if (w == NULL) {
    return GTLS_ERR_OOM;
  }
  w->cont = cont;
  w->count = count;
  w->url_count = urls;
  w->want = gcu_allocator_calloc(c->allocator, w->count, sizeof *w->want);
  w->answer = gcu_allocator_calloc(c->allocator, w->count, sizeof *w->answer);
  if (urls != 0) {
    w->urls = gcu_allocator_calloc(c->allocator, urls, sizeof *w->urls);
  }
  if (msg_len != 0) {
    w->msg = gcu_allocator_malloc(c->allocator, msg_len);
  }
  if (w->want == NULL || w->answer == NULL || (urls != 0 && w->urls == NULL) ||
      (msg_len != 0 && w->msg == NULL)) {
    rev_wait_free(c, w); /* w->asked is NULL: r stays the caller's */
    return GTLS_ERR_OOM;
  }
  if (msg_len != 0) {
    memcpy(w->msg, msg, msg_len);
    w->msg_len = msg_len;
  }
  for (i = 0; i < r->target_count; i++) {
    const GCERT_RevocationTarget * t = &r->targets[i];
    GTLS_RevocationWant * want;
    size_t first_url = u;

    if (earlier != NULL && !follow_up(earlier, r, t)) {
      continue;
    }
    want = &w->want[n++];

    /* The check names nothing about the anchor, and nothing past it. */
    if (t->position + 1u >= p->n || (t->depth != 0 && t->depth != 1)) {
      rev_wait_free(c, w);
      return GTLS_ERR_INTERNAL;
    }
    want->position = t->position;
    want->depth = t->depth;
    want->cert = t->cert;
    want->cert_len = t->cert_len;
    want->issuer = t->issuer;
    want->issuer_len = t->issuer_len;
    /* A follow-up is for a CRL: what OCSP had to say has been heard. */
    want->request = t->depth == 0 && earlier == NULL ? t->request : NULL;
    want->request_len = want->request != NULL ? t->request_len : 0;
    want->nonce = earlier == NULL ? t->nonce : NULL;
    want->nonce_len = want->nonce != NULL ? t->nonce_len : 0;
    for (k = 0; k < t->url_count; k++) {
      GTLS_RevocationUrl * url;

      if (earlier != NULL && !crl_url(&t->urls[k])) {
        continue;
      }
      url = &w->urls[u++];
      url->kind = t->urls[k].kind;
      url->url = t->urls[k].url;
      url->len = t->urls[k].len;
      /* Plain HTTP only, by this library's own reading as well as
       * certificate's: TLS to a responder would need a revocation check of
       * its own. */
      url->fetchable = t->urls[k].fetchable && http_url(url->url, url->len);
    }
    want->url_count = u - first_url;
    want->urls = want->url_count != 0 ? &w->urls[first_url] : NULL;
    want->max_ocsp_bytes = t->depth == 0 && earlier == NULL ? c->limits.max_status_response_bytes : 0;
    want->max_crl_bytes = c->context->has_revocation_limits &&
            c->context->revocation_limits.max_crl_bytes != 0
        ? c->context->revocation_limits.max_crl_bytes
        : GCERT_CRL_BYTES_DEFAULT;
    want->state = GTLS_FETCH_NONE;
  }
  w->asked = r;
  w->spent = r->checks + (earlier != NULL ? earlier->spent : 0);
  *out = w;
  return GTLS_OK;
}

/** Suspend, with the wants from @p r; as rev_wait_new on failure. */
static GTLS_Result rev_suspend(GTLS_Conn * c, const RevPath * p, GCERT_RevocationResult * r,
    unsigned cont, const unsigned char * msg, size_t msg_len) {
  return rev_wait_new(c, p, r, cont, msg, msg_len, NULL, &c->rev_wait);
}

/**
 * The handshake was refused for a revocation, @p r: when all of them rest on
 * evidence that ought to be replaced (stale, or a delta CRL alone), keep what
 * the check says to fetch, for ::gtls_conn_revocation_refresh. Returns 1 when
 * it then holds @p r. Out of memory, there is only nothing to report: the
 * refusal stands either way.
 */
static int rev_keep_refresh(GTLS_Conn * c, const RevPath * p, GCERT_RevocationResult * r) {
  size_t i;

  if (r->verdict != GCERT_PATH_REVOKED || r->target_count == 0) {
    return 0;
  }
  for (i = 0; i < r->outcome_count; i++) {
    const GCERT_RevocationOutcome * o = &r->outcomes[i];

    if (o->status == GCERT_OUTCOME_REVOKED && !o->stale && !o->delta_only) {
      return 0;
    }
  }
  rev_wait_free(c, c->rev_refresh);
  c->rev_refresh = NULL;
  return rev_wait_new(c, p, r, 0, NULL, 0, NULL, &c->rev_refresh) == GTLS_OK;
}

/** 1 when the budget left some certificate of @p r unchecked. */
static int budget_cut(const GCERT_RevocationResult * r) {
  size_t i;

  for (i = 0; i < r->outcome_count; i++) {
    if (r->outcomes[i].reason == GCERT_REVOCATION_LIMIT ||
        r->outcomes[i].staple_reason == GCERT_REVOCATION_LIMIT) {
      return 1;
    }
  }
  return 0;
}

GTLS_Result gtls_conn_check_revocation(GTLS_Conn * c, int64_t now, unsigned cont,
    const unsigned char * msg, size_t msg_len) {
  RevPath p;
  GCERT_RevocationResult * r = NULL;
  GTLS_Result result;
  unsigned alert = GTLS_ALERT_NONE;
  int decided;
  int may_suspend;

  if (c->peer == NULL || !c->peer_has_path || c->revocation != NULL) {
    return GTLS_OK;
  }
  c->revocation = gcu_allocator_calloc(c->allocator, 1, sizeof *c->revocation);
  if (c->revocation == NULL) {
    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
  }
  result = rev_path(c, &p, now);
  if (result == GTLS_OK) {
    result = rev_run(c, &p, NULL, 0, c->limits.max_revocation_checks, now, &r);
  }
  if (result != GTLS_OK) {
    rev_path_free(c, &p);
    return rev_refuse(c, result, GTLS_ALERT_NONE);
  }
  c->revocation->checks = r->checks;
  /* Suspended only with fetching on, and with budget left for what is
   * fetched: the two runs share GTLS_Limits::max_revocation_checks. A
   * first run the budget cut short is not suspended at all: its rerun would
   * start where the budget ran out, with less, and the caller would fetch
   * for a check that cannot finish. */
  may_suspend = c->context->revocation_fetch != GTLS_REVOCATION_FETCH_OFF &&
      r->checks < c->limits.max_revocation_checks && !budget_cut(r);
  decided = rev_judge(c, &p, r, may_suspend, &result, &alert);
  if (decided == REV_SUSPEND) {
    /* Nothing is decided until the rerun: the report says so meanwhile,
     * and after a failure before it. */
    memset(c->revocation, 0, sizeof *c->revocation);
    result = rev_suspend(c, &p, r, cont, msg, msg_len);
    if (result == GTLS_OK) {
      r = NULL; /* the suspension holds it */
    } else {
      alert = GTLS_ALERT_NONE;
    }
  }
  if (decided == REV_GO_ON) {
    rev_seal(c, &p, c->revocation, now);
  }
  if (decided == REV_REFUSE && rev_keep_refresh(c, &p, r)) {
    r = NULL;
  }
  gcert_revocation_result_free(r);
  rev_path_free(c, &p);
  if (result != GTLS_OK) {
    return rev_refuse(c, result, alert);
  }
  return GTLS_OK;
}

/* ---------------------------------------------------- the caller's answers */

GTLS_Result gtls_conn_revocation_wanted(const GTLS_Conn * c,
    const GTLS_RevocationWant ** out, size_t * count) {
  if (c == NULL || out == NULL || count == NULL) {
    return GTLS_ERR_INVALID;
  }
  *out = NULL;
  *count = 0;
  if (c->rev_wait != NULL) {
    *out = c->rev_wait->want;
    *count = c->rev_wait->count;
  }
  return GTLS_OK;
}

GTLS_Result gtls_conn_revocation_refresh(const GTLS_Conn * c,
    const GTLS_RevocationWant ** out, size_t * count) {
  if (c == NULL || out == NULL || count == NULL) {
    return GTLS_ERR_INVALID;
  }
  *out = NULL;
  *count = 0;
  if (c->rev_refresh != NULL && c->state == GTLS_STATE_FAILED) {
    *out = c->rev_refresh->want;
    *count = c->rev_refresh->count;
  }
  return GTLS_OK;
}

/** Is @p der, of @p kind, something @p want could have for an answer? */
static int may_answer(const GTLS_RevocationWant * want, unsigned kind, const void * der, size_t len) {
  return (kind == GCERT_EVIDENCE_CRL ||
             (kind == GCERT_EVIDENCE_OCSP && want->max_ocsp_bytes != 0)) &&
      der != NULL && len != 0;
}

/** The most bytes @p want takes of @p kind. */
static size_t want_bound(const GTLS_RevocationWant * want, unsigned kind) {
  return kind == GCERT_EVIDENCE_OCSP ? want->max_ocsp_bytes : want->max_crl_bytes;
}

GTLS_Result gtls_conn_revocation_keep(GTLS_Conn * c, size_t index, unsigned kind,
    const void * der, size_t len, int64_t now, int * kept) {
  const GTLS_RevocationWant * want;
  GCERT_RevocationAnswer a;
  GCERT_RevocationCheck in;
  GCERT_RevocationPolicy policy;
  RevPath p;
  size_t held = 0;
  GTLS_Result result;

  if (kept != NULL) {
    *kept = 0;
  }
  if (c == NULL || c->state != GTLS_STATE_FAILED || c->rev_refresh == NULL ||
      index >= c->rev_refresh->count || c->context->revocation_store == NULL) {
    return GTLS_ERR_INVALID;
  }
  want = &c->rev_refresh->want[index];
  if (!may_answer(want, kind, der, len)) {
    return GTLS_ERR_INVALID;
  }
  if (len > want_bound(want, kind)) {
    return GTLS_ERR_LIMIT;
  }
  memset(&a, 0, sizeof a);
  a.position = want->position;
  a.kind = kind;
  a.der = der;
  a.len = len;
  a.nonce = kind == GCERT_EVIDENCE_OCSP ? want->nonce : NULL;
  a.nonce_len = a.nonce != NULL ? want->nonce_len : 0;
  /* With the staples: a list about a responder is of use beside its answer. */
  result = rev_path(c, &p, now);
  if (result == GTLS_OK) {
    GCERT_Result gr;

    rev_ask(c, &p, &a, 1, c->limits.max_revocation_checks, &policy, &in);
    gr = gcert_revstore_add_fetched(&in, now, &held);
    if (gr != GCERT_OK) {
      result = from_gcert(gr);
    }
  }
  rev_path_free(c, &p);
  if (kept != NULL) {
    *kept = held != 0;
  }
  return result;
}

/** The want at @p index, open, or the reason there is none. */
static GTLS_Result open_want(GTLS_Conn * c, size_t index, GTLS_RevocationWant ** out) {
  if (c == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  if (c->rev_wait == NULL || index >= c->rev_wait->count ||
      c->rev_wait->want[index].state != GTLS_FETCH_NONE) {
    return GTLS_ERR_INVALID;
  }
  *out = &c->rev_wait->want[index];
  return GTLS_OK;
}

GTLS_Result gtls_conn_revocation_answer(GTLS_Conn * c, size_t index, unsigned kind,
    const void * der, size_t len) {
  GTLS_RevocationWant * want = NULL;
  RevAnswer * a;
  size_t bound;
  GTLS_Result result = open_want(c, index, &want);

  if (result != GTLS_OK) {
    return result;
  }
  if (!may_answer(want, kind, der, len)) {
    return GTLS_ERR_INVALID;
  }
  bound = want_bound(want, kind);
  if (len > bound || c->rev_wait->answer_bytes > c->limits.max_revocation_answer_bytes ||
      len > c->limits.max_revocation_answer_bytes - c->rev_wait->answer_bytes) {
    /* A fetcher that skipped the bound, or one whose answers together pass
     * the connection's, gets nothing stored: the want is unavailable, as if
     * nothing had come. */
    want->state = GTLS_FETCH_UNAVAILABLE;
    return GTLS_ERR_LIMIT;
  }
  a = &c->rev_wait->answer[index];
  a->der = gcu_allocator_malloc(c->allocator, len);
  if (a->der == NULL) {
    return GTLS_ERR_OOM; /* the want stays open: the caller may try again */
  }
  memcpy(a->der, der, len);
  a->len = len;
  c->rev_wait->answer_bytes += len;
  a->kind = kind;
  want->state = GTLS_FETCH_ANSWERED;
  return GTLS_OK;
}

GTLS_Result gtls_conn_revocation_unavailable(GTLS_Conn * c, size_t index) {
  GTLS_RevocationWant * want = NULL;
  GTLS_Result result = open_want(c, index, &want);

  if (result != GTLS_OK) {
    return result;
  }
  want->state = GTLS_FETCH_UNAVAILABLE;
  return GTLS_OK;
}

/** Run the rest of the handshake from where the check suspended it. */
static GTLS_Result rev_continue(GTLS_Conn * c, unsigned cont, const unsigned char * msg,
    size_t msg_len, int64_t now) {
  switch (cont) {
    case GTLS_REV_CLIENT13:
      return gtls_client13_after_revocation(c, msg, msg_len, now);
    case GTLS_REV_CLIENT12:
      return gtls_client12_after_revocation(c, now);
    case GTLS_REV_SERVER13:
      return gtls_server13_after_revocation(c, now);
    case GTLS_REV_SERVER12:
      return gtls_server12_after_revocation(c, now);
    case GTLS_REV_SERVER_PHA:
      return gtls_server_pha_after_revocation(c, now);
    default:
      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
  }
}

/** Process what the message interface held while suspended, in order. */
static GTLS_Result replay_held_msg(GTLS_Conn * c, int64_t now) {
  size_t at = 0;
  GTLS_Result result = GTLS_OK;

  while (result == GTLS_OK && at + 5u <= c->held_msg.len) {
    const unsigned char * h = c->held_msg.data + at;
    size_t len = ((size_t)h[1] << 24) | ((size_t)h[2] << 16) | ((size_t)h[3] << 8) | h[4];

    if (len > c->held_msg.len - at - 5u) {
      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);
    }
    at += 5u + len;
    result = gtls_conn_feed_held(c, (GTLS_Epoch)h[0], h + 5, len, now);
  }
  if (c->state != GTLS_STATE_FAILED) {
    gtls_buf_free(&c->held_msg); /* wiped: some of it was secret */
  }
  return result;
}

GTLS_Result gtls_conn_revocation_resume(GTLS_Conn * c, int64_t now) {
  struct GTLS_RevWait * w;
  GCERT_RevocationAnswer fetched[REV_ANSWERS_MAX];
  const struct GTLS_RevWait * from[2];
  size_t fetched_count = 0;
  RevPath p;
  GCERT_RevocationResult * r = NULL;
  GTLS_RevocationReport * report;
  GTLS_Result result;
  unsigned alert = GTLS_ALERT_NONE;
  unsigned cont;
  unsigned char * msg;
  size_t msg_len;
  size_t i;
  size_t k;

  if (c == NULL) {
    return GTLS_ERR_INVALID;
  }
  if (c->state == GTLS_STATE_FAILED) {
    return GTLS_ERR_FAILED;
  }
  w = c->rev_wait;
  if (w == NULL || w->count > REV_WANTS_MAX) {
    return GTLS_ERR_INVALID;
  }
  for (i = 0; i < w->count; i++) {
    if (w->want[i].state == GTLS_FETCH_NONE) {
      return GTLS_ERR_INVALID; /* every want is answered or given up first */
    }
  }
  /* The first suspension's answers count again beside the second's. */
  from[0] = w->earlier;
  from[1] = w;
  for (k = 0; k < 2; k++) {
    const struct GTLS_RevWait * s = from[k];

    for (i = 0; s != NULL && i < s->count; i++) {
      if (s->want[i].state == GTLS_FETCH_ANSWERED) {
        GCERT_RevocationAnswer * a = &fetched[fetched_count++];

        a->position = s->want[i].position;
        a->kind = s->answer[i].kind;
        a->der = s->answer[i].der;
        a->len = s->answer[i].len;
        /* Bound to the request it answers: an OCSP response must echo the
         * nonce its want's request carried. */
        a->nonce = a->kind == GCERT_EVIDENCE_OCSP ? s->want[i].nonce : NULL;
        a->nonce_len = a->nonce != NULL ? s->want[i].nonce_len : 0;
      }
    }
  }
  result = rev_path(c, &p, now);
  if (result == GTLS_OK) {
    result = rev_run(c, &p, fetched, fetched_count,
        c->limits.max_revocation_checks - w->spent, now, &r);
  }
  if (result == GTLS_OK) {
    int may_suspend;
    int decided;

    report = c->revocation;
    memset(report, 0, sizeof *report);
    /* Once more, for the CRL of a certificate whose fetched OCSP answer left
     * it unchecked; and only with budget left, as for the first suspension. */
    may_suspend = w->earlier == NULL &&
        r->checks < c->limits.max_revocation_checks - w->spent && !budget_cut(r) &&
        follow_ups(w, r) != 0;
    decided = rev_judge(c, &p, r, may_suspend, &result, &alert);
    if (decided == REV_SUSPEND) {
      struct GTLS_RevWait * next = NULL;

      memset(report, 0, sizeof *report);
      result = rev_wait_new(c, &p, r, w->cont, NULL, 0, w, &next);
      if (result == GTLS_OK) {
        next->msg = w->msg;
        next->msg_len = w->msg_len;
        w->msg = NULL;
        w->msg_len = 0;
        next->answer_bytes = w->answer_bytes;
        next->earlier = w;
        c->rev_wait = next;
        rev_path_free(c, &p);
        return GTLS_OK;
      }
      alert = GTLS_ALERT_NONE;
    }
    if (decided == REV_GO_ON) {
      rev_seal(c, &p, report, now);
    }
    report->checks = w->spent + r->checks;
    report->not_stored = r->not_stored;
    /* The later want about a certificate says what became of it. */
    for (k = 0; k < 2; k++) {
      const struct GTLS_RevWait * s = from[k];

      for (i = 0; s != NULL && i < s->count; i++) {
        GTLS_RevocationOutcome * o = &report->outcome[s->want[i].position];

        if (s->want[i].depth == 0) {
          o->fetched = s->want[i].state;
        } else {
          o->fetched_signer = s->want[i].state;
        }
      }
    }
    if (result != GTLS_OK && rev_keep_refresh(c, &p, r)) {
      r = NULL;
    }
  }
  gcert_revocation_result_free(r);
  rev_path_free(c, &p);
  if (result != GTLS_OK) {
    if (c->role == GTLS_ROLE_SERVER) {
      /* As the check refuses without a suspension (clientauth.c). */
      (void)gtls_server_client_refused(c, result);
    }
    return rev_refuse(c, result, alert); /* drops the suspension with the connection */
  }
  /* The verdict is in: the suspension ends, and the handshake goes on from
   * where it stopped, with what was fed meanwhile after it. */
  cont = w->cont;
  msg = w->msg;
  msg_len = w->msg_len;
  w->msg = NULL;
  c->rev_wait = NULL;
  rev_wait_free(c, w);
  result = rev_continue(c, cont, msg, msg_len, now);
  if (msg != NULL) {
    (void)gsec_wipe(msg, msg_len);
    gcu_allocator_free(c->allocator, msg);
  }
  if (result == GTLS_OK) {
    result = replay_held_msg(c, now);
  }
  if (result == GTLS_OK && c->mode == GTLS_MODE_STREAM) {
    result = gtls_stream_replay_held(c, now);
  }
  return result;
}

GTLS_Result gtls_conn_revocation(const GTLS_Conn * c, GTLS_RevocationReport * out) {
  if (c == NULL || out == NULL) {
    return GTLS_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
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
  /* A chain answering a post-handshake request is reported with its
   * outcome once its check and the policy have passed: until then, what
   * was reported before the request (which no chain of the handshake
   * made, since a server with an identity asks for none). */
  if (c->revocation != NULL && !gtls_conn_pha_unreported(c)) {
    *out = *c->revocation;
  } else if (c->resumed) {
    out->summary = GTLS_REVOCATION_RESUMED;
  }
  return GTLS_OK;
}
