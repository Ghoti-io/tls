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

/*
 * Revocation evidence fetched by the caller while the handshake waits
 * (GTLS_ContextConfig::revocation_fetch): where the handshake suspends, what
 * it asks for, the answers it takes and refuses, what it holds while
 * suspended, and what the resumed check decides. Both roles, both versions,
 * over the record stream and the message interface, this library on both
 * ends or the scripted 1.3 server; the fetcher is fetcher.h's, serving
 * revocation_build.h's evidence for an Ed25519 PKI whose certificates name
 * where their status is published.
 */

#include "clientauth.h"

#include "fetch_pki.h"
#include "fetcher.h"
#include "loop.h"
#include "revocation_build.h"

#include <ghoti.io/certificate/ocsp.h>

#include <memory>

using namespace gtlstest;

namespace {

GTLS_RevocationReport report_of(const GTLS_Conn * conn) {
  GTLS_RevocationReport r;
  std::memset(&r, 0x5a, sizeof r);
  EXPECT_EQ(gtls_conn_revocation(conn, &r), GTLS_OK);
  return r;
}

void expect_failed(const GTLS_Conn * conn, GTLS_Result result, unsigned alert) {
  EXPECT_TRUE(gtls_conn_is_failed(conn));
  EXPECT_EQ(gtls_conn_failure(conn), result) << result_name(gtls_conn_failure(conn));
  EXPECT_EQ(gtls_conn_alert(conn), alert);
}

size_t store_entries(GCERT_RevocationStore * s) {
  GCERT_RevocationStoreStats st;
  EXPECT_EQ(gcert_revstore_stats(s, &st), GCERT_OK);
  return st.entries;
}

/* ------------------------------------------------------ the three ways */

enum class Way { Tls13, Message, Tls12 };

std::string way_name(const ::testing::TestParamInfo<Way> & i) {
  return i.param == Way::Tls13 ? "Tls13" : i.param == Way::Message ? "Message" : "Tls12";
}

/** What @p e has to send, over either interface, without taking it. */
size_t output_size(Way way, Endpoint & e) {
  if (way == Way::Message) {
    size_t total = 0;
    for (int ep = 0; ep < GTLS_EPOCH_COUNT; ep++) {
      const unsigned char * p = nullptr;
      size_t n = 0;
      EXPECT_EQ(gtls_conn_pending_output(e.conn, static_cast<GTLS_Epoch>(ep), &p, &n), GTLS_OK);
      total += n;
    }
    return total;
  }
  const unsigned char * p = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_stream_output(e.conn, &p, &n), GTLS_OK);
  return n;
}

/**
 * This library on both ends in one of the three ways, the server presenting
 * FetchPki's leaf. With @p client_auth the server asks for the client's
 * certificate (FetchPki's client leaf) and anchors it at the same root.
 */
struct Fx {
  Way way;
  FetchPki k;
  revb::Store store;
  Fetcher f;
  Policy policy;
  std::unique_ptr<Pair> p;
  std::unique_ptr<Trust> strust;
  ClientIds cids;

  explicit Fx(Way w, bool client_auth = false, FetchPki pki = FetchPki()) : way(w), k(std::move(pki)) {
    p.reset(way == Way::Message ? new MessagePair(*k.server_cred) : new Pair(*k.server_cred));
    if (way == Way::Tls12) {
      p->ccfg.versions = GTLS_VERSION_TLS12;
      p->scfg.versions = GTLS_VERSION_TLS12;
    }
    serve(f, k);
    GTLS_ContextConfig & cfg = client_auth ? p->scfg : p->ccfg;
    if (client_auth) {
      p->scfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
      strust.reset(new Trust({k.root}));
      p->scfg.trust = strust->store;
      cids.list(p->ccfg, {k.client_cred.get()});
    }
    cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    cfg.revocation_store = store.store;
    cfg.peer_policy = Policy::fn;
    cfg.peer_policy_user = &policy;
  }
  GTLS_ContextConfig & checker(bool client_auth = false) { return client_auth ? p->scfg : p->ccfg; }
  void run() {
    if (way == Way::Message) {
      static_cast<MessagePair *>(p.get())->run();
    } else {
      p->run();
    }
  }
  GTLS_Result go() {
    GTLS_Result r = p->build();
    if (r == GTLS_OK) run();
    return r;
  }
  /** Fetch for @p conn, resume it after the fetcher's delay, and carry the rest. */
  GTLS_Result fetch_and_resume(GTLS_Conn * conn) {
    f.fetch(conn);
    GTLS_Result r = gtls_conn_revocation_resume(conn, p->now + f.delay);
    EXPECT_SCRATCH_WIPED(conn);
    run();
    return r;
  }
  GTLS_Conn * C() const { return p->c.conn; }
  GTLS_Conn * S() const { return p->s.conn; }
  std::string why() const {
    return std::string("client: ") + result_name(gtls_conn_failure(C())) + "/" +
        std::to_string(gtls_conn_alert(C())) + ", server: " + result_name(gtls_conn_failure(S())) +
        "/" + std::to_string(gtls_conn_alert(S()));
  }
};

/* ===================================================== configuration */

/* revocation_fetch takes off, on and on-with-nonces; anything else is
 * invalid. A server takes it only when it asks for client certificates, in
 * the handshake or after it, as every revocation setting. */
TEST(FetchConfig, WhatAContextTakesAndRefuses) {
  FetchPki k;
  Trust trust({k.root});
  for (unsigned v : {0u, 1u, 2u, 3u, 0xffffffffu}) {
    GTLS_ContextConfig cfg;
    gtls_context_config_default(&cfg);
    cfg.trust = trust.store;
    cfg.revocation_fetch = static_cast<GTLS_RevocationFetch>(v);
    GTLS_Context * ctx = nullptr;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), v <= GTLS_REVOCATION_FETCH_NONCE ? GTLS_OK
                                                                                      : GTLS_ERR_INVALID) << v;
    gtls_context_free(ctx);
  }
  ChainArrays chain(*k.server_cred);
  const char * name = "example.test";
  GTLS_Identity id;
  std::memset(&id, 0, sizeof id);
  id.chain = chain.ptr.data();
  id.chain_lens = chain.len.data();
  id.chain_count = chain.ptr.size();
  id.key = k.server_cred->key;
  id.names = &name;
  id.name_count = 1;
  struct Row {
    GTLS_ClientAuthMode mode;
    int pha;
    GTLS_Result want;
  } rows[] = {
      {GTLS_CLIENT_AUTH_NONE, 0, GTLS_ERR_INVALID},
      {GTLS_CLIENT_AUTH_REQUEST, 0, GTLS_OK},
      {GTLS_CLIENT_AUTH_REQUIRE, 0, GTLS_OK},
      {GTLS_CLIENT_AUTH_NONE, 1, GTLS_OK},
      {GTLS_CLIENT_AUTH_REQUIRE, 1, GTLS_OK},
  };
  for (const Row & row : rows) {
    GTLS_ContextConfig cfg;
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_SERVER;
    cfg.identities = &id;
    cfg.identity_count = 1;
    cfg.client_auth = row.mode;
    cfg.post_handshake_auth = row.pha;
    if (row.mode != GTLS_CLIENT_AUTH_NONE || row.pha) {
      cfg.trust = trust.store;
    }
    cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    GTLS_Context * ctx = nullptr;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), row.want) << row.mode << " " << row.pha;
    gtls_context_free(ctx);
    /* revocation_limits is a revocation setting like the rest. */
    GCERT_Limits lim;
    std::memset(&lim, 0, sizeof lim);
    cfg.revocation_fetch = GTLS_REVOCATION_FETCH_OFF;
    cfg.revocation_limits = &lim;
    ctx = nullptr;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), row.want) << row.mode << " " << row.pha;
    gtls_context_free(ctx);
  }
}

/* ========================================= a client fetching for the server */

class ClientFetch : public ::testing::TestWithParam<Way> {};
INSTANTIATE_TEST_SUITE_P(Ways, ClientFetch,
    ::testing::Values(Way::Tls13, Way::Message, Way::Tls12), way_name);

/* Off, the default: nothing suspends, and soft mode connects partly checked. */
TEST_P(ClientFetch, OffNothingIsAskedAndSoftConnectsPartlyChecked) {
  Fx t(GetParam());
  t.p->ccfg.revocation_fetch = GTLS_REVOCATION_FETCH_OFF;
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_NONE);
}

/* No local evidence: the client stops once the server has proven
 * possession (its Finished, or the ServerHelloDone under 1.2), before the
 * policy, says what to fetch for the leaf and the intermediate and never
 * the anchor, and sends nothing. The fetched answers decide every
 * certificate, the policy sees them, and they go into the store, so the
 * next handshake asks for nothing. */
TEST_P(ClientFetch, NoLocalEvidenceSuspendsFetchesAndConnects) {
  const Way way = GetParam();
  Fx t(way);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_FALSE(gtls_conn_is_failed(t.C())) << t.why();
  EXPECT_FALSE(gtls_conn_is_connected(t.C()));
  EXPECT_EQ(t.policy.calls, 0) << "the policy waits for the verdict";
  EXPECT_EQ(output_size(way, t.p->c), 0u) << "nothing goes out while suspended";
  EXPECT_EQ(report_of(t.C()).summary, GTLS_REVOCATION_NOT_RUN);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
  ASSERT_EQ(w.size(), 2u);
  const Bytes * path[] = {&t.k.leaf, &t.k.inter, &t.k.root};
  for (size_t i = 0; i < w.size(); i++) {
    SCOPED_TRACE(i);
    EXPECT_EQ(w[i].depth, 0);
    ASSERT_LT(w[i].position, 2u) << "never the anchor";
    EXPECT_EQ(w[i].state, GTLS_FETCH_NONE);
    const Bytes & cert = *path[w[i].position];
    const Bytes & issuer = *path[w[i].position + 1];
    EXPECT_EQ(Bytes(w[i].cert, w[i].cert + w[i].cert_len), cert);
    ASSERT_NE(w[i].issuer, nullptr);
    EXPECT_EQ(Bytes(w[i].issuer, w[i].issuer + w[i].issuer_len), issuer);
    ASSERT_NE(w[i].request, nullptr) << "depth 0 carries an OCSP request";
    EXPECT_EQ(w[i].nonce, nullptr) << "no nonce unless asked for (RFC 5019 section 2.1)";
    EXPECT_EQ(w[i].max_ocsp_bytes, 32768u);
    EXPECT_EQ(w[i].max_crl_bytes, static_cast<size_t>(GCERT_CRL_BYTES_DEFAULT));
  }
  EXPECT_EQ(w[0].position, 0u);
  ASSERT_EQ(w[0].url_count, 2u);
  EXPECT_EQ(w[0].urls[0].kind, GCERT_URL_OCSP) << "OCSP first";
  EXPECT_EQ(std::string(w[0].urls[0].url, w[0].urls[0].len), kOcspUrl);
  EXPECT_EQ(w[0].urls[0].fetchable, 1);
  EXPECT_EQ(w[0].urls[1].kind, GCERT_URL_CRL);
  EXPECT_EQ(std::string(w[0].urls[1].url, w[0].urls[1].len), kInterCrl);
  ASSERT_EQ(w[1].url_count, 1u);
  EXPECT_EQ(std::string(w[1].urls[0].url, w[1].urls[0].len), kRootCrl);

  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  EXPECT_EQ(t.f.log.front().rfind("GET " + kOcspUrl + "/", 0), 0u) << "a short request goes by GET";
  EXPECT_EQ(t.policy.calls, 1);
  ASSERT_NE(t.policy.seen.revocation, nullptr);
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  ASSERT_EQ(r.count, 3u);
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(r.outcome[i].status, GCERT_OUTCOME_GOOD) << i;
    EXPECT_EQ(r.outcome[i].source, GCERT_SOURCE_FETCHED) << i;
    EXPECT_EQ(r.outcome[i].fetched, GTLS_FETCH_ANSWERED) << i;
    EXPECT_EQ(r.outcome[i].fetched_signer, GTLS_FETCH_NONE) << i;
  }
  EXPECT_GE(store_entries(t.store.store), 2u) << "the usable answers were stored";

  /* The next handshake finds them in the store, and is not suspended. */
  ASSERT_EQ(t.p->again(nullptr), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  r = report_of(t.C());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_NONE);
}

/* A fetched answer that says revoked refuses, as a stapled one does. */
TEST_P(ClientFetch, AFetchedRevocationRefuses) {
  Fx t(GetParam());
  serve(t.f, t.k, GCERT_OCSP_REVOKED);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  EXPECT_EQ(t.fetch_and_resume(t.C()), GTLS_ERR_CERT_REVOKED);
  expect_failed(t.C(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  EXPECT_EQ(t.policy.calls, 0);
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(r.result, GTLS_ERR_CERT_REVOKED);
}

/* Nothing could be fetched: under hard fail the certificate is unchecked
 * and refused; under soft it connects, reported unchecked, and the report
 * says the fetch was unavailable. */
TEST_P(ClientFetch, UnavailableIsUncheckedRefusedUnderHardAndReportedUnderSoft) {
  for (int hard = 0; hard < 2; hard++) {
    SCOPED_TRACE(hard);
    Fx t(GetParam());
    t.p->ccfg.revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    t.f.failing = {kOcspUrl, kInterCrl, kRootCrl};
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
    GTLS_Result r = t.fetch_and_resume(t.C());
    EXPECT_EQ(t.f.unavailable, 2u);
    GTLS_RevocationReport rep = report_of(t.C());
    EXPECT_EQ(rep.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(rep.outcome[0].fetched, GTLS_FETCH_UNAVAILABLE);
    EXPECT_EQ(rep.outcome[1].fetched, GTLS_FETCH_UNAVAILABLE);
    if (hard) {
      EXPECT_EQ(r, GTLS_ERR_CERT_UNCHECKED);
      expect_failed(t.C(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
      EXPECT_EQ(t.policy.calls, 0);
    } else {
      EXPECT_EQ(r, GTLS_OK);
      ASSERT_TRUE(t.p->connected()) << t.why();
      EXPECT_EQ(rep.summary, GTLS_REVOCATION_PARTLY);
      EXPECT_EQ(t.policy.calls, 1);
    }
  }
}

/* An answer over its bound is refused with LIMIT and leaves the want
 * unavailable: nothing of it is judged or stored, and the store stays
 * empty for the next handshake. */
TEST_P(ClientFetch, AnAnswerOverItsBoundIsLimitAndUnavailable) {
  Fx t(GetParam());
  t.p->climits.max_status_response_bytes = 64;
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
  EXPECT_EQ(w[0].max_ocsp_bytes, 64u);
  const Bytes big = revb::ocsp(t.k.inter, "inter", 2, t.k.leaf);
  ASSERT_GT(big.size(), 64u);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, big.data(), big.size()),
      GTLS_ERR_LIMIT);
  EXPECT_EQ(Fetcher::wants_of(t.C())[0].state, GTLS_FETCH_UNAVAILABLE);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, big.data(), 64), GTLS_ERR_INVALID)
      << "and then it is not open";
  ASSERT_EQ(gtls_conn_revocation_unavailable(t.C(), 1), GTLS_OK);
  ASSERT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_UNAVAILABLE);
  EXPECT_EQ(store_entries(t.store.store), 0u) << "nothing was stored";
}

/* The answer was asked for with a nonce (RFC 8954): one that echoes
 * another is unusable, and so, with require_nonce, is one that echoes none.
 * A fetch that echoes it decides. */
TEST_P(ClientFetch, AFetchedAnswerIsBoundToItsRequestsNonce) {
  for (int c = 0; c < 4; c++) {
    SCOPED_TRACE(c);
    Fx t(GetParam());
    GCERT_RevocationPolicy pol;
    std::memset(&pol, 0, sizeof pol);
    if (c == 0 || c == 1) {
      t.p->ccfg.revocation_fetch = GTLS_REVOCATION_FETCH_NONCE;
    } else {
      pol.require_nonce = 1;
      t.p->ccfg.revocation_policy = &pol;
    }
    Bytes inter = t.k.inter;
    t.f.ocsp[kOcspUrl] = [inter, c](const GTLS_RevocationWant & w) {
      Bytes nonce;
      if (c == 0 || c == 3) {
        EXPECT_NE(w.nonce, nullptr);
        if (w.nonce != nullptr) nonce.assign(w.nonce, w.nonce + w.nonce_len);
        if (c == 0) nonce[0] ^= 1; /* another request's */
      }
      return revb::ocsp(inter, "inter", 2, Bytes(w.cert, w.cert + w.cert_len), GCERT_OCSP_GOOD,
          kNow - 3600, kNow + kDay, nonce);
    };
    t.f.failing = {kInterCrl};
    ASSERT_EQ(t.go(), GTLS_OK);
    std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
    ASSERT_EQ(w.size(), 2u);
    ASSERT_NE(w[0].nonce, nullptr);
    EXPECT_EQ(w[0].nonce_len, static_cast<size_t>(GCERT_OCSP_NONCE_LEN));
    ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
    if (c == 0 || c == 2) {
      /* The answer is of no use, so the CRL is asked for, and there is none. */
      ASSERT_EQ(Fetcher::wanted(t.C()), 1u) << t.why();
      ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
    }
    GTLS_RevocationReport r = report_of(t.C());
    if (c == 1) {
      /* Without require_nonce an answer that carries none is judged by its times. */
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
    } else if (c == 3) {
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
      EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_FETCHED);
    } else {
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(r.outcome[0].reason, GCERT_REVOCATION_NONCE);
      EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_UNAVAILABLE);
      EXPECT_EQ(store_entries(t.store.store), 1u) << "only the root's CRL was stored";
    }
  }
}

/* Every want is answered or given up before a resume: one still open is
 * invalid and nothing changes; once it is answered the resume goes on. */
TEST_P(ClientFetch, AResumeWithAWantOpenIsInvalidAndChangesNothing) {
  Fx t(GetParam());
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  ASSERT_EQ(gtls_conn_revocation_unavailable(t.C(), 1), GTLS_OK);
  EXPECT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_ERR_INVALID);
  EXPECT_EQ(Fetcher::wanted(t.C()), 2u) << "still suspended";
  EXPECT_FALSE(gtls_conn_is_failed(t.C()));
  EXPECT_EQ(t.policy.calls, 0);
  EXPECT_EQ(gtls_conn_revocation_unavailable(t.C(), 1), GTLS_ERR_INVALID) << "said once";
  EXPECT_EQ(gtls_conn_revocation_unavailable(t.C(), 2), GTLS_ERR_INVALID) << "past the count";
  const Bytes a = revb::ocsp(t.k.inter, "inter", 2, t.k.leaf);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, 7, a.data(), a.size()), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, nullptr, 3), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, a.data(), 0), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_answer(nullptr, 0, GCERT_EVIDENCE_OCSP, a.data(), a.size()),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_resume(nullptr, t.p->now), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_unavailable(nullptr, 0), GTLS_ERR_INVALID);
  const GTLS_RevocationWant * w = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_revocation_wanted(nullptr, &w, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_wanted(t.C(), nullptr, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_wanted(t.C(), &w, nullptr), GTLS_ERR_INVALID);
  ASSERT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, a.data(), a.size()), GTLS_OK);
  ASSERT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_ERR_INVALID) << "not suspended";
  EXPECT_EQ(gtls_conn_revocation_unavailable(t.C(), 0), GTLS_ERR_INVALID);
}

/* The fetch takes a while: the resume's time is the one the check judges
 * freshness at. Answers that went stale meanwhile are unchecked. */
TEST_P(ClientFetch, TheResumeTimeIsTheOneTheCheckUses) {
  for (int stale = 0; stale < 2; stale++) {
    SCOPED_TRACE(stale);
    Fx t(GetParam());
    t.f.delay = stale ? 2 * kDay : 30;
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
    GTLS_RevocationReport r = report_of(t.C());
    EXPECT_EQ(r.outcome[0].status, stale ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_GOOD);
  }
}

/* A revocation the local evidence already shows refuses at once: a fetch
 * could not rescue it, so nothing is asked for. */
TEST_P(ClientFetch, ALocalRevocationRefusesWithoutSuspending) {
  Fx t(GetParam());
  t.store.ocsp(revb::ocsp(t.k.inter, "inter", 2, t.k.leaf, GCERT_OCSP_REVOKED));
  ASSERT_EQ(t.go(), GTLS_OK);
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  expect_failed(t.C(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
}

/* Local evidence for every certificate: nothing to fetch, no suspension. */
TEST_P(ClientFetch, LocalEvidenceForEveryCertificateDoesNotSuspend) {
  Fx t(GetParam());
  t.store.ocsp(revb::ocsp(t.k.inter, "inter", 2, t.k.leaf));
  t.store.crl(revb::crl("root", 1, {}));
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(report_of(t.C()).summary, GTLS_REVOCATION_CHECKED);
}

/* A URL that is not http: is reported as written and not fetchable; the
 * fetcher passes it by. */
TEST_P(ClientFetch, OnlyHttpUrlsAreFetchable) {
  FetchPki k({revb::cdp_ext({"ldap://dir.test/cn=inter", "https://crl.test/inter.crl", "HTTP://crl.test/inter.crl"})});
  Fx t(GetParam(), false, std::move(k));
  t.f.crl["HTTP://crl.test/inter.crl"] = revb::crl("inter", 2, {});
  ASSERT_EQ(t.go(), GTLS_OK);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
  ASSERT_EQ(w.size(), 2u);
  ASSERT_EQ(w[0].url_count, 3u);
  EXPECT_EQ(w[0].urls[0].fetchable, 0) << "ldap:";
  EXPECT_EQ(w[0].urls[1].fetchable, 0) << "https:";
  EXPECT_EQ(w[0].urls[2].fetchable, 1) << "the scheme without regard to case";
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  EXPECT_EQ(t.f.log[0], "SKIP ldap://dir.test/cn=inter");
  EXPECT_EQ(t.f.log[1], "SKIP https://crl.test/inter.crl");
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_FETCHED);
}

/* The adapter contract's choice of method: a request whose GET URL would
 * pass 255 bytes goes by POST (RFC 5019 section 5), and the answer decides
 * the same way. */
TEST_P(ClientFetch, ARequestWhoseGetUrlIsTooLongGoesByPost) {
  const std::string longurl = "http://ocsp.test/" + std::string(230, 'p');
  FetchPki k({revb::aia_ext({longurl})});
  Fx t(GetParam(), false, std::move(k));
  t.f.ocsp[longurl] = t.f.ocsp[kOcspUrl];
  ASSERT_EQ(t.go(), GTLS_OK);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
  ASSERT_EQ(w.size(), 2u);
  ASSERT_EQ(w[0].url_count, 1u);
  EXPECT_GT(Fetcher::get_url(w[0].urls[0], w[0]).size(), 255u);
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  EXPECT_EQ(t.f.log[0], "POST " + longurl);
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_FETCHED);
}

/* A connection freed while suspended releases everything it holds, the
 * kept result and the answers handed in included. */
TEST_P(ClientFetch, AConnectionFreedWhileSuspendedLeaksNothing) {
  TestAlloc alloc;
  {
    Fx t(GetParam());
    t.p->allocator = &alloc.a;
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
    const Bytes a = revb::ocsp(t.k.inter, "inter", 2, t.k.leaf);
    ASSERT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, a.data(), a.size()), GTLS_OK);
    EXPECT_EQ(gtls_conn_close(t.C()), GTLS_ERR_INVALID) << "nothing is sent while suspended";
  }
  EXPECT_EQ(alloc.live, 0);
}

/* End of stream while suspended fails the connection as it fails any
 * unfinished handshake, and the suspension goes with it. */
TEST(ClientFetchStream, EndOfStreamWhileSuspendedIsTruncated) {
  Fx t(Way::Tls13);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  EXPECT_EQ(gtls_conn_stream_eof(t.C()), GTLS_ERR_TRUNCATED);
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  /* Nothing was decided: the first run's findings are not a verdict. */
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_NOT_RUN);
  EXPECT_EQ(r.count, 0u);
  EXPECT_EQ(r.checks, 0u);
  EXPECT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_ERR_FAILED);
  EXPECT_EQ(gtls_conn_revocation_unavailable(t.C(), 0), GTLS_ERR_FAILED);
}

/* The policy runs after the resume, on the rerun's report, and its refusal
 * is a refusal as anywhere else. */
TEST_P(ClientFetch, APolicyRefusalAfterTheResumeIsAccessDenied) {
  Fx t(GetParam());
  t.policy.verdict = 0;
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  EXPECT_EQ(t.policy.calls, 0);
  EXPECT_EQ(t.fetch_and_resume(t.C()), GTLS_ERR_POLICY);
  expect_failed(t.C(), GTLS_ERR_POLICY, GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(t.policy.calls, 1);
  EXPECT_FALSE(gtls_conn_is_connected(t.C()));
  EXPECT_EQ(report_of(t.C()).summary, GTLS_REVOCATION_CHECKED) << "the rerun's report";
}

/* The two runs share max_revocation_checks. The server staples the leaf's
 * response, which costs the first run one verification and decides the
 * leaf; the intermediate is left for the fetch, whose rerun verifies the
 * staple again and the fetched CRL. With the budget the first run spends,
 * nothing is suspended; with one more, the rerun gets that one and no
 * more, so a certificate needing another is left unchecked for the limit;
 * and the report counts both runs. */
TEST_P(ClientFetch, TheTwoRunsShareTheBudget) {
  struct Run {
    uint32_t max;
    uint32_t checks;
    size_t wanted;
    GTLS_RevocationReport report;
  };
  auto run = [&](uint32_t max, GTLS_RevocationFetch fetch) {
    Run out = {max, 0, 0, GTLS_RevocationReport()};
    Fx t(GetParam());
    GTLS_StatusStore * ss = nullptr;
    EXPECT_EQ(gtls_status_store_new(nullptr, &ss), GTLS_OK);
    const Bytes staple = revb::ocsp(t.k.inter, "inter", 2, t.k.leaf);
    EXPECT_EQ(gtls_status_store_set(ss, t.k.leaf.data(), t.k.leaf.size(), t.k.inter.data(),
                  t.k.inter.size(), staple.data(), staple.size(), nullptr, kNow, nullptr),
        GTLS_OK);
    t.p->scfg.status_store = ss;
    t.p->ccfg.revocation_fetch = fetch;
    t.p->climits.max_revocation_checks = max;
    EXPECT_EQ(t.go(), GTLS_OK);
    out.wanted = Fetcher::wanted(t.C());
    if (out.wanted != 0) {
      EXPECT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
    }
    EXPECT_TRUE(t.p->connected()) << t.why();
    out.report = report_of(t.C());
    out.checks = out.report.checks;
    t.p.reset();
    gtls_status_store_free(ss);
    return out;
  };
  const Run off = run(0, GTLS_REVOCATION_FETCH_OFF);
  const uint32_t first = off.checks;
  ASSERT_GE(first, 1u) << "the staple";
  EXPECT_EQ(off.report.outcome[0].status, GCERT_OUTCOME_GOOD);

  const Run all = run(0, GTLS_REVOCATION_FETCH_ON);
  ASSERT_EQ(all.wanted, 1u) << "the intermediate";
  EXPECT_EQ(all.report.summary, GTLS_REVOCATION_CHECKED);
  ASSERT_GT(all.checks, first + 1u) << "the rerun needs more than one";
  const uint32_t second = all.checks - first;

  const Run none = run(first, GTLS_REVOCATION_FETCH_ON);
  EXPECT_EQ(none.wanted, 0u) << "the first run spent it all";
  EXPECT_EQ(none.report.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(none.checks, first);

  const Run one = run(first + 1u, GTLS_REVOCATION_FETCH_ON);
  ASSERT_EQ(one.wanted, 1u);
  EXPECT_LE(one.checks, first + 1u) << "the rerun spends at most what is left";
  EXPECT_EQ(one.checks, first + 1u) << "and the report counts both runs";
  bool limited = false;
  for (size_t i = 0; i < one.report.count; i++) {
    if (one.report.outcome[i].reason == GCERT_REVOCATION_LIMIT) {
      limited = true;
      EXPECT_EQ(one.report.outcome[i].status, GCERT_OUTCOME_UNCHECKED);
    }
  }
  EXPECT_TRUE(limited) << "a certificate needing more was left unchecked";
  EXPECT_EQ(one.report.summary, GTLS_REVOCATION_PARTLY);
  (void)second;
}

/* The answers a connection copies in are bounded all together by
 * max_revocation_answer_bytes: the one that would pass it is LIMIT and its
 * want unavailable. */
TEST_P(ClientFetch, TheAnswersTogetherAreBounded) {
  Fx t(GetParam());
  const Bytes a = revb::ocsp(t.k.inter, "inter", 2, t.k.leaf);
  const Bytes crl = revb::crl("root", 1, {});
  t.p->climits.max_revocation_answer_bytes = static_cast<uint32_t>(a.size() + crl.size() - 1u);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  ASSERT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, a.data(), a.size()), GTLS_OK);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 1, GCERT_EVIDENCE_CRL, crl.data(), crl.size()),
      GTLS_ERR_LIMIT);
  EXPECT_EQ(Fetcher::wants_of(t.C())[1].state, GTLS_FETCH_UNAVAILABLE);
  ASSERT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[1].fetched, GTLS_FETCH_UNAVAILABLE);
}

/* revocation_limits reaches the check, and its max_crl_bytes is each
 * want's CRL bound. */
TEST_P(ClientFetch, TheConfiguredCrlBoundIsTheWantsBound) {
  Fx t(GetParam());
  GCERT_Limits lim;
  std::memset(&lim, 0, sizeof lim);
  const Bytes crl = revb::crl("root", 1, {});
  lim.max_crl_bytes = static_cast<uint32_t>(crl.size() - 1u);
  t.p->ccfg.revocation_limits = &lim;
  ASSERT_EQ(t.go(), GTLS_OK);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
  ASSERT_EQ(w.size(), 2u);
  EXPECT_EQ(w[1].max_crl_bytes, crl.size() - 1u);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 1, GCERT_EVIDENCE_CRL, crl.data(), crl.size()),
      GTLS_ERR_LIMIT);
}

/* A resumed handshake receives no chain, checks nothing and so fetches
 * nothing, though the store still holds nothing that would decide a full
 * one. */
TEST_P(ClientFetch, AResumedSessionFetchesNothing) {
  Fx t(GetParam());
  t.p->keys = {tkey(1)};
  t.f.failing = {kOcspUrl, kInterCrl, kRootCrl};
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  ASSERT_TRUE(t.p->connected()) << t.why();
  ASSERT_GE(gtls_conn_session_count(t.C()), 1u);
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(t.C(), 0, &session), GTLS_OK);
  const size_t logged = t.f.log.size();
  ASSERT_EQ(t.p->again(session), GTLS_OK);
  t.run();
  gtls_session_free(session);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  EXPECT_EQ(report_of(t.C()).summary, GTLS_REVOCATION_RESUMED);
  EXPECT_EQ(t.f.log.size(), logged);
}

/* At most two suspensions: the second asks for the CRL of a certificate whose
 * OCSP answer (here, a delegated responder's, whose own status nothing gives)
 * left it unchecked, and what that leaves is unchecked. */
TEST_P(ClientFetch, AHandshakeSuspendsAtMostTwice) {
  Fx t(GetParam());
  CertSpec rs;
  rs.subject = "responder";
  rs.issuer = "inter";
  rs.key_tag = 8;
  rs.signer_tag = 2;
  rs.serial = 11;
  rs.extra_exts = {revb::ocsp_signing_ext(), revb::cdp_ext({kInterCrl})};
  const Bytes responder = make_cert(rs);
  t.f.ocsp[kOcspUrl] = [responder, &t](const GTLS_RevocationWant & w) {
    revb::Response resp;
    resp.responder_name = "responder";
    resp.signer_tag = 8;
    resp.certs = {responder};
    resp.singles.push_back(revb::single_for(t.k.inter, Bytes(w.cert, w.cert + w.cert_len)));
    return revb::build(resp);
  };
  t.f.failing = {kInterCrl};
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  ASSERT_EQ(Fetcher::wanted(t.C()), 1u) << "once more, for the leaf's CRL";
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u) << "not suspended again";
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_RevocationReport r = report_of(t.C());
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_UNAVAILABLE) << "what became of the later want";
  EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
}

/* What a fetched OCSP answer for the leaf can be that leaves it unchecked. */
enum class Unusable { BadSignature, UnknownStatus, ResponderUnchecked, OwnKey };

Fetcher::Responder unusable(Unusable how, const Bytes & inter, const Bytes & leaf) {
  return [how, inter, leaf](const GTLS_RevocationWant & w) {
    const Bytes cert(w.cert, w.cert + w.cert_len);
    if (how == Unusable::OwnKey) {
      return own_answer(inter, cert);
    }
    if (how == Unusable::ResponderUnchecked) {
      CertSpec rs;
      rs.subject = "responder";
      rs.issuer = "inter";
      rs.key_tag = 8;
      rs.signer_tag = 2;
      rs.serial = 11;
      rs.extra_exts = {revb::ocsp_signing_ext(), revb::cdp_ext({"http://crl.test/elsewhere.crl"})};
      revb::Response resp;
      resp.responder_name = "responder";
      resp.signer_tag = 8;
      resp.certs = {make_cert(rs)};
      resp.singles.push_back(revb::single_for(inter, cert));
      return revb::build(resp);
    }
    return revb::ocsp(inter, "inter", how == Unusable::BadSignature ? 9 : 2, cert,
        how == Unusable::UnknownStatus ? GCERT_OCSP_UNKNOWN : GCERT_OCSP_GOOD);
  };
}

/* An OCSP answer the check cannot use is followed by a fetch of the CRL in the
 * same handshake, hard or soft: a second suspension, for the leaf's CRL alone,
 * with no request and taking no OCSP answer. What the first one fetched still
 * counts, with a store or without. */
TEST_P(ClientFetch, AnUnusableOcspAnswerIsFollowedByTheCrl) {
  enum Crl { kClean, kRevoked, kNone };
  for (Unusable how : {Unusable::BadSignature, Unusable::UnknownStatus, Unusable::ResponderUnchecked,
           Unusable::OwnKey}) {
    for (int hard = 0; hard < 2; hard++) {
      for (Crl crl : {kClean, kRevoked, kNone}) {
        for (int stored = 0; stored < 2; stored++) {
          SCOPED_TRACE(::testing::Message() << "how " << static_cast<int>(how) << " hard " << hard
              << " crl " << crl << " stored " << stored);
          Fx t(GetParam(), false, how == Unusable::OwnKey ? self_answering() : FetchPki());
          t.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
          if (!stored) {
            t.checker().revocation_store = nullptr;
          }
          t.f.ocsp[kOcspUrl] = unusable(how, t.k.inter, t.k.leaf);
          if (crl == kRevoked) {
            t.f.crl[kInterCrl] = revb::crl("inter", 2, {revb::serial_of(t.k.leaf)});
          }
          if (crl == kNone) {
            t.f.failing = {kInterCrl};
          }
          ASSERT_EQ(t.go(), GTLS_OK);
          ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
          ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
          std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.C());
          ASSERT_EQ(w.size(), 1u) << t.why();
          EXPECT_FALSE(t.p->connected());
          EXPECT_EQ(report_of(t.C()).summary, GTLS_REVOCATION_NOT_RUN) << "nothing is decided yet";
          EXPECT_EQ(w[0].position, 0u);
          EXPECT_EQ(w[0].depth, 0);
          EXPECT_EQ(Bytes(w[0].cert, w[0].cert + w[0].cert_len), t.k.leaf);
          EXPECT_EQ(w[0].request, nullptr);
          EXPECT_EQ(w[0].request_len, 0u);
          EXPECT_EQ(w[0].nonce, nullptr);
          EXPECT_EQ(w[0].max_ocsp_bytes, 0u);
          EXPECT_EQ(w[0].state, GTLS_FETCH_NONE);
          ASSERT_EQ(w[0].url_count, 1u);
          EXPECT_EQ(w[0].urls[0].kind, GCERT_URL_CRL);
          EXPECT_EQ(std::string(w[0].urls[0].url, w[0].urls[0].len), kInterCrl);
          const Bytes late = revb::ocsp(t.k.inter, "inter", 2, t.k.leaf);
          EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, late.data(), late.size()),
              GTLS_ERR_INVALID);
          EXPECT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_ERR_INVALID) << "a want is open";
          const GTLS_Result r = t.fetch_and_resume(t.C());
          EXPECT_EQ(Fetcher::wanted(t.C()), 0u) << "there is no third";
          const GTLS_RevocationReport rep = report_of(t.C());
          EXPECT_EQ(rep.outcome[0].fetched, crl == kNone ? GTLS_FETCH_UNAVAILABLE : GTLS_FETCH_ANSWERED);
          if (crl == kRevoked) {
            EXPECT_EQ(r, GTLS_ERR_CERT_REVOKED);
            expect_failed(t.C(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
          } else if (crl == kNone && hard) {
            EXPECT_EQ(r, GTLS_ERR_CERT_UNCHECKED);
            expect_failed(t.C(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
          } else {
            EXPECT_EQ(r, GTLS_OK);
            ASSERT_TRUE(t.p->connected()) << t.why();
            EXPECT_EQ(rep.outcome[0].status, crl == kClean ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED);
            EXPECT_EQ(rep.outcome[1].status, GCERT_OUTCOME_GOOD) << "the first suspension's answer";
          }
        }
      }
    }
  }
}

/* No second suspension when there is nothing to add: the leaf names no CRL,
 * the want was answered with the CRL, or nothing answered it. */
TEST_P(ClientFetch, NoSecondSuspensionWithoutAnOcspAnswerAndACrl) {
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Fx t(GetParam(), false, which == 0 ? FetchPki({revb::aia_ext({kOcspUrl})}) : FetchPki());
    if (which == 0) {
      t.f.ocsp[kOcspUrl] = unusable(Unusable::BadSignature, t.k.inter, t.k.leaf);
    } else if (which == 1) {
      t.f.ocsp.clear();
      t.f.crl[kInterCrl] = revb::crl("inter", 9, {});   /* not the intermediate's signature */
    } else {
      t.f.ocsp.clear();
      t.f.failing = {kInterCrl};
    }
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
    ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
    EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
    ASSERT_TRUE(t.p->connected()) << t.why();
    EXPECT_EQ(report_of(t.C()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  }
}

/* The second suspension has what the first run left of the budget, and there is
 * none when nothing is left. */
TEST_P(ClientFetch, TheSecondSuspensionNeedsBudgetLeft) {
  unsigned twice = 0;
  unsigned once = 0;
  for (uint32_t budget = 1; budget <= 16; budget++) {
    SCOPED_TRACE(budget);
    Fx t(GetParam());
    t.p->climits.max_revocation_checks = budget;
    t.f.ocsp[kOcspUrl] = unusable(Unusable::BadSignature, t.k.inter, t.k.leaf);
    ASSERT_EQ(t.go(), GTLS_OK);
    unsigned rounds = 0;
    while (Fetcher::wanted(t.C()) != 0 && rounds < 4) {
      rounds++;
      ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
    }
    EXPECT_LE(rounds, 2u);
    EXPECT_LE(report_of(t.C()).checks, budget);
    twice += rounds == 2;
    once += rounds == 1;
  }
  EXPECT_GT(twice, 0u);
  EXPECT_GT(once, 0u) << "a budget the first resume spends";
}

/* The report counts the signatures every run verified, the first run's too:
 * here the one over the root's list, before anything is fetched. */
TEST_P(ClientFetch, TheReportCountsEveryRun) {
  Fx t(GetParam());
  t.store.crl(revb::crl("root", 1, {}));
  t.f.ocsp[kOcspUrl] = unusable(Unusable::BadSignature, t.k.inter, t.k.leaf);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 1u) << "the leaf alone";
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  ASSERT_EQ(Fetcher::wanted(t.C()), 1u);
  ASSERT_EQ(t.fetch_and_resume(t.C()), GTLS_OK) << t.why();
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(report_of(t.C()).checks, 4u);
}

/* The answers of both suspensions count against what the connection holds. */
TEST_P(ClientFetch, TheAnswersOfBothSuspensionsAreBoundedTogether) {
  Fx t(GetParam());
  const Bytes bad = revb::ocsp(t.k.inter, "inter", 9, t.k.leaf);
  const Bytes root = revb::crl("root", 1, {});
  const Bytes crl = revb::crl("inter", 2, {});
  t.p->climits.max_revocation_answer_bytes = static_cast<uint32_t>(bad.size() + root.size() + crl.size() - 1u);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
  ASSERT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_OCSP, bad.data(), bad.size()), GTLS_OK);
  ASSERT_EQ(gtls_conn_revocation_answer(t.C(), 1, GCERT_EVIDENCE_CRL, root.data(), root.size()), GTLS_OK);
  ASSERT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.C()), 1u);
  EXPECT_EQ(gtls_conn_revocation_answer(t.C(), 0, GCERT_EVIDENCE_CRL, crl.data(), crl.size()),
      GTLS_ERR_LIMIT);
  ASSERT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.p->connected()) << t.why();
}

/* A must-staple leaf without a staple refuses at once under fetching too:
 * no fetch could supply the staple RFC 7633 requires. */
TEST_P(ClientFetch, AMustStapleLeafWithoutAStapleRefusesWithoutSuspending) {
  FetchPki k({revb::must_staple_ext(), revb::aia_ext({kOcspUrl}), revb::cdp_ext({kInterCrl})});
  Fx t(GetParam(), false, std::move(k));
  ASSERT_EQ(t.go(), GTLS_OK);
  EXPECT_EQ(Fetcher::wanted(t.C()), 0u);
  expect_failed(t.C(), GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
}

/* ========================================= a server fetching for its client */

class ServerFetch : public ::testing::TestWithParam<Way> {};
INSTANTIATE_TEST_SUITE_P(Ways, ServerFetch,
    ::testing::Values(Way::Tls13, Way::Message, Way::Tls12), way_name);

/* A server's check of its client does the same. */
TEST_P(ServerFetch, AnUnusableOcspAnswerIsFollowedByTheCrl) {
  for (int revoked = 0; revoked < 2; revoked++) {
    for (int hard = 0; hard < 2; hard++) {
      SCOPED_TRACE(::testing::Message() << "revoked " << revoked << " hard " << hard);
      Fx t(GetParam(), true);
      t.checker(true).revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      t.f.ocsp[kOcspUrl] = unusable(Unusable::BadSignature, t.k.inter, t.k.client);
      if (revoked) {
        t.f.crl[kInterCrl] = revb::crl("inter", 2, {revb::serial_of(t.k.client)});
      }
      ASSERT_EQ(t.go(), GTLS_OK);
      ASSERT_EQ(Fetcher::wanted(t.S()), 2u) << t.why();
      ASSERT_EQ(t.fetch_and_resume(t.S()), GTLS_OK) << t.why();
      ASSERT_EQ(Fetcher::wanted(t.S()), 1u) << t.why();
      const GTLS_Result r = t.fetch_and_resume(t.S());
      if (revoked) {
        EXPECT_EQ(r, GTLS_ERR_CERT_REVOKED);
        expect_failed(t.S(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      } else {
        EXPECT_EQ(r, GTLS_OK);
        ASSERT_TRUE(t.p->connected()) << t.why();
        EXPECT_EQ(report_of(t.S()).outcome[0].status, GCERT_OUTCOME_GOOD);
      }
    }
  }
}

/* A server that asks for client certificates suspends after the client's
 * Finished, asks for the client's leaf and intermediate, and sends nothing
 * until the verdict: no ticket under 1.3 (it would carry an identity not yet
 * checked), and under 1.2 neither its ticket nor its Finished. Resumed with
 * good answers, it authenticates the client and the tickets follow. */
TEST_P(ServerFetch, SuspendsAfterTheClientsFinishedAndSendsNoTicketUntilTheVerdict) {
  const Way way = GetParam();
  Fx t(way, true);
  t.p->keys = {tkey(1)};
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_FALSE(gtls_conn_is_failed(t.S())) << t.why();
  EXPECT_FALSE(gtls_conn_is_connected(t.S()));
  ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
  EXPECT_EQ(output_size(way, t.p->s), 0u) << "no ticket, no Finished, nothing";
  EXPECT_EQ(t.policy.calls, 0);
  EXPECT_EQ(gtls_conn_session_count(t.C()), 0u) << "the client was given no ticket";
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.S());
  EXPECT_EQ(Bytes(w[0].cert, w[0].cert + w[0].cert_len), t.k.client);
  ASSERT_EQ(t.fetch_and_resume(t.S()), GTLS_OK) << t.why();
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(t.policy.calls, 1);
  EXPECT_GE(gtls_conn_session_count(t.C()), 1u) << "the ticket came after the verdict";
  GTLS_RevocationReport r = report_of(t.S());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_FETCHED);
}

/* Hard fail and nothing to be had: the client is refused, unchecked, and
 * its authentication says so; a revoked answer refuses it as revoked. */
TEST_P(ServerFetch, UnavailableUnderHardAndARevokedAnswerRefuseTheClient) {
  for (int revoked = 0; revoked < 2; revoked++) {
    SCOPED_TRACE(revoked);
    Fx t(GetParam(), true);
    t.p->scfg.revocation_mode = GTLS_REVOCATION_HARD;
    if (revoked) {
      serve(t.f, t.k, GCERT_OCSP_REVOKED);
    } else {
      t.f.failing = {kOcspUrl, kInterCrl, kRootCrl};
    }
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
    const GTLS_Result want = revoked ? GTLS_ERR_CERT_REVOKED : GTLS_ERR_CERT_UNCHECKED;
    EXPECT_EQ(t.fetch_and_resume(t.S()), want);
    expect_failed(t.S(), want, revoked ? GTLS_ALERT_CERTIFICATE_REVOKED : GTLS_ALERT_CERTIFICATE_UNKNOWN);
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
    EXPECT_EQ(t.policy.calls, 0);
  }
}

/* The policy refuses the client after the resume: access_denied, the
 * client refused, no ticket issued, nothing connected. */
TEST_P(ServerFetch, APolicyRefusalAfterTheResumeRefusesTheClient) {
  Fx t(GetParam(), true);
  t.p->keys = {tkey(1)};
  t.policy.verdict = 0;
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
  EXPECT_EQ(t.fetch_and_resume(t.S()), GTLS_ERR_POLICY);
  expect_failed(t.S(), GTLS_ERR_POLICY, GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
  EXPECT_EQ(t.policy.calls, 1);
  EXPECT_EQ(gtls_conn_session_count(t.C()), 0u);
  EXPECT_FALSE(gtls_conn_is_connected(t.S()));
}

/* Under 1.2 the order already holds: the ticket follows the client's
 * Finished, and so does the suspension, so it is not sent until the
 * verdict; and refused, the server sends none at all. */
TEST(ServerFetch12, NoTicketIsSentBeforeOrWithoutTheVerdict) {
  for (int refuse = 0; refuse < 2; refuse++) {
    SCOPED_TRACE(refuse);
    Fx t(Way::Tls12, true);
    t.p->keys = {tkey(1)};
    t.p->scfg.revocation_mode = refuse ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    t.f.failing = {kOcspUrl, kInterCrl, kRootCrl};
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
    EXPECT_EQ(output_size(Way::Tls12, t.p->s), 0u);
    t.fetch_and_resume(t.S());
    EXPECT_EQ(gtls_conn_session_count(t.C()), refuse ? 0u : 1u);
    EXPECT_EQ(gtls_conn_is_connected(t.C()), refuse ? 0 : 1);
  }
}

/* Records that come while the server is suspended (the client is already
 * connected under 1.3 and writes at once) are held unread, consumed whole,
 * and read in order once the handshake resumes. */
TEST(ServerFetchStream, DataThatComesWhileSuspendedIsHeldAndReadAfterTheResume) {
  Fx t(Way::Tls13, true);
  t.p->keys = {tkey(1)};
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
  ASSERT_TRUE(gtls_conn_is_connected(t.C()));
  const Bytes data = pattern(40000);
  size_t w = 0;
  ASSERT_EQ(gtls_conn_write(t.C(), data.data(), data.size(), &w), GTLS_OK);
  ASSERT_EQ(w, data.size());
  t.p->carry(t.p->c, t.p->s, 7);
  EXPECT_EQ(t.p->s.feed_result, GTLS_OK);
  EXPECT_TRUE(t.p->s.got.empty()) << "nothing is read while suspended";
  EXPECT_EQ(output_size(Way::Tls13, t.p->s), 0u);
  ASSERT_EQ(t.fetch_and_resume(t.S()), GTLS_OK) << t.why();
  drain_reads(t.p->s);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(t.p->s.got, data);
}

/* The client's Finished and the data it wrote right after it, in one feed:
 * the server suspends at the Finished and holds the rest of the feed. */
TEST(ServerFetchStream, TheClientsFinishedAndItsDataInOneFeedAreHeldTogether) {
  Fx t(Way::Tls13, true);
  ASSERT_EQ(t.p->build(), GTLS_OK);
  t.p->carry(t.p->c, t.p->s, 0);  /* the ClientHello */
  t.p->carry(t.p->s, t.p->c, 0);  /* the server's flight */
  ASSERT_TRUE(gtls_conn_is_connected(t.C()));
  const Bytes data = pattern(3000, 5);
  size_t w = 0;
  ASSERT_EQ(gtls_conn_write(t.C(), data.data(), data.size(), &w), GTLS_OK);
  ASSERT_EQ(w, data.size());
  const Bytes out = stream_out(t.C());  /* Certificate to Finished, then the data */
  size_t used = 0;
  ASSERT_EQ(gtls_conn_stream_feed(t.S(), out.data(), out.size(), t.p->now, &used), GTLS_OK);
  EXPECT_EQ(used, out.size());
  ASSERT_EQ(gtls_conn_stream_consume(t.C(), out.size()), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
  drain_reads(t.p->s);
  EXPECT_TRUE(t.p->s.got.empty());
  ASSERT_EQ(t.fetch_and_resume(t.S()), GTLS_OK) << t.why();
  drain_reads(t.p->s);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(t.p->s.got, data);
}

/* More than the application buffer holds came while suspended, and then
 * the client's close_notify: the resume reads all of it, past the buffer's
 * bound (what is held is bounded already), so the end of the stream finds
 * the closure and is clean. */
TEST(ServerFetchStream, HeldDataPastTheApplicationBufferAndAClosureAreAllReadAtTheResume) {
  Fx t(Way::Tls13, true);
  t.p->slimits.max_app_buffer = 20000;
  t.p->auto_read = false;
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
  const Bytes data = pattern(100000, 3);
  size_t at = 0;
  while (at < data.size()) {
    size_t w = 0;
    ASSERT_EQ(gtls_conn_write(t.C(), data.data() + at, data.size() - at, &w), GTLS_OK);
    at += w;
    t.p->carry(t.p->c, t.p->s, 0);
  }
  ASSERT_EQ(gtls_conn_close(t.C()), GTLS_OK);
  t.p->carry(t.p->c, t.p->s, 0);
  ASSERT_EQ(t.p->s.feed_result, GTLS_OK);
  t.f.fetch(t.S());
  ASSERT_EQ(gtls_conn_revocation_resume(t.S(), t.p->now), GTLS_OK) << t.why();
  EXPECT_EQ(gtls_conn_stream_eof(t.S()), GTLS_OK) << "the close_notify was held and read";
  drain_reads(t.p->s);
  EXPECT_EQ(t.p->s.got, data);
}

/* What is held is bounded by max_handshake_total and max_app_buffer
 * together, counting the records' payload: a client's first request larger
 * than the handshake's own bound is held and read; past both it is LIMIT,
 * with the alert this end sends for its own buffers. */
TEST(ServerFetchStream, HeldRecordsAreBoundedByTheHandshakeAndApplicationBuffersTogether) {
  for (int over = 0; over < 2; over++) {
    SCOPED_TRACE(over);
    Fx t(Way::Tls13, true);
    t.p->slimits.max_handshake_total = 32768;
    t.p->slimits.max_app_buffer = 65536;
    t.p->auto_read = false;
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(Fetcher::wanted(t.S()), 2u);
    const Bytes data = pattern(over ? 120000 : 90000, 7);
    size_t at = 0;
    while (at < data.size() && t.p->s.feed_result == GTLS_OK) {
      size_t w = 0;
      ASSERT_EQ(gtls_conn_write(t.C(), data.data() + at, data.size() - at, &w), GTLS_OK);
      at += w;
      t.p->carry(t.p->c, t.p->s, 0);
    }
    if (over) {
      EXPECT_EQ(t.p->s.feed_result, GTLS_ERR_LIMIT);
      expect_failed(t.S(), GTLS_ERR_LIMIT, GTLS_ALERT_INTERNAL_ERROR);
      EXPECT_EQ(Fetcher::wanted(t.S()), 0u);
      continue;
    }
    ASSERT_EQ(t.p->s.feed_result, GTLS_OK);
    t.f.fetch(t.S());
    ASSERT_EQ(gtls_conn_revocation_resume(t.S(), t.p->now), GTLS_OK) << t.why();
    drain_reads(t.p->s);
    EXPECT_EQ(t.p->s.got, data);
  }
}

/* ======================================== the scripted server, message interface */

/** A client over the message interface against the scripted 1.3 server. */
struct Scripted {
  World w;
  SimOptions o;
  Fetcher f;
  FetchPki k;
  std::unique_ptr<SimServer> server;
  Scripted() : o(w.server_options()) {
    o.chain = {k.leaf, k.inter};
    w.cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    serve(f, k);
  }
  /** Start, and feed everything up to and including @p last of the server's flight. */
  GTLS_Result to(const Bytes SimServer::*last) {
    w.build();
    server.reset(new SimServer(o));
    GTLS_Result r = gtls_conn_start(w.conn);
    if (r != GTLS_OK) return r;
    Bytes ch = w.out(GTLS_EPOCH_INITIAL);
    w.drain(GTLS_EPOCH_INITIAL);
    server->accept_hello(ch);
    r = w.feed(GTLS_EPOCH_INITIAL, server->sh_msg);
    if (r != GTLS_OK) return r;
    const Bytes SimServer::*msgs[] = {&SimServer::ee_wire, &SimServer::cert_msg, &SimServer::cv_msg,
        &SimServer::fin_msg};
    for (const Bytes SimServer::*m : msgs) {
      r = w.feed(GTLS_EPOCH_HANDSHAKE, (*server).*m);
      if (r != GTLS_OK || m == last) return r;
    }
    return r;
  }
};

/* The client suspends only once the server has proven possession: not at
 * its Certificate, not at its CertificateVerify, and not at all when its
 * Finished does not verify. */
TEST(ClientFetchScripted, NoSuspensionBeforeTheServersFinishedVerifies) {
  Scripted t;
  ASSERT_EQ(t.to(&SimServer::cert_msg), GTLS_OK);
  EXPECT_EQ(Fetcher::wanted(t.w.conn), 0u) << "the chain alone proves nothing";
  ASSERT_EQ(t.w.feed(GTLS_EPOCH_HANDSHAKE, t.server->cv_msg), GTLS_OK);
  EXPECT_EQ(Fetcher::wanted(t.w.conn), 0u);
  ASSERT_EQ(t.w.feed(GTLS_EPOCH_HANDSHAKE, t.server->fin_msg), GTLS_OK);
  EXPECT_EQ(Fetcher::wanted(t.w.conn), 2u);

  Scripted bad;
  bad.o.bad_finished = true;
  EXPECT_EQ(bad.to(&SimServer::fin_msg), GTLS_ERR_FINISHED);
  EXPECT_EQ(Fetcher::wanted(bad.w.conn), 0u);
}

/* Bytes after the suspending Finished in the same feed are held with the
 * rest, and judged in order once the handshake resumes: at the handshake
 * epoch after the Finished they break the rule that it ends its epoch. */
TEST(ClientFetchScripted, BytesAfterTheFinishedInItsFeedAreHeldAndJudgedAfterTheResume) {
  Scripted t;
  ASSERT_EQ(t.to(&SimServer::cv_msg), GTLS_OK);
  Bytes fin = t.server->fin_msg;
  fin.push_back(0x04);
  EXPECT_EQ(t.w.feed(GTLS_EPOCH_HANDSHAKE, fin), GTLS_OK);
  EXPECT_FALSE(gtls_conn_is_failed(t.w.conn));
  ASSERT_EQ(Fetcher::wanted(t.w.conn), 2u);
  t.f.fetch(t.w.conn);
  EXPECT_EQ(gtls_conn_revocation_resume(t.w.conn, t.w.now), GTLS_ERR_PROTOCOL);
  expect_failed(t.w.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

/** A NewSessionTicket message (RFC 8446 section 4.6.1). */
Bytes new_session_ticket() {
  Bytes body = {0, 0, 0x0e, 0x10, 1, 2, 3, 4, 1, 9, 0, 4, 't', 'k', 't', '1', 0, 0};
  Bytes m = {GTLS_HS_NEW_SESSION_TICKET, 0, 0, static_cast<unsigned char>(body.size())};
  m.insert(m.end(), body.begin(), body.end());
  return m;
}

/* A server's NewSessionTicket right behind its Finished is held while the
 * client is suspended and taken once it has resumed. */
TEST(ClientFetchScripted, ATicketBehindTheFinishedIsHeldAndTakenAfterTheResume) {
  Scripted t;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.w.conn), 2u);
  EXPECT_EQ(t.w.feed(GTLS_EPOCH_APPLICATION, new_session_ticket()), GTLS_OK);
  EXPECT_EQ(gtls_conn_session_count(t.w.conn), 0u) << "held, not read";
  t.f.fetch(t.w.conn);
  ASSERT_EQ(gtls_conn_revocation_resume(t.w.conn, t.w.now), GTLS_OK)
      << result_name(gtls_conn_failure(t.w.conn));
  EXPECT_TRUE(gtls_conn_is_connected(t.w.conn));
  EXPECT_EQ(gtls_conn_session_count(t.w.conn), 1u);
}

/* The message interface holds within the same bound, counting each feed's
 * bytes and not the framing it is kept with (each feed is charged at least
 * five bytes): exactly the bound is held, a byte past it is LIMIT. */
TEST(ClientFetchScripted, WhatTheMessageInterfaceHoldsIsBoundedByItsBytes) {
  Scripted t;
  t.w.limits.max_handshake_total = 16384;
  t.w.limits.max_app_buffer = 16384;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.w.conn), 2u);
  const Bytes piece(8, 0x17);
  for (size_t i = 0; i < 32768 / piece.size(); i++) {
    ASSERT_EQ(t.w.feed(GTLS_EPOCH_APPLICATION, piece), GTLS_OK) << i;
  }
  EXPECT_EQ(t.w.feed(GTLS_EPOCH_APPLICATION, Bytes(1, 0x17)), GTLS_ERR_LIMIT);
  expect_failed(t.w.conn, GTLS_ERR_LIMIT, GTLS_ALERT_INTERNAL_ERROR);
  EXPECT_EQ(Fetcher::wanted(t.w.conn), 0u);
}

/* A feed while suspended is held: it returns OK whatever it carries, and
 * is judged only after the resume, in order, as if it had come then. A
 * handshake message at the handshake epoch after the Finished is then
 * unexpected. */
TEST(ClientFetchScripted, AFeedWhileSuspendedIsHeldAndJudgedAfterTheResume) {
  Scripted t;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  ASSERT_EQ(Fetcher::wanted(t.w.conn), 2u);
  const Bytes stray = {GTLS_HS_FINISHED, 0, 0, 1, 0};
  EXPECT_EQ(t.w.feed(GTLS_EPOCH_HANDSHAKE, stray), GTLS_OK) << "held, not read";
  EXPECT_FALSE(gtls_conn_is_failed(t.w.conn));
  EXPECT_EQ(t.w.out(GTLS_EPOCH_HANDSHAKE).size(), 0u) << "nothing goes out";
  t.f.fetch(t.w.conn);
  EXPECT_EQ(gtls_conn_revocation_resume(t.w.conn, t.w.now), GTLS_ERR_PROTOCOL);
  expect_failed(t.w.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);

  /* The control: the same resume with nothing held connects. */
  Scripted u;
  ASSERT_EQ(u.to(&SimServer::fin_msg), GTLS_OK);
  u.f.fetch(u.w.conn);
  ASSERT_EQ(gtls_conn_revocation_resume(u.w.conn, u.w.now), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(u.w.conn));
  EXPECT_GT(u.w.out(GTLS_EPOCH_HANDSHAKE).size(), 0u) << "the client's Finished";
}

/** A delegated responder the intermediate certified (tag 8), naming the intermediate's CRL. */
struct Responder {
  Bytes cert;
  Bytes staple;
  Responder(const FetchPki & k, const Bytes & leaf) {
    CertSpec rs;
    rs.subject = "responder";
    rs.issuer = "inter";
    rs.key_tag = 8;
    rs.signer_tag = 2;
    rs.serial = 11;
    rs.extra_exts = {revb::ocsp_signing_ext(), revb::cdp_ext({kInterCrl})};
    cert = make_cert(rs);
    revb::Response resp;
    resp.responder_name = "responder";
    resp.signer_tag = 8;
    resp.certs = {cert};
    resp.singles.push_back(revb::single_for(k.inter, leaf));
    staple = revb::build(resp);
  }
};

/* A staple from a delegated responder without id-pkix-ocsp-nocheck waits
 * on the responder's own status (RFC 6960 section 4.2.2.2.1): a depth-1 want
 * for the responder, its issuer the intermediate, with its CRL distribution
 * point and no OCSP request. The intermediate's CRL answers it, and the
 * staple decides the leaf. */
TEST(ClientFetchScripted, ADelegatedRespondersOwnStatusIsADepthOneWant) {
  FetchPki k({});
  Scripted t;
  t.k.leaf = k.leaf;  /* a leaf that names nowhere */
  t.o.chain = {k.leaf, t.k.inter};
  Responder d(t.k, k.leaf);
  t.o.staples = {d.staple};
  t.w.cfg.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.w.conn);
  ASSERT_EQ(w.size(), 2u);
  const GTLS_RevocationWant * leaf = nullptr;
  const GTLS_RevocationWant * resp = nullptr;
  for (const GTLS_RevocationWant & x : w) {
    (x.depth == 0 ? leaf : resp) = &x;
  }
  ASSERT_NE(leaf, nullptr);
  ASSERT_NE(resp, nullptr);
  EXPECT_EQ(leaf->url_count, 0u) << "the leaf names nowhere";
  EXPECT_EQ(resp->position, 0u) << "about the leaf's answer";
  EXPECT_EQ(Bytes(resp->cert, resp->cert + resp->cert_len), d.cert);
  ASSERT_NE(resp->issuer, nullptr);
  EXPECT_EQ(Bytes(resp->issuer, resp->issuer + resp->issuer_len), t.k.inter);
  EXPECT_EQ(resp->request, nullptr) << "no OCSP request at depth 1";
  EXPECT_EQ(resp->max_ocsp_bytes, 0u);
  ASSERT_EQ(resp->url_count, 1u);
  EXPECT_EQ(resp->urls[0].kind, GCERT_URL_CRL);
  const size_t ri = static_cast<size_t>(resp - w.data());
  const Bytes crl = revb::crl("inter", 2, {});
  EXPECT_EQ(gtls_conn_revocation_answer(t.w.conn, ri, GCERT_EVIDENCE_OCSP, crl.data(), crl.size()),
      GTLS_ERR_INVALID) << "depth 1 takes no OCSP response";
  t.f.fetch(t.w.conn);
  ASSERT_EQ(gtls_conn_revocation_resume(t.w.conn, t.w.now), GTLS_OK)
      << result_name(gtls_conn_failure(t.w.conn));
  ASSERT_TRUE(gtls_conn_is_connected(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_UNAVAILABLE);
  EXPECT_EQ(r.outcome[0].fetched_signer, GTLS_FETCH_ANSWERED);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
}

/* An indirect CRL whose issuer is a path certificate other than the
 * leaf's issuer (RFC 5280 section 5.2.5): leaf <- inter1 <- inter2 <- root,
 * the leaf's distribution point naming inter2 as its cRLIssuer, and the
 * store holding inter2's indirect CRL, which does not list the leaf. The
 * check takes inter2 from the path as the list's signer, and inter2's own
 * status, unchecked, is a depth-1 want about it whose issuer is the root,
 * two places above the leaf; it was NULL when only the next certificate was
 * looked at. The root's CRL answers it. */
TEST(ClientFetchScripted, AnIndirectCrlSignerOnThePathIsADepthOneWantWithItsIssuer) {
  auto ca = [](const std::string & subject, const std::string & issuer, unsigned char tag,
                unsigned char signer, unsigned serial, std::vector<Bytes> exts) {
    CertSpec c;
    c.subject = subject;
    c.issuer = issuer;
    c.key_tag = tag;
    c.signer_tag = signer;
    c.ca = true;
    c.serial = serial;
    c.extra_exts = std::move(exts);
    return make_cert(c);
  };
  const Bytes inter2 = ca("inter2", "root", 6, 1, 21, {revb::cdp_ext({kRootCrl})});
  const Bytes inter1 = ca("inter1", "inter2", 5, 6, 22, {});
  /* cRLDistributionPoints: one DistributionPoint with only cRLIssuer [2],
   * a directoryName [4] for inter2. */
  const Bytes cdp = seq({oid(Bytes{0x55, 0x1d, 0x1f}),
      tlv(0x04, seq({seq({tlv(0xa2, tlv(0xa4, cn_name("inter2")))})}))});
  CertSpec l;
  l.subject = "leaf";
  l.issuer = "inter1";
  l.key_tag = 3;
  l.signer_tag = 5;
  l.dns = "example.test";
  l.has_eku = true;
  l.eku_server = true;
  l.serial = 23;
  l.extra_exts = {cdp};
  const Bytes leaf = make_cert(l);
  /* inter2's CRL, marked indirect by its issuingDistributionPoint (critical,
   * indirectCRL [4] TRUE), listing nothing. */
  const Bytes alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  const Bytes idp = seq({oid(Bytes{0x55, 0x1d, 0x1c}), Bytes{0x01, 0x01, 0xff},
      tlv(0x04, seq({tlv(0x84, Bytes{0xff})}))});
  const Bytes tbs = seq({Bytes{0x02, 0x01, 0x01}, alg, cn_name("inter2"), der_time(kNow - 3600),
      der_time(kNow + kDay), tlv(0xa0, seq({idp}))});
  Bytes sig(64);
  ASSERT_EQ(gsec_ed25519_sign(seed_of(6).data(), tbs.data(), tbs.size(), sig.data()), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig.begin(), sig.end());
  const Bytes indirect = seq({tbs, alg, tlv(0x03, bits)});

  Scripted t;
  t.o.chain = {leaf, inter1, inter2};
  revb::Store store;
  store.crl(indirect);
  t.w.cfg.revocation_store = store.store;
  t.w.cfg.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.w.conn);
  const GTLS_RevocationWant * signer = nullptr;
  for (const GTLS_RevocationWant & x : w) {
    if (x.depth == 1) {
      ASSERT_EQ(signer, nullptr) << "one depth-1 want";
      signer = &x;
    }
  }
  ASSERT_NE(signer, nullptr) << w.size() << " wants";
  EXPECT_EQ(signer->position, 0u);
  EXPECT_EQ(Bytes(signer->cert, signer->cert + signer->cert_len), inter2);
  ASSERT_NE(signer->issuer, nullptr) << "the root, which issued inter2, is on the path";
  EXPECT_EQ(Bytes(signer->issuer, signer->issuer + signer->issuer_len), t.k.root);
  ASSERT_EQ(signer->url_count, 1u);
  EXPECT_EQ(std::string(signer->urls[0].url, signer->urls[0].len), kRootCrl);
  t.f.fetch(t.w.conn);
  ASSERT_EQ(gtls_conn_revocation_resume(t.w.conn, t.w.now), GTLS_OK)
      << result_name(gtls_conn_failure(t.w.conn));
  ASSERT_TRUE(gtls_conn_is_connected(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].fetched_signer, GTLS_FETCH_ANSWERED);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
}

/* An indirect CRL whose issuer is on the path below the certificate it
 * speaks for: leaf <- inter1 <- inter2 <- root, inter2's distribution
 * point naming inter1 as its cRLIssuer, and the store holding inter1's
 * indirect CRL, which lists inter2. What a list of a CRL issuer that the
 * certificate issued revokes counts, and nothing else it says; inter1's own
 * status is a depth-1 want about inter2 whose issuer is inter2 itself, at the
 * want's own position. */
TEST(ClientFetchScripted, AnIndirectCrlSignerBelowItsCertificateIsADepthOneWantWithItsIssuer) {
  auto ca = [](const std::string & subject, const std::string & issuer, unsigned char tag,
                unsigned char signer, unsigned serial, std::vector<Bytes> exts) {
    CertSpec c;
    c.subject = subject;
    c.issuer = issuer;
    c.key_tag = tag;
    c.signer_tag = signer;
    c.ca = true;
    c.serial = serial;
    c.extra_exts = std::move(exts);
    return make_cert(c);
  };
  /* cRLDistributionPoints: one DistributionPoint with only cRLIssuer [2],
   * a directoryName [4] for inter1. */
  const Bytes cdp = seq({oid(Bytes{0x55, 0x1d, 0x1f}),
      tlv(0x04, seq({seq({tlv(0xa2, tlv(0xa4, cn_name("inter1")))})}))});
  const Bytes inter2 = ca("inter2", "root", 6, 1, 21, {cdp});
  const Bytes inter1 = ca("inter1", "inter2", 5, 6, 22, {revb::cdp_ext({kInterCrl})});
  CertSpec l;
  l.subject = "leaf";
  l.issuer = "inter1";
  l.key_tag = 3;
  l.signer_tag = 5;
  l.dns = "example.test";
  l.has_eku = true;
  l.eku_server = true;
  l.serial = 23;
  const Bytes leaf = make_cert(l);
  /* inter1's CRL, marked indirect by its issuingDistributionPoint (critical,
   * indirectCRL [4] TRUE), listing inter2. One that did not list it would say
   * nothing: inter2 issued its signer. */
  const Bytes alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  const Bytes idp = seq({oid(Bytes{0x55, 0x1d, 0x1c}), Bytes{0x01, 0x01, 0xff},
      tlv(0x04, seq({tlv(0x84, Bytes{0xff})}))});
  const Bytes entry = seq({tlv(0x02, revb::serial_of(inter2)), der_time(kNow - kDay),
      seq({seq({oid(Bytes{0x55, 0x1d, 0x1d}), Bytes{0x01, 0x01, 0xff},
          tlv(0x04, seq({tlv(0xa4, cn_name("root"))}))})})});
  const Bytes tbs = seq({Bytes{0x02, 0x01, 0x01}, alg, cn_name("inter1"), der_time(kNow - 3600),
      der_time(kNow + kDay), seq({entry}), tlv(0xa0, seq({idp}))});
  Bytes sig(64);
  ASSERT_EQ(gsec_ed25519_sign(seed_of(5).data(), tbs.data(), tbs.size(), sig.data()), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig.begin(), sig.end());
  const Bytes indirect = seq({tbs, alg, tlv(0x03, bits)});

  Scripted t;
  t.o.chain = {leaf, inter1, inter2};
  revb::Store store;
  store.crl(indirect);
  t.w.cfg.revocation_store = store.store;
  t.w.cfg.revocation_mode = GTLS_REVOCATION_SOFT;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.w.conn);
  const GTLS_RevocationWant * signer = nullptr;
  for (const GTLS_RevocationWant & x : w) {
    if (x.depth == 1) {
      ASSERT_EQ(signer, nullptr) << "one depth-1 want";
      signer = &x;
    }
  }
  ASSERT_NE(signer, nullptr) << w.size() << " wants";
  EXPECT_EQ(signer->position, 2u) << "about inter2, whose list inter1 signs";
  EXPECT_EQ(Bytes(signer->cert, signer->cert + signer->cert_len), inter1);
  ASSERT_NE(signer->issuer, nullptr) << "inter2, which issued inter1, is on the path";
  EXPECT_EQ(Bytes(signer->issuer, signer->issuer + signer->issuer_len), inter2);
  ASSERT_EQ(signer->url_count, 1u);
  EXPECT_EQ(std::string(signer->urls[0].url, signer->urls[0].len), kInterCrl);
}

/* A first run the budget cut short is not suspended: a delegated
 * responder's staple costs two verifications and the budget is one, so the
 * leaf is left unchecked for the limit, and a fetch would be for a check
 * with nothing left to finish it. (certificate spends the budget one
 * verification at a time, so a cut run has spent all of it.) */
TEST(ClientFetchScripted, AFirstRunTheBudgetCutShortIsNotSuspended) {
  Scripted t;
  Responder d(t.k, t.k.leaf);
  t.o.staples = {d.staple};
  t.w.limits.max_revocation_checks = 1;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  EXPECT_EQ(Fetcher::wanted(t.w.conn), 0u);
  EXPECT_TRUE(gtls_conn_is_connected(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[0].reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(r.checks, 1u);
}

/* A must-staple leaf whose staple comes from a delegated responder whose
 * own status nothing local gives, beside a store answer that vouches for
 * the leaf: the staple is pending, which must-staple cannot accept, and a
 * fetch can settle it. The handshake suspends with a depth-1 want for the
 * responder; the intermediate's CRL saying nothing of it makes the staple
 * usable and the handshake connects; one that revokes it makes the staple
 * unsatisfactory, which is bad_certificate_status_response. */
TEST(ClientFetchScripted, AMustStapleLeafsPendingStapleIsSettledByAFetch) {
  for (int revoked = 0; revoked < 2; revoked++) {
    SCOPED_TRACE(revoked);
    FetchPki k({revb::must_staple_ext()});
    Scripted t;
    t.k.leaf = k.leaf;
    t.o.chain = {k.leaf, t.k.inter};
    Responder d(t.k, k.leaf);
    t.o.staples = {d.staple};
    revb::Store store;
    store.ocsp(revb::ocsp(t.k.inter, "inter", 2, k.leaf));
    t.w.cfg.revocation_store = store.store;
    t.w.cfg.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
    ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
    std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.w.conn);
    ASSERT_EQ(w.size(), 1u);
    EXPECT_EQ(w[0].depth, 1);
    EXPECT_EQ(w[0].position, 0u);
    EXPECT_EQ(Bytes(w[0].cert, w[0].cert + w[0].cert_len), d.cert);
    ASSERT_EQ(w[0].url_count, 1u);
    EXPECT_EQ(std::string(w[0].urls[0].url, w[0].urls[0].len), kInterCrl);
    const Bytes crl = revb::crl("inter", 2,
        revoked ? std::vector<Bytes>{revb::serial_of(d.cert)} : std::vector<Bytes>{});
    ASSERT_EQ(gtls_conn_revocation_answer(t.w.conn, 0, GCERT_EVIDENCE_CRL, crl.data(), crl.size()),
        GTLS_OK);
    GTLS_Result res = gtls_conn_revocation_resume(t.w.conn, t.w.now);
    GTLS_RevocationReport r = report_of(t.w.conn);
    EXPECT_EQ(r.must_staple, 1);
    EXPECT_EQ(r.outcome[0].fetched_signer, GTLS_FETCH_ANSWERED);
    if (revoked) {
      EXPECT_EQ(res, GTLS_ERR_CERT_STATUS);
      expect_failed(t.w.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    } else {
      ASSERT_EQ(res, GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
      EXPECT_TRUE(gtls_conn_is_connected(t.w.conn));
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
      EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
    }
  }
}

/* Each want maps to the path: its certificate is the one at its position
 * and its issuer the next, and no want is about the anchor. */
TEST(ClientFetchScripted, EveryWantIsAboutAPathCertificateAndNeverTheAnchor) {
  Scripted t;
  ASSERT_EQ(t.to(&SimServer::fin_msg), GTLS_OK);
  const Bytes * path[] = {&t.k.leaf, &t.k.inter, &t.k.root};
  std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(t.w.conn);
  ASSERT_EQ(w.size(), 2u);
  for (size_t i = 0; i < w.size(); i++) {
    const GTLS_RevocationWant & x = w[i];
    EXPECT_EQ(x.position, i);
    ASSERT_LT(x.position, 2u) << "not the anchor";
    EXPECT_EQ(Bytes(x.cert, x.cert + x.cert_len), *path[x.position]);
    ASSERT_NE(x.issuer, nullptr);
    EXPECT_EQ(Bytes(x.issuer, x.issuer + x.issuer_len), *path[x.position + 1]);
    EXPECT_NE(Bytes(x.cert, x.cert + x.cert_len), t.k.root);
  }
}

/* ========================================================= allocation */

/* Each allocation of a handshake that suspends, is answered and resumes,
 * failed in turn: every failure is OOM, an answer that cannot be copied
 * leaves its want open and the connection suspended, and nothing leaks,
 * freed suspended or failed. */
TEST(FetchAllocation, FailingEachAllocationAcrossSuspendAnswerAndResumeLeaksNothing) {
  for (int twice = 0; twice < 2; twice++) {
  SCOPED_TRACE(twice);
  bool completed = false;
  int in_answer = 0;
  int in_resume = 0;
  int suspended = 0;
  for (long n = 0; !completed && n < 6000; n++) {
    TestAlloc alloc;
    {
      Scripted t;
      if (twice) {
        t.f.ocsp[kOcspUrl] = unusable(Unusable::BadSignature, t.k.inter, t.k.leaf);
      }
      revb::Store store;
      t.w.cfg.revocation_store = store.store;
      t.w.cfg.trust = t.w.trust->store;
      t.w.cfg.limits = &t.w.limits;
      alloc.count = 0;
      alloc.fail_at = n;
      GTLS_Result r = gtls_context_new(&alloc.a, &t.w.cfg, &t.w.ctx);
      if (r == GTLS_OK) {
        r = gtls_conn_new(t.w.ctx, t.w.host.data(), t.w.host.size(), &t.w.conn);
      }
      if (r == GTLS_OK) {
        SimServer server(t.o);
        r = t.w.run(server);
      }
      while (r == GTLS_OK && Fetcher::wanted(t.w.conn) != 0) {
        suspended++;
        t.f.fetch(t.w.conn);
        bool oom = false;
        for (GTLS_Result a : t.f.results) {
          if (a == GTLS_ERR_OOM) oom = true;
          else EXPECT_EQ(a, GTLS_OK) << "allocation " << n;
        }
        if (oom) {
          in_answer++;
          EXPECT_FALSE(gtls_conn_is_failed(t.w.conn));
          EXPECT_NE(Fetcher::wanted(t.w.conn), 0u) << "still suspended";
          r = GTLS_ERR_OOM;
        } else {
          r = gtls_conn_revocation_resume(t.w.conn, t.w.now);
          if (r == GTLS_ERR_OOM) {
            in_resume++;
          }
        }
      }
      if (r == GTLS_OK) {
        completed = gtls_conn_is_connected(t.w.conn) != 0;
        EXPECT_TRUE(completed) << "allocation " << n;
        EXPECT_EQ(report_of(t.w.conn).summary, GTLS_REVOCATION_CHECKED);
      } else {
        EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n << " " << result_name(r);
      }
    }
    EXPECT_EQ(alloc.live, 0) << "allocation " << n;
  }
  EXPECT_TRUE(completed);
  EXPECT_GT(suspended, 10);
  EXPECT_GE(in_answer, 1) << "the sweep failed an answer's copy";
  EXPECT_GE(in_resume, 3) << "the sweep reached inside the resume";
  }
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
