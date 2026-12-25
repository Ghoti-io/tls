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
 * A client's revocation check of the server's path: the configuration, the
 * status_request every hello offers, staples (TLS 1.3 entries, the TLS 1.2
 * CertificateStatus), the check where the server has proven possession of its
 * key, must-staple, the results and alerts, and the report.
 *
 * TLS 1.3 staples are sent by the scripted server over the message
 * interface (QUIC's), with evidence from revocation_build.h for sim.h's
 * Ed25519 PKI; TLS 1.3 over the record stream is this library's own server,
 * which staples nothing yet, so its rows are the ones a store decides; TLS
 * 1.2 is the scripted 1.2 server over the stream, with OpenSSL's evidence
 * from tests/data/revocation.
 */

#include "clientauth.h"

#include <algorithm>
#include "loop.h"
#include "revocation_build.h"

#include <ghoti.io/certificate/ocsp.h>

using namespace gtlstest;

namespace {

/* ------------------------------------------------------------ evidence */

/** sim.h's Pki: root (tag 1) -> inter (tag 2) -> leaf (tag 3). */
Bytes leaf_ocsp(const Pki & k, unsigned status = GCERT_OCSP_GOOD, int64_t this_update = kNow - 3600,
    int64_t next_update = kNow + kDay) {
  return revb::ocsp(k.inter, "inter", 2, k.leaf, status, this_update, next_update);
}
Bytes inter_ocsp(const Pki & k, unsigned status = GCERT_OCSP_GOOD) {
  return revb::ocsp(k.root, "root", 1, k.inter, status);
}
/** The root's CRL, listing @p serials. */
Bytes root_crl(const std::vector<Bytes> & serials = {}) { return revb::crl("root", 1, serials); }

/** A must-staple leaf for sim.h's Pki: the same names and keys, and the TLS feature extension. */
Bytes must_staple_leaf() {
  CertSpec l;
  l.subject = "leaf";
  l.issuer = "inter";
  l.key_tag = 3;
  l.signer_tag = 2;
  l.dns = "example.test";
  l.has_eku = true;
  l.eku_server = true;
  l.serial = 7;
  l.extra_exts = {revb::must_staple_ext()};
  return make_cert(l);
}

GTLS_RevocationReport report_of(const GTLS_Conn * conn) {
  GTLS_RevocationReport r;
  std::memset(&r, 0x5a, sizeof r);
  EXPECT_EQ(gtls_conn_revocation(conn, &r), GTLS_OK);
  return r;
}

void expect_failed(const GTLS_Conn * conn, GTLS_Result result, unsigned alert) {
  EXPECT_EQ(gtls_conn_failure(conn), result) << result_name(gtls_conn_failure(conn));
  EXPECT_EQ(gtls_conn_alert(conn), alert);
}

/* ------------------------------------------- TLS 1.3, message interface */

/** A client over the message interface, the scripted 1.3 server, and evidence. */
struct Msg13 {
  World w;
  SimOptions o;
  revb::Store store;
  explicit Msg13() : o(w.server_options()) {}
  /** Build the client (store attached when @p use_store) and run the handshake. */
  GTLS_Result go(bool use_store = true) {
    if (use_store) {
      w.cfg.revocation_store = store.store;
    }
    w.build();
    if (::testing::Test::HasFatalFailure()) {
      return GTLS_ERR_INTERNAL;
    }
    server.reset(new SimServer(o));
    return w.run(*server);
  }
  std::unique_ptr<SimServer> server;
};

TEST(Revocation13, AGoodStapleAndTheCasCrlInTheStoreConnectWithEveryCertificateGood) {
  Msg13 t;
  t.o.staples = {leaf_ocsp(t.w.pki)};
  t.store.crl(root_crl());
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(gtls_conn_is_connected(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.result, GTLS_OK);
  EXPECT_EQ(r.must_staple, 0);
  ASSERT_EQ(r.count, 3u) << "leaf, intermediate, anchor";
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.outcome[0].stapled, 1);
  EXPECT_EQ(r.outcome[0].bad_staple, 0);
  EXPECT_EQ(r.outcome[0].expires, kNow + kDay + GCERT_REVOCATION_SKEW_DEFAULT) << "nextUpdate plus the skew";
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[1].source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.outcome[1].stapled, 0);
  EXPECT_EQ(r.outcome[2].status, GCERT_OUTCOME_NOT_CHECKED) << "the anchor";
  EXPECT_GE(r.checks, 2u);

  /* The peer chain carries the same report, aligned with its path. */
  GTLS_PeerChain chain;
  ASSERT_EQ(gtls_conn_peer_chain(t.w.conn, &chain), GTLS_OK);
  ASSERT_NE(chain.revocation, nullptr);
  EXPECT_EQ(chain.path_count + 1u, chain.revocation->count);
  EXPECT_EQ(chain.revocation->outcome[1].source, GCERT_SOURCE_STORE);
}

TEST(Revocation13, AStapleThatSaysRevokedIsCertificateRevoked) {
  Msg13 t;
  t.o.staples = {leaf_ocsp(t.w.pki, GCERT_OCSP_REVOKED)};
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_REVOKED);
  expect_failed(t.w.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.result, GTLS_ERR_CERT_REVOKED);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.outcome[0].revoked_at, kNow - kDay);
  EXPECT_EQ(r.outcome[0].reason_code, 1);
}

class Revocation13Modes : public ::testing::TestWithParam<GTLS_RevocationMode> {};

/* RFC 6066 section 8: an unsatisfactory staple aborts, whatever else
 * vouches for the certificate and whatever the mode. */
TEST_P(Revocation13Modes, AStaleStapleBesideAGoodStoreIsBadCertificateStatus) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  t.o.staples = {leaf_ocsp(t.w.pki, GCERT_OCSP_GOOD, kNow - 2 * kDay, kNow - 3600)};
  t.store.ocsp(leaf_ocsp(t.w.pki));
  t.store.crl(root_crl());
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_STATUS);
  expect_failed(t.w.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
  GTLS_RevocationReport r = report_of(t.w.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD) << "the store vouched for it";
  EXPECT_EQ(r.outcome[0].bad_staple, 1);
  EXPECT_EQ(r.outcome[0].staple_reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_BAD_STAPLE) << "never CHECKED once a staple was bad";
}

/* A staple about another certificate is as unsatisfactory as a stale one. */
TEST_P(Revocation13Modes, AStapleAboutAnotherCertificateIsBadCertificateStatus) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  t.o.staples = {revb::ocsp(t.w.pki.inter, "inter", 2, must_staple_leaf())};
  EXPECT_EQ(t.go(false), GTLS_ERR_CERT_STATUS);
  expect_failed(t.w.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
}

TEST_P(Revocation13Modes, NoEvidenceIsUncheckedUnderSoftAndRefusedUnderHard) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  GTLS_Result r = t.go(false);
  GTLS_RevocationReport rep = report_of(t.w.conn);
  ASSERT_EQ(rep.count, 3u);
  EXPECT_EQ(rep.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(rep.outcome[0].reason, GCERT_REVOCATION_NONE) << "there was no evidence at all";
  EXPECT_EQ(rep.outcome[1].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(rep.summary, GTLS_REVOCATION_PARTLY);
  if (GetParam() == GTLS_REVOCATION_SOFT) {
    EXPECT_EQ(r, GTLS_OK);
    EXPECT_TRUE(gtls_conn_is_connected(t.w.conn));
    EXPECT_EQ(rep.result, GTLS_OK);
  } else {
    EXPECT_EQ(r, GTLS_ERR_CERT_UNCHECKED);
    expect_failed(t.w.conn, GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    EXPECT_EQ(rep.result, GTLS_ERR_CERT_UNCHECKED);
  }
}

/* An answer that is no answer (responseStatus tryLater, RFC 6960 section 4.2.1)
 * has the five octets of a well-formed OCSPResponse and vouches for nothing. */
TEST_P(Revocation13Modes, AStapleThatIsAnUnsuccessfulResponseIsBadCertificateStatus) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  t.o.staples = {Bytes{0x30, 0x03, 0x0a, 0x01, 0x03}};
  t.store.ocsp(leaf_ocsp(t.w.pki));
  t.store.crl(root_crl());
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_STATUS);
  expect_failed(t.w.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
}

/* The peer sends a second certificate with the issuer's name and a key of its
 * own, first where a search by name would find it, and signs the staple with
 * that key. The issuer is the one the path was validated through. */
TEST_P(Revocation13Modes, AStapleSignedByAnIssuerOnlyThePeerVouchesForIsBadCertificateStatus) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  CertSpec d;
  d.subject = "inter";
  d.issuer = "root";
  d.key_tag = 9;
  d.signer_tag = 9;
  d.ca = true;
  const Bytes decoy = make_cert(d);
  t.o.chain = {t.w.pki.leaf, decoy, t.w.pki.inter};
  t.o.staples = {revb::ocsp(decoy, "inter", 9, t.w.pki.leaf)};
  t.store.crl(root_crl());
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_STATUS) << result_name(gtls_conn_failure(t.w.conn));
  expect_failed(t.w.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
  /* The same list with an honest staple connects: the decoy alone is harmless. */
  Msg13 honest;
  honest.w.cfg.revocation_mode = GetParam();
  honest.o.chain = {honest.w.pki.leaf, decoy, honest.w.pki.inter};
  honest.o.staples = {leaf_ocsp(honest.w.pki)};
  honest.store.crl(root_crl());
  EXPECT_EQ(honest.go(), GTLS_OK) << result_name(gtls_conn_failure(honest.w.conn));
}

/* The leaf names no OCSP responder and brings no staple: that there is nothing
 * to ask by OCSP does not make the CRL that lists it go unread. */
TEST_P(Revocation13Modes, ACrlInTheStoreRevokesALeafThatNamesNoResponder) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  t.store.crl(revb::crl("inter", 2, {revb::serial_of(t.w.pki.leaf)}));
  t.store.crl(root_crl());
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_REVOKED);
  expect_failed(t.w.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  GTLS_RevocationReport r = report_of(t.w.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
}

/* A CRL that has expired since it was added still refuses the leaf it revokes
 * for good, in both modes, and says that the list was stale. An entry with no
 * reason is unspecified, and permanent. A hold may have been lifted since: the
 * leaf is unchecked, as with no evidence. */
TEST_P(Revocation13Modes, AnExpiredCrlThatListsTheLeafRefusesItUnlessItIsAHold) {
  for (int reason : {-1, 1, 6}) {
    SCOPED_TRACE(reason);
    Msg13 t;
    t.w.cfg.revocation_mode = GetParam();
    t.store.crl(revb::crl("inter", 2, {revb::serial_of(t.w.pki.leaf)}, kNow - 9 * kDay, kNow - 2 * kDay, reason),
        kNow - 5 * kDay);
    t.store.crl(root_crl());
    const GTLS_Result result = t.go();
    GTLS_RevocationReport r = report_of(t.w.conn);
    ASSERT_EQ(r.count, 3u);
    if (reason == 6) {
      EXPECT_EQ(result, GetParam() == GTLS_REVOCATION_SOFT ? GTLS_OK : GTLS_ERR_CERT_UNCHECKED);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(r.outcome[0].stale, 0);
      EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
    } else {
      EXPECT_EQ(result, GTLS_ERR_CERT_REVOKED);
      expect_failed(t.w.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
      EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
      EXPECT_EQ(r.outcome[0].stale, 1);
      EXPECT_EQ(r.outcome[0].reason_code, reason);
      EXPECT_LT(r.outcome[0].expires, kNow);
      EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
    }
    EXPECT_EQ(r.outcome[1].stale, 0);
  }
}

/* A delta CRL with no complete list: the certificate is looked for on the
 * delta first (RFC 5280 6.3.3 (i)), so a permanent revocation there refuses in
 * either mode, in force or expired. A hold, or not naming the leaf, is no
 * evidence. */
TEST_P(Revocation13Modes, ADeltaCrlAloneRefusesALeafItRevokesForGood) {
  for (int old = 0; old < 2; old++) {
    for (int reason : {-1, 1, 6, 99}) {
      SCOPED_TRACE(::testing::Message() << (old ? "expired " : "in force ") << reason);
      const bool revoked = reason < 6;
      if (old && reason == 99) {
        continue;  /* nothing the store keeps */
      }
      Msg13 t;
      t.w.cfg.revocation_mode = GetParam();
      const Bytes serial = reason == 99 ? Bytes{0x77} : revb::serial_of(t.w.pki.leaf);
      t.store.crl(revb::crl("inter", 2, {serial}, old ? kNow - 9 * kDay : kNow - 3600,
                      old ? kNow - 2 * kDay : kNow + kDay, reason == 99 ? 1 : reason, 7, 6),
          old ? kNow - 5 * kDay : kNow);
      t.store.crl(root_crl());
      const GTLS_Result none =
          GetParam() == GTLS_REVOCATION_SOFT ? GTLS_OK : GTLS_ERR_CERT_UNCHECKED;
      EXPECT_EQ(t.go(), revoked ? GTLS_ERR_CERT_REVOKED : none);
      GTLS_RevocationReport r = report_of(t.w.conn);
      ASSERT_EQ(r.count, 3u);
      EXPECT_EQ(r.outcome[0].status, revoked ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(r.outcome[0].delta_only, revoked ? 1 : 0);
      EXPECT_EQ(r.outcome[0].stale, revoked && old ? 1 : 0);
      EXPECT_EQ(r.outcome[1].delta_only, 0);
      if (revoked) {
        expect_failed(t.w.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
        EXPECT_EQ(r.outcome[0].reason_code, reason);
      } else {
        /* An expired hold is not kept, so there is nothing to give a reason. */
        EXPECT_EQ(r.outcome[0].reason, old ? GCERT_REVOCATION_NONE : GCERT_REVOCATION_SCOPE);
      }
    }
  }
}

/* Two lists without cRLNumbers: the one issued later is the current one. */
TEST_P(Revocation13Modes, WithoutNumbersTheListIssuedLaterDecides) {
  for (int gone = 0; gone < 2; gone++) {
    SCOPED_TRACE(gone);
    Msg13 t;
    t.w.cfg.revocation_mode = GetParam();
    t.store.crl(revb::crl("inter", 2, {revb::serial_of(t.w.pki.leaf)}, kNow - 9 * kDay, kNow - 2 * kDay, 1),
        kNow - 5 * kDay);
    t.store.crl(revb::crl("inter", 2, {}, gone ? kNow - 3600 : kNow - 20 * kDay, kNow + kDay));
    t.store.crl(root_crl());
    EXPECT_EQ(t.go(), gone ? GTLS_OK : GTLS_ERR_CERT_REVOKED);
    GTLS_RevocationReport r = report_of(t.w.conn);
    ASSERT_EQ(r.count, 3u);
    EXPECT_EQ(r.outcome[0].status, gone ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(r.outcome[0].stale, gone ? 0 : 1);
  }
}

/* An expired list that does not name the leaf vouches for nothing. */
TEST_P(Revocation13Modes, AnExpiredCrlIsNeverAGoodAnswer) {
  Msg13 t;
  t.w.cfg.revocation_mode = GetParam();
  t.store.crl(revb::crl("inter", 2, {Bytes{0x77}}, kNow - 9 * kDay, kNow - 2 * kDay), kNow - 5 * kDay);
  t.store.crl(root_crl());
  EXPECT_EQ(t.go(), GetParam() == GTLS_REVOCATION_SOFT ? GTLS_OK : GTLS_ERR_CERT_UNCHECKED);
  GTLS_RevocationReport r = report_of(t.w.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[0].reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(r.outcome[0].stale, 0);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
}

/* A good staple does not take back what an expired list says for good, issued
 * after the list or with it. A hold on such a list is no evidence. */
TEST_P(Revocation13Modes, AGoodStapleNeverOutweighsAnExpiredCrlThatRevokes) {
  for (int reason : {-1, 1, 6}) {
    for (int later = 0; later < 2; later++) {
      SCOPED_TRACE(::testing::Message() << reason << " later " << later);
      const bool good = reason == 6;
      Msg13 t;
      t.w.cfg.revocation_mode = GetParam();
      t.o.staples = {revb::ocsp(t.w.pki.inter, "inter", 2, t.w.pki.leaf, GCERT_OCSP_GOOD,
          later ? kNow - 3600 : kNow - 9 * kDay)};
      t.store.crl(revb::crl("inter", 2, {revb::serial_of(t.w.pki.leaf)}, kNow - 9 * kDay, kNow - 2 * kDay, reason),
          kNow - 5 * kDay);
      t.store.crl(root_crl());
      EXPECT_EQ(t.go(), good ? GTLS_OK : GTLS_ERR_CERT_REVOKED);
      GTLS_RevocationReport r = report_of(t.w.conn);
      ASSERT_EQ(r.count, 3u);
      EXPECT_EQ(r.outcome[0].status, good ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_REVOKED);
      EXPECT_EQ(r.outcome[0].stale, good ? 0 : 1);
      EXPECT_EQ(r.outcome[0].bad_staple, 0);
    }
  }
}

/* An expired OCSP answer that says revoked: a stated permanent reason still
 * refuses; without a reason, or for unspecified, it may be a hold, and leaves
 * the leaf unchecked. As a staple it ends the handshake whatever it says. */
TEST_P(Revocation13Modes, AnExpiredOcspAnswerRevokesOnlyForAStatedPermanentReason) {
  for (int reason : {-1, 0, 1, 6}) {
    SCOPED_TRACE(reason);
    Msg13 t;
    t.w.cfg.revocation_mode = GetParam();
    const Bytes old = revb::ocsp(t.w.pki.inter, "inter", 2, t.w.pki.leaf, GCERT_OCSP_REVOKED, kNow - 9 * kDay,
        kNow - 2 * kDay, Bytes(), reason);
    t.store.ocsp(old, kNow - 5 * kDay);
    t.store.crl(root_crl());
    const GTLS_Result none = GetParam() == GTLS_REVOCATION_SOFT ? GTLS_OK : GTLS_ERR_CERT_UNCHECKED;
    EXPECT_EQ(t.go(), reason == 1 ? GTLS_ERR_CERT_REVOKED : none);
    EXPECT_EQ(report_of(t.w.conn).outcome[0].stale, reason == 1 ? 1 : 0);

    Msg13 s;
    s.w.cfg.revocation_mode = GetParam();
    s.o.staples = {old};
    s.store.crl(root_crl());
    EXPECT_EQ(s.go(), reason == 1 ? GTLS_ERR_CERT_REVOKED : GTLS_ERR_CERT_STATUS);
    GTLS_RevocationReport r = report_of(s.w.conn);
    EXPECT_EQ(r.outcome[0].bad_staple, 1);
    EXPECT_EQ(r.outcome[0].staple_reason, GCERT_REVOCATION_STALE);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_BAD_STAPLE);
  }
}

INSTANTIATE_TEST_SUITE_P(Both, Revocation13Modes,
    ::testing::Values(GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD),
    [](const ::testing::TestParamInfo<GTLS_RevocationMode> & i) {
      return std::string(i.param == GTLS_REVOCATION_SOFT ? "Soft" : "Hard");
    });

/* An intermediate's staple (entry 2) is checked against entry 3, here the
 * anchor, and the leaf's absence of one leaves the leaf unchecked. */
TEST(Revocation13, AnIntermediatesStapleIsCheckedAgainstItsOwnIssuer) {
  Msg13 t;
  t.o.staples = {Bytes(), inter_ocsp(t.w.pki)};
  ASSERT_EQ(t.go(false), GTLS_OK);
  GTLS_RevocationReport r = report_of(t.w.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[0].stapled, 0);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[1].source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.outcome[1].stapled, 1);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
}

/** root (1) -> inter1 (4) -> inter2 (5) -> leaf (3): a path whose order matters. */
struct LongPki {
  Bytes root, inter1, inter2, leaf;
  LongPki() {
    Pki k;
    root = k.root;
    CertSpec a;
    a.subject = "inter1";
    a.issuer = "root";
    a.key_tag = 4;
    a.signer_tag = 1;
    a.ca = true;
    inter1 = make_cert(a);
    CertSpec b;
    b.subject = "inter2";
    b.issuer = "inter1";
    b.key_tag = 5;
    b.signer_tag = 4;
    b.ca = true;
    inter2 = make_cert(b);
    CertSpec l;
    l.subject = "leaf";
    l.issuer = "inter2";
    l.key_tag = 3;
    l.signer_tag = 5;
    l.dns = "example.test";
    l.has_eku = true;
    l.eku_server = true;
    leaf = make_cert(l);
  }
};

TEST(Revocation13, EveryStapleOfALongerPathIsCheckedAgainstTheCertificateAfterIt) {
  LongPki k;
  Msg13 t;
  t.o.chain = {k.leaf, k.inter2, k.inter1};
  t.o.staples = {revb::ocsp(k.inter2, "inter2", 5, k.leaf), revb::ocsp(k.inter1, "inter1", 4, k.inter2),
      revb::ocsp(k.root, "root", 1, k.inter1)};
  ASSERT_EQ(t.go(false), GTLS_OK);
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  ASSERT_EQ(r.count, 4u);
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(r.outcome[i].status, GCERT_OUTCOME_GOOD) << i;
    EXPECT_EQ(r.outcome[i].source, GCERT_SOURCE_STAPLE) << i;
  }
}

/* A chain that repeats a certificate still finds the staple that came with
 * either copy, and a staple on a certificate off the path is ignored. */
TEST(Revocation13, StaplesGoToPathCertificatesByIdentityAndOneOffThePathIsIgnored) {
  Msg13 t;
  Bytes stray = LongPki().inter1;
  t.o.chain = {t.w.pki.leaf, t.w.pki.inter, stray, t.w.pki.inter};
  t.o.staples = {leaf_ocsp(t.w.pki),
      Bytes(),
      leaf_ocsp(t.w.pki, GCERT_OCSP_GOOD, kNow - 2 * kDay, kNow - 3600), /* stale, and off the path */
      inter_ocsp(t.w.pki)};
  ASSERT_EQ(t.go(false), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[1].source, GCERT_SOURCE_STAPLE) << "the second copy's staple";
}

TEST(Revocation13, UnderLeafScopeAnIntermediateTheStoreRevokesIsReportedNotChecked) {
  Msg13 t;
  t.w.cfg.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
  t.o.staples = {leaf_ocsp(t.w.pki)};
  t.store.crl(root_crl({revb::serial_of(t.w.pki.inter)}));
  ASSERT_EQ(t.go(), GTLS_OK);
  GTLS_RevocationReport r = report_of(t.w.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED) << "everything in scope was decided";
}

TEST(Revocation13, UnderPathScopeTheSameRevokedIntermediateRefuses) {
  Msg13 t;
  t.o.staples = {leaf_ocsp(t.w.pki)};
  t.store.crl(root_crl({revb::serial_of(t.w.pki.inter)}));
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_REVOKED);
  expect_failed(t.w.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  GTLS_RevocationReport r = report_of(t.w.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.outcome[1].source, GCERT_SOURCE_STORE);
}

/* ------------------------------------------------------------ must-staple */

TEST(Revocation13, AMustStapleLeafWithoutAStapleIsRefusedEvenWithAGoodStore) {
  Msg13 t;
  t.o.chain = {must_staple_leaf(), t.w.pki.inter};
  t.store.ocsp(revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0]));
  t.store.crl(root_crl());
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_STATUS);
  expect_failed(t.w.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.must_staple, 1);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD) << "the store vouched; must-staple asks for a staple";
  EXPECT_EQ(r.result, GTLS_ERR_CERT_STATUS);
}

TEST(Revocation13, AMustStapleLeafWithAGoodStapleConnects) {
  Msg13 t;
  t.o.chain = {must_staple_leaf(), t.w.pki.inter};
  t.o.staples = {revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0])};
  ASSERT_EQ(t.go(false), GTLS_OK);
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.must_staple, 1);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
}

/* The store's answer outlasts the staple, so it decides; the check still
 * reports the staple usable on its own, so must-staple is satisfied. */
TEST(Revocation13, AMustStapleLeafsStapleIsJudgedOnItsOwnWhenTheStoreDecides) {
  Msg13 t;
  t.o.chain = {must_staple_leaf(), t.w.pki.inter};
  t.o.staples = {revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0])};
  t.store.ocsp(revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0], GCERT_OCSP_GOOD, kNow - 600,
      kNow + 3 * kDay));
  ASSERT_EQ(t.go(), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.must_staple, 1);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE) << "the answer that expires last";
  EXPECT_EQ(r.outcome[0].stapled, 1);
}

/** A delegated responder the intermediate certified (tag 8, serial 11),
 * and a staple it signed saying @p leaf is good. */
struct Delegated {
  Bytes responder;
  Bytes staple;
  Delegated(const Pki & k, const Bytes & leaf) {
    CertSpec rs;
    rs.subject = "responder";
    rs.issuer = "inter";
    rs.key_tag = 8;
    rs.signer_tag = 2;
    rs.serial = 11;
    rs.extra_exts = {revb::ocsp_signing_ext()};
    responder = make_cert(rs);
    revb::Response resp;
    resp.responder_name = "responder";
    resp.signer_tag = 8;
    resp.certs = {responder};
    resp.singles.push_back(revb::single_for(k.inter, leaf));
    staple = revb::build(resp);
  }
};

/* A staple from a delegated responder whose own status nothing here
 * answers is pending, not unsatisfactory (a fetch could make it usable),
 * and the store decides the leaf good; must-staple is unmet for want of
 * evidence, so the refusal is unchecked (46), in every mode, and the leaf's
 * reason names the responder. */
TEST(Revocation13, AMustStapleLeafsStapleWaitingOnItsResponderIsUnchecked) {
  for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
    Msg13 t;
    t.w.cfg.revocation_mode = mode;
    t.o.chain = {must_staple_leaf(), t.w.pki.inter};
    Delegated d(t.w.pki, t.o.chain[0]);
    t.o.staples = {d.staple};
    t.store.ocsp(revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0]));
    t.store.crl(root_crl());
    EXPECT_EQ(t.go(), GTLS_ERR_CERT_UNCHECKED) << mode;
    expect_failed(t.w.conn, GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    GTLS_RevocationReport r = report_of(t.w.conn);
    ASSERT_EQ(r.count, 3u);
    EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD) << "the store vouched";
    EXPECT_EQ(r.outcome[0].bad_staple, 0) << "pending, not unsatisfactory";
    EXPECT_EQ(r.outcome[0].reason, GCERT_REVOCATION_RESPONDER_UNCHECKED) << "the status it waits on";
    EXPECT_EQ(r.outcome[0].staple_reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
  }
  /* The same staple without must-staple: the store decides, and it connects. */
  Msg13 u;
  Delegated d(u.w.pki, u.w.pki.leaf);
  u.o.staples = {d.staple};
  u.store.ocsp(leaf_ocsp(u.w.pki));
  EXPECT_EQ(u.go(), GTLS_OK) << result_name(gtls_conn_failure(u.w.conn));
}

/* The same delegated staple when the store also holds the intermediate's
 * CRL, which says the responder is not revoked: the staple is usable on its
 * own with that evidence, so must-staple is met though the store's answer
 * for the leaf is the one that decided. */
TEST(Revocation13, AMustStapleLeafsDelegatedStapleWhoseResponderTheStoreClearsConnects) {
  for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
    Msg13 t;
    t.w.cfg.revocation_mode = mode;
    t.o.chain = {must_staple_leaf(), t.w.pki.inter};
    Delegated d(t.w.pki, t.o.chain[0]);
    t.o.staples = {d.staple};
    t.store.ocsp(revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0], GCERT_OCSP_GOOD, kNow - 600,
        kNow + 3 * kDay));
    t.store.crl(revb::crl("inter", 2, {}));
    t.store.crl(root_crl());
    ASSERT_EQ(t.go(), GTLS_OK) << mode << " " << result_name(gtls_conn_failure(t.w.conn));
    GTLS_RevocationReport r = report_of(t.w.conn);
    EXPECT_EQ(r.must_staple, 1);
    EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE) << "the answer that expires last decided";
    EXPECT_EQ(r.outcome[0].stapled, 1);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  }
}

/* The budget can run out before the leaf's staple is read in full: a
 * delegated responder's staple costs two verifications and the budget is
 * one, so the staple is unjudged and the leaf left unchecked for the limit,
 * beside a store answer that would have vouched. Must-staple is unmet for
 * want of checks, so the refusal is unchecked (46), in every mode, never a
 * bad staple. The control: the same leaf without must-staple connects under
 * soft fail. */
TEST(Revocation13, AMustStapleLeafsStapleTheBudgetLeftUnjudgedIsUncheckedNotBad) {
  for (int needs : {1, 0}) {
    for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
      SCOPED_TRACE(::testing::Message() << "must-staple " << needs << " mode " << mode);
      Msg13 t;
      t.w.limits.max_revocation_checks = 1;
      t.w.cfg.revocation_mode = mode;
      t.o.chain = {needs ? must_staple_leaf() : t.w.pki.leaf, t.w.pki.inter};
      Delegated d(t.w.pki, t.o.chain[0]);
      t.o.staples = {d.staple};
      t.store.ocsp(revb::ocsp(t.w.pki.inter, "inter", 2, t.o.chain[0]));
      t.store.crl(root_crl());
      GTLS_Result res = t.go();
      GTLS_RevocationReport r = report_of(t.w.conn);
      ASSERT_EQ(r.count, 3u);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(r.outcome[0].reason, GCERT_REVOCATION_LIMIT);
      EXPECT_EQ(r.outcome[0].bad_staple, 0);
      EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
      if (!needs && mode == GTLS_REVOCATION_SOFT) {
        EXPECT_EQ(res, GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
        continue;
      }
      EXPECT_EQ(res, GTLS_ERR_CERT_UNCHECKED);
      expect_failed(t.w.conn, GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
      EXPECT_EQ(r.must_staple, needs);
      EXPECT_EQ(r.result, GTLS_ERR_CERT_UNCHECKED);
    }
  }
}

/* RFC 7633 section 4.2.2 carries an intermediate's features down to the
 * leaf; it asks no staple for the intermediate itself. */
TEST(Revocation13, AnIntermediatesMustStapleAsksNoStapleForTheIntermediate) {
  Msg13 t;
  CertSpec i;
  i.subject = "inter";
  i.issuer = "root";
  i.key_tag = 2;
  i.signer_tag = 1;
  i.ca = true;
  i.serial = 9;
  i.extra_exts = {revb::must_staple_ext()};
  Bytes inter = make_cert(i);
  t.o.chain = {must_staple_leaf(), inter};
  t.o.staples = {revb::ocsp(inter, "inter", 2, t.o.chain[0])};
  ASSERT_EQ(t.go(false), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.must_staple, 1);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[1].stapled, 0);
}

/* ----------------------------------------------- the rest of the inputs */

TEST(Revocation13, AStapleFromALocallyTrustedResponderIsUsed) {
  CertSpec rs;
  rs.subject = "local responder";
  rs.issuer = "local responder";
  rs.key_tag = 9;
  rs.signer_tag = 9;
  revb::Cert responder(make_cert(rs));
  GCERT_OcspLocalResponder local = {&responder.x, nullptr};
  Msg13 t;
  t.w.cfg.revocation_responders = &local;
  t.w.cfg.revocation_responder_count = 1;
  revb::Response resp;
  resp.responder_name = "local responder";
  resp.signer_tag = 9;
  resp.singles.push_back(revb::single_for(t.w.pki.inter, t.w.pki.leaf));
  t.o.staples = {revb::build(resp)};
  ASSERT_EQ(t.go(false), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_LOCAL_RESPONDER);
}

/* The budget reaches the check: one verification spent on the leaf's
 * staple leaves the intermediate undecided, never checked. */
TEST(Revocation13, TheBudgetLeavesWhatItCannotPayForUnchecked) {
  for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
    Msg13 t;
    t.w.limits.max_revocation_checks = 1;
    t.w.cfg.revocation_mode = mode;
    t.o.staples = {leaf_ocsp(t.w.pki)};
    t.store.crl(root_crl());
    GTLS_Result res = t.go();
    GTLS_RevocationReport r = report_of(t.w.conn);
    ASSERT_EQ(r.count, 3u);
    EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
    EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(r.outcome[1].reason, GCERT_REVOCATION_LIMIT);
    EXPECT_EQ(res, mode == GTLS_REVOCATION_SOFT ? GTLS_OK : GTLS_ERR_CERT_UNCHECKED);
  }
}

/* The policy reaches the check: an answer without nextUpdate is stale when
 * one is required, and fresh for max_age otherwise. */
TEST(Revocation13, ThePolicyReachesTheCheck) {
  for (int require : {0, 1}) {
    Msg13 t;
    GCERT_RevocationPolicy policy;
    std::memset(&policy, 0, sizeof policy);
    policy.require_next_update = require;
    t.w.cfg.revocation_policy = &policy;
    revb::Response resp;
    revb::Single s = revb::single_for(t.w.pki.inter, t.w.pki.leaf);
    s.has_next = false;
    resp.singles.push_back(s);
    t.o.staples = {revb::build(resp)};
    GTLS_Result res = t.go(false);
    EXPECT_EQ(res, require ? GTLS_ERR_CERT_STATUS : GTLS_OK) << require;
  }
}

/* A context that sets nothing (A5): soft, so no evidence connects, and the
 * report says nothing was checked. */
TEST(Revocation13, AZeroedContextWithNoEvidenceConnectsAndReportsUnchecked) {
  Msg13 t;
  ASSERT_EQ(t.w.cfg.revocation_mode, GTLS_REVOCATION_SOFT);
  ASSERT_EQ(t.w.cfg.revocation_store, nullptr);
  ASSERT_EQ(t.go(false), GTLS_OK);
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(r.result, GTLS_OK);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_UNCHECKED);
}

/* The policy callback sees the outcome and can narrow soft into hard for
 * one peer. */
TEST(Revocation13, APeerPolicyCanRefuseAnUncheckedLeaf) {
  struct Refuse {
    int calls = 0;
    GCERT_OutcomeStatus seen = GCERT_OUTCOME_GOOD;
    static int fn(void * user, const GTLS_Conn *, const GTLS_PeerChain * peer) {
      Refuse * self = static_cast<Refuse *>(user);
      self->calls++;
      if (peer->revocation == nullptr || peer->revocation->count == 0) {
        return 1;
      }
      self->seen = peer->revocation->outcome[0].status;
      return self->seen == GCERT_OUTCOME_UNCHECKED ? 0 : 1;
    }
  } refuse;
  Msg13 t;
  t.w.cfg.peer_policy = Refuse::fn;
  t.w.cfg.peer_policy_user = &refuse;
  EXPECT_EQ(t.go(false), GTLS_ERR_POLICY);
  expect_failed(t.w.conn, GTLS_ERR_POLICY, GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(refuse.calls, 1);
  EXPECT_EQ(refuse.seen, GCERT_OUTCOME_UNCHECKED);

  /* With a staple the same callback accepts. */
  Msg13 u;
  Refuse again;
  u.w.cfg.peer_policy = Refuse::fn;
  u.w.cfg.peer_policy_user = &again;
  u.o.staples = {leaf_ocsp(u.w.pki)};
  EXPECT_EQ(u.go(false), GTLS_OK);
  EXPECT_EQ(again.seen, GCERT_OUTCOME_GOOD);
}

/* A revocation refusal comes before the policy, which is not called. */
TEST(Revocation13, ARevokedPathIsRefusedBeforeThePolicyIsAsked) {
  Policy policy;
  Msg13 t;
  t.w.cfg.peer_policy = Policy::fn;
  t.w.cfg.peer_policy_user = &policy;
  t.o.staples = {leaf_ocsp(t.w.pki, GCERT_OCSP_REVOKED)};
  EXPECT_EQ(t.go(false), GTLS_ERR_CERT_REVOKED);
  EXPECT_EQ(policy.calls, 0);
}

/* The check runs once the server's Finished has verified: a server that
 * fails its Finished is refused for that, with the staple never judged. */
TEST(Revocation13, TheCheckRunsOnlyOnceTheServersFinishedHasVerified) {
  Msg13 t;
  t.o.bad_finished = true;
  t.o.staples = {leaf_ocsp(t.w.pki, GCERT_OCSP_REVOKED)};
  EXPECT_EQ(t.go(false), GTLS_ERR_FINISHED);
  GTLS_RevocationReport r = report_of(t.w.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_NOT_RUN);
  EXPECT_EQ(r.count, 0u);
}

/* A malformed staple stays a decode_error at parse time. */
TEST(Revocation13, AMalformedStatusBodyIsADecodeErrorBeforeAnyCheck) {
  Msg13 t;
  t.o.staples = {Bytes{0x30, 0x03, 0x0a, 0x01, 0x00}};
  t.o.mut_cert = [](Bytes & m) {
    /* status_type 2 is no CertificateStatus this library reads. */
    for (size_t i = 0; i + 4 < m.size(); i++) {
      if (m[i] == 0x00 && m[i + 1] == 0x05 && m[i + 4] == 0x01) {
        m[i + 4] = 0x02;
        return;
      }
    }
  };
  EXPECT_EQ(t.go(false), GTLS_ERR_CORRUPT);
  expect_failed(t.w.conn, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
}

/* ------------------------------------------------- the ClientHello offer */

/** The status_request in @p hello (a whole message): 1 found and well formed. */
int offers_status_request(const Bytes & hello) {
  GTLS_ClientHello ch;
  GTLS_Limits limits;
  gtls_limits_default(&limits);
  if (gtls_msg_parse_client_hello(hello.data() + 4, hello.size() - 4, &limits, &ch) != GTLS_OK) {
    return -1;
  }
  for (size_t i = 0; i < ch.ext_count; i++) {
    if (ch.exts[i].type != GTLS_EXT_STATUS_REQUEST) {
      continue;
    }
    GTLS_StatusRequest sr;
    if (gtls_msg_parse_ch_status_request(&ch.exts[i], &sr) != GTLS_OK) {
      return -2;
    }
    if (!sr.ocsp || sr.responder_count != 0 || sr.request_extensions_len != 0) {
      return -3;
    }
    /* Exactly ocsp(1), an empty responder_id_list, empty request_extensions. */
    if (ch.exts[i].len != 5 || ch.exts[i].data[0] != 1) {
      return -4;
    }
    return 1;
  }
  return 0;
}

TEST(RevocationOffer, EveryHelloOffersStatusRequestInBothVersionsAndAfterARetry) {
  for (unsigned versions : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12,
           GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
      /* The stream interface, which TLS 1.2 needs: the hello is one record. */
      std::unique_ptr<Cred> cred = ed_cred();
      Client12 c(cred->root, cred->name);
      c.cfg.versions = versions;
      c.cfg.revocation_mode = mode;
      ASSERT_EQ(c.build(), GTLS_OK);
      ASSERT_EQ(gtls_conn_start(c.conn), GTLS_OK);
      Bytes record = c.take();
      ASSERT_GT(record.size(), 5u);
      EXPECT_EQ(offers_status_request(Bytes(record.begin() + 5, record.end())), 1) << versions << " " << mode;
    }
  }
  World w;
  w.build();
  SimOptions o = w.server_options();
  o.hrr = true;
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch1 = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch1);
  ASSERT_TRUE(s.wants_retry);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.hrr_msg), GTLS_OK);
  EXPECT_EQ(offers_status_request(w.out(GTLS_EPOCH_INITIAL)), 1) << "the second ClientHello";
}

/* ------------------------------------------- the accessor and the config */

TEST(RevocationReport, NothingIsReportedBeforeTheHandshakeOrWithoutAPeerChainAndNullIsInvalid) {
  World w;
  w.build();
  GTLS_RevocationReport r = report_of(w.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_NOT_RUN);
  EXPECT_EQ(r.count, 0u);
  EXPECT_EQ(r.result, GTLS_OK);
  EXPECT_EQ(gtls_conn_revocation(nullptr, &r), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation(w.conn, nullptr), GTLS_ERR_INVALID);

  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  GTLS_RevocationReport s = report_of(p.s.conn);
  EXPECT_EQ(s.summary, GTLS_REVOCATION_NOT_RUN) << "a server whose client sent no chain checks nothing";
  GTLS_PeerChain chain;
  ASSERT_EQ(gtls_conn_peer_chain(p.c.conn, &chain), GTLS_OK);
  ASSERT_NE(chain.revocation, nullptr);
  EXPECT_EQ(chain.revocation->summary, GTLS_REVOCATION_PARTLY);
}

/* A test's verdict in place of the chain check reports no path, and so no check. */
TEST(RevocationReport, TheTestSeamsVerdictRunsNoCheck) {
  World w;
  w.build();
  FixedVerdict v;
  gtls_conn_set_hooks(w.conn, nullptr, nullptr, FixedVerdict::fn, &v);
  SimOptions o = w.server_options();
  o.staples = {leaf_ocsp(w.pki, GCERT_OCSP_REVOKED)};
  SimServer s(o);
  ASSERT_EQ(w.run(s), GTLS_OK);
  EXPECT_EQ(report_of(w.conn).summary, GTLS_REVOCATION_NOT_RUN);
}

GTLS_Result make_context(const GTLS_ContextConfig & cfg) {
  GTLS_Context * ctx = nullptr;
  GTLS_Result r = gtls_context_new(nullptr, &cfg, &ctx);
  gtls_context_free(ctx);
  return r;
}

TEST(RevocationConfig, WhatAClientContextAcceptsAndRefuses) {
  Pki k;
  Trust trust({k.root});
  revb::Store store;
  revb::Cert responder(k.inter);
  GCERT_OcspLocalResponder locals[GTLS_REVOCATION_RESPONDERS_MAX + 1];
  for (auto & l : locals) {
    l.responder = &responder.x;
    l.for_ca = nullptr;
  }
  GCERT_RevocationPolicy policy;
  std::memset(&policy, 0, sizeof policy);
  GTLS_ContextConfig base;
  gtls_context_config_default(&base);
  base.trust = trust.store;
  EXPECT_EQ(base.revocation_mode, GTLS_REVOCATION_SOFT) << "the default is soft (A5)";
  EXPECT_EQ(base.revocation_scope, GTLS_REVOCATION_SCOPE_PATH);

  GTLS_ContextConfig c = base;
  c.revocation_mode = GTLS_REVOCATION_HARD;
  c.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
  c.revocation_store = store.store;
  c.revocation_policy = &policy;
  c.revocation_responders = locals;
  c.revocation_responder_count = GTLS_REVOCATION_RESPONDERS_MAX;
  EXPECT_EQ(make_context(c), GTLS_OK);

  c = base;
  c.revocation_mode = static_cast<GTLS_RevocationMode>(2);
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID) << "no third mode, and none that skips the check";
  c = base;
  c.revocation_scope = static_cast<GTLS_RevocationScope>(2);
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  c = base;
  policy.soft_fail = 1;
  c.revocation_policy = &policy;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID) << "the mode decides soft_fail";
  policy.soft_fail = 0;
  policy.clock_skew = -1;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  policy.clock_skew = 0;
  policy.max_age = -1;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  policy.max_age = 0;
  policy.require_nonce = 1;
  policy.require_next_update = 1;
  policy.use_deltas = -1;
  EXPECT_EQ(make_context(c), GTLS_OK);
  c = base;
  c.revocation_responder_count = 1;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID) << "a count without a list";
  c = base;
  c.revocation_responders = locals;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID) << "a list without a count";
  c.revocation_responder_count = GTLS_REVOCATION_RESPONDERS_MAX + 1;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  c.revocation_responder_count = 2;
  locals[1].responder = nullptr;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
}

/* The CRL issuer certificates are read when the context is made: a list that is
 * not whole, or that holds something that is no certificate, is INVALID, and
 * more than fit beside the longest path in max_chain_pool is LIMIT, whatever
 * the limit is. An expired one is taken. */
TEST(RevocationConfig, TheCrlIssuerCertificatesAreReadAndBoundedWhenTheContextIsMade) {
  Pki k;
  Trust trust({k.root});
  CertSpec e;
  e.not_after = kNow - 300 * kDay;
  e.not_before = kNow - 400 * kDay;
  const Bytes expired = make_cert(e);
  Bytes cut = k.inter;
  cut.pop_back();
  Bytes longer = k.inter;
  longer.push_back(0);
  const Bytes junk{0x30, 0x03, 0x02, 0x01, 0x01};
  std::vector<const void *> ptr(33, k.inter.data());
  std::vector<size_t> len(33, k.inter.size());
  GTLS_ContextConfig base;
  gtls_context_config_default(&base);
  base.trust = trust.store;
  EXPECT_EQ(base.revocation_crl_issuers, nullptr);
  EXPECT_EQ(base.revocation_crl_issuer_count, 0u);
  GTLS_ContextConfig c = base;
  c.revocation_crl_issuers = ptr.data();
  c.revocation_crl_issuer_lens = len.data();
  c.revocation_crl_issuer_count = 2;
  EXPECT_EQ(make_context(c), GTLS_OK);
  ptr[1] = expired.data();
  len[1] = expired.size();
  EXPECT_EQ(make_context(c), GTLS_OK);
  for (const Bytes * bad : std::initializer_list<const Bytes *>{&cut, &longer, &junk}) {
    ptr[1] = bad->data();
    len[1] = bad->size();
    EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  }
  len[1] = 0;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  len[1] = static_cast<size_t>(-1);
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  len[1] = k.inter.size();
  ptr[1] = nullptr;
  EXPECT_EQ(make_context(c), GTLS_ERR_INVALID);
  ptr[1] = k.inter.data();
  EXPECT_EQ(make_context(c), GTLS_OK);
  GTLS_ContextConfig part = c;
  part.revocation_crl_issuers = nullptr;
  EXPECT_EQ(make_context(part), GTLS_ERR_INVALID);
  part = c;
  part.revocation_crl_issuer_lens = nullptr;
  EXPECT_EQ(make_context(part), GTLS_ERR_INVALID);
  part = c;
  part.revocation_crl_issuer_count = 0;
  EXPECT_EQ(make_context(part), GTLS_ERR_INVALID);
  GCERT_Limits limits;
  std::memset(&limits, 0, sizeof limits);
  GTLS_Limits tls;
  gtls_limits_default(&tls);
  c.limits = &tls;
  struct {
    uint32_t certificates;
    int given;
    uint32_t pool;
    size_t most;
  } const cases[] = {{10, 0, 0, 22}, {10, 1, 0, 22}, {10, 1, 13, 3}, {10, 1, 11, 1}, {10, 1, 10, 0}, {10, 1, 4, 0},
      {10, 1, 50, 33}, {3, 0, 0, 29}, {16, 0, 0, 16}, {17, 0, 0, 15}, {32, 0, 0, 15}, {32, 1, 18, 1}, {32, 1, 17, 0}};
  for (const auto & one : cases) {
    SCOPED_TRACE(::testing::Message() << "certificates " << one.certificates << " limits " << one.given << " pool "
                                      << one.pool);
    tls.max_certificates = one.certificates;
    limits.max_chain_pool = one.pool;
    c.revocation_limits = one.given ? &limits : nullptr;
    if (one.most != 0) {
      c.revocation_crl_issuer_count = one.most;
      EXPECT_EQ(make_context(c), GTLS_OK);
    }
    if (one.most < 33) {
      c.revocation_crl_issuer_count = one.most + 1;
      EXPECT_EQ(make_context(c), GTLS_ERR_LIMIT);
    }
    part = base;
    part.revocation_limits = c.revocation_limits;
    EXPECT_EQ(make_context(part), GTLS_OK) << "none, whatever the limit";
  }
}

/* A server checks the chain its client presents, so it takes the settings
 * when it asks for one, in the handshake or after it, or both; without
 * asking they have nothing to apply to (INVALID, as every client-auth-only
 * setting is). Values a client is refused are refused a server that asks
 * too, whichever way it asks. revocation_recheck is a setting like the
 * rest, up to the longest ticket lifetime. */
TEST(RevocationConfig, AServerContextTakesRevocationSettingsWhenItAsksForAClientCertificate) {
  std::unique_ptr<Cred> cred = ed_cred();
  revb::Store store;
  revb::Cert responder(cred->root);
  GCERT_OcspLocalResponder local = {&responder.x, nullptr};
  GCERT_RevocationPolicy policy;
  std::memset(&policy, 0, sizeof policy);
  const void * chain[] = {cred->chain[0].data()};
  size_t lens[] = {cred->chain[0].size()};
  GTLS_ContextConfig base;
  gtls_context_config_default(&base);
  base.role = GTLS_ROLE_SERVER;
  base.chain = chain;
  base.chain_lens = lens;
  base.chain_count = 1;
  base.key = cred->key;
  ASSERT_EQ(make_context(base), GTLS_OK);
  GCERT_RevocationPolicy soft = policy;
  soft.soft_fail = 1;
  Trust trust({cred->root});
  for (int asks = 0; asks < 3; asks++)
  for (int which = 0; which < 17; which++) {
    GTLS_ContextConfig c = base;
    switch (which) {
      case 0: c.revocation_mode = GTLS_REVOCATION_HARD; break;
      case 1: c.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF; break;
      case 2: c.revocation_policy = &policy; break;
      case 3: c.revocation_store = store.store; break;
      case 4:
        c.revocation_responders = &local;
        c.revocation_responder_count = 1;
        break;
      case 5: c.revocation_mode = static_cast<GTLS_RevocationMode>(7); break;
      case 6: c.revocation_scope = static_cast<GTLS_RevocationScope>(7); break;
      case 7: c.revocation_policy = &soft; break;
      case 8: c.revocation_responders = &local; break;
      case 9: c.revocation_responder_count = 1; break;
      case 10: c.revocation_recheck = GTLS_TICKET_LIFETIME_MAX + 1u; break;
      case 11: c.revocation_recheck = 0xffffffffu; break;
      case 12: c.revocation_recheck = 1; break;
      case 13:
        c.revocation_crl_issuers = chain;
        c.revocation_crl_issuer_lens = lens;
        c.revocation_crl_issuer_count = 1;
        break;
      case 14: c.revocation_crl_issuers = chain; break;
      case 15: c.revocation_crl_issuer_lens = lens; break;
      default: c.revocation_crl_issuer_count = 1; break;
    }
    const bool good = which < 5 || which == 12 || which == 13;
    if (asks == 0) {
      EXPECT_EQ(make_context(c), GTLS_ERR_INVALID) << "no client certificate asked for: " << which;
      continue;
    }
    if (asks == 1) {
      c.post_handshake_auth = 1;
      c.trust = trust.store;
      EXPECT_EQ(make_context(c), good ? GTLS_OK : GTLS_ERR_INVALID) << "only after the handshake: " << which;
      continue;
    }
    c.client_auth = GTLS_CLIENT_AUTH_REQUEST;
    c.trust = trust.store;
    EXPECT_EQ(make_context(c), good ? GTLS_OK : GTLS_ERR_INVALID) << which;
    for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
      c.client_auth = mode;
      c.post_handshake_auth = 1;
      EXPECT_EQ(make_context(c), good ? GTLS_OK : GTLS_ERR_INVALID) << "handshake and after: " << which;
      c.post_handshake_auth = 0;
    }
  }
}

/* ------------------------------------------- allocation failure and wipes */

/* Every allocation of a must-staple handshake whose store decides the leaf
 * (so the staple is kept, the check runs, and the staple is judged again on
 * its own), failed in turn: each is GTLS_ERR_OOM with internal_error, a
 * failure inside the check leaves the report zeroed rather than half
 * filled, and nothing leaks. */
TEST(RevocationAllocation, FailingEachAllocationIsOomTheReportZeroedAndNothingLeaked) {
  bool completed = false;
  int in_check = 0;
  int kept_failed = 0;
  for (long n = 0; !completed && n < 4000; n++) {
    TestAlloc alloc;
    {
      World w;
      revb::Store store;
      Policy policy;
      SimOptions o = w.server_options();
      o.chain = {must_staple_leaf(), w.pki.inter};
      o.staples = {revb::ocsp(w.pki.inter, "inter", 2, o.chain[0])};
      store.ocsp(revb::ocsp(w.pki.inter, "inter", 2, o.chain[0], GCERT_OCSP_GOOD, kNow - 600,
          kNow + 3 * kDay));
      store.crl(root_crl());
      w.cfg.trust = w.trust->store;
      w.cfg.limits = &w.limits;
      w.cfg.revocation_store = store.store;
      const void * issuers[] = {w.pki.inter.data()};
      const size_t issuer_lens[] = {w.pki.inter.size()};
      w.cfg.revocation_crl_issuers = issuers;
      w.cfg.revocation_crl_issuer_lens = issuer_lens;
      w.cfg.revocation_crl_issuer_count = 1;
      w.cfg.peer_policy = Policy::fn;
      w.cfg.peer_policy_user = &policy;
      alloc.count = 0;
      alloc.fail_at = n;
      GTLS_Result r = gtls_context_new(&alloc.a, &w.cfg, &w.ctx);
      if (r == GTLS_OK) {
        r = gtls_conn_new(w.ctx, w.host.data(), w.host.size(), &w.conn);
      }
      if (r == GTLS_OK) {
        SimServer server(o);
        r = w.run(server);
      }
      if (r == GTLS_OK) {
        completed = true;
        EXPECT_EQ(report_of(w.conn).summary, GTLS_REVOCATION_CHECKED);
      } else {
        EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n;
        if (w.conn != nullptr && gtls_conn_is_failed(w.conn)) {
          EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_INTERNAL_ERROR) << "allocation " << n;
          if (w.conn->staples == nullptr && w.conn->peer != nullptr && w.conn->revocation == nullptr) {
            kept_failed++;
          }
          if (w.conn->revocation != nullptr && policy.calls == 0) {
            /* The failure was inside the check: nothing it found stands. */
            in_check++;
            GTLS_RevocationReport rep = report_of(w.conn);
            EXPECT_EQ(rep.count, 0u) << "allocation " << n;
            EXPECT_EQ(rep.summary, GTLS_REVOCATION_NOT_RUN) << "allocation " << n;
            EXPECT_EQ(rep.must_staple, 0) << "allocation " << n;
            GTLS_PeerChain chain;
            ASSERT_EQ(gtls_conn_peer_chain(w.conn, &chain), GTLS_OK);
            EXPECT_EQ(chain.revocation, nullptr) << "allocation " << n;
          }
        }
      }
    }
    EXPECT_EQ(alloc.live, 0) << "allocation " << n;
  }
  EXPECT_TRUE(completed);
  EXPECT_GT(in_check, 4) << "the sweep reached inside the check";
  EXPECT_GE(kept_failed, 1) << "the sweep failed the allocation that keeps the staples";
}

/* The staples a connection keeps are the server's, and TLS 1.3 protected
 * them: none reaches a freed block unwiped. The control: the marker is in
 * the connection's own copy when it is freed. */
TEST(RevocationWipe, KeptStaplesAreWipedWhenTheConnectionIsFreed) {
  TestAlloc alloc;
  std::vector<Bytes> freed;
  Msg13 t;
  t.w.allocator = &alloc.a;
  t.o.staples = {leaf_ocsp(t.w.pki)};
  const Bytes & staple = t.o.staples[0];
  const Bytes marker(staple.begin() + static_cast<std::ptrdiff_t>(staple.size() / 2 - 16),
      staple.begin() + static_cast<std::ptrdiff_t>(staple.size() / 2 + 16));
  alloc.on_free = [&freed](const unsigned char * p, size_t n) { freed.emplace_back(p, p + n); };
  ASSERT_EQ(t.go(false), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  ASSERT_NE(t.w.conn->staples, nullptr);
  auto holds = [&marker](const unsigned char * p, size_t n) {
    return n >= marker.size() && std::search(p, p + n, marker.begin(), marker.end()) != p + n;
  };
  EXPECT_TRUE(holds(t.w.conn->staples, t.w.conn->staples_len)) << "the control: the staple is kept";
  alloc.expect_zero(t.w.conn->staples);
  gtls_conn_free(t.w.conn);
  t.w.conn = nullptr;
  alloc.on_free = nullptr;
  int found = 0;
  for (const Bytes & b : freed) {
    found += holds(b.data(), b.size()) ? 1 : 0;
  }
  EXPECT_EQ(found, 0) << "a staple was in a block when it was freed";
  EXPECT_EQ(alloc.zero_seen, 1);
  EXPECT_EQ(alloc.zero_dirty, 0) << "part of a staple was in their block when it was freed";
}

/* ----------------------------- TLS 1.3 and the message interface, real server */

/** tests/data/revocation: OpenSSL's PKI and evidence. */
struct Fixtures {
  std::string dir = data_dir() + "/revocation/";
  Bytes root = read_file(dir + "root.der");
  Bytes inter = read_file(dir + "inter.der");
  Bytes leaf_good = read_file(dir + "leaf-good.ocsp");
  Bytes leaf_revoked = read_file(dir + "leaf-revoked.ocsp");
  Bytes staple_leaf_good = read_file(dir + "staple-leaf-good.ocsp");
  Bytes inter_good = read_file(dir + "inter-good.ocsp");
  Bytes crl_empty = read_file(dir + "root-empty.crl");
  Bytes crl_revokes_inter = read_file(dir + "root-revokes-inter.crl");
  Bytes leaf_no_next_update = read_file(dir + "leaf-no-next-update.ocsp");
  Bytes staple_leaf_revoked = read_file(dir + "staple-leaf-revoked.ocsp");
  Bytes staple_leaf_stale = read_file(dir + "staple-leaf-stale.ocsp");
  Bytes staple_leaf_delegated = read_file(dir + "staple-leaf-delegated.ocsp");
  Bytes inter_crl_empty = read_file(dir + "inter-empty.crl");
  Bytes inter_crl_revokes_leaf = read_file(dir + "inter-revokes-leaf.crl");

  /** A server identity: leaf or staple-leaf, with the intermediate. */
  std::unique_ptr<Cred> cred(const std::string & leaf = "leaf") const {
    std::unique_ptr<Cred> c(new Cred);
    c->root = root;
    c->chain = {read_file(dir + leaf + ".der"), inter};
    c->pkcs8 = read_file(dir + leaf + ".pkcs8");
    c->name = "example.test";
    c->load_key();
    return c;
  }

  /** A second when every response and list here is fresh: an hour after the latest thisUpdate. */
  int64_t now() const {
    int64_t latest = 0;
    for (const Bytes * b : {&leaf_good, &leaf_revoked, &staple_leaf_good, &inter_good}) {
      GCERT_Ocsp o;
      EXPECT_EQ(gcert_ocsp_parse(b->data(), b->size(), &o), GCERT_OK);
      latest = std::max(latest, o.produced_at); /* OpenSSL's thisUpdate is the same second */
    }
    for (const Bytes * b : {&crl_empty, &crl_revokes_inter, &inter_crl_empty, &inter_crl_revokes_leaf}) {
      GCERT_Crl c;
      EXPECT_EQ(gcert_crl_parse(b->data(), b->size(), nullptr, &c), GCERT_OK);
      latest = std::max(latest, c.this_update);
    }
    return latest + 3600;
  }
};

template <class P>
void store_decides(bool message) {
  Fixtures f;
  std::unique_ptr<Cred> cred = f.cred();
  revb::Store store;
  int64_t now = f.now();
  store.ocsp(f.leaf_good, now);
  store.crl(f.crl_empty, now);
  P p(*cred);
  p.now = now;
  p.ccfg.revocation_store = store.store;
  p.ccfg.revocation_mode = GTLS_REVOCATION_HARD;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn));
  GTLS_RevocationReport r = report_of(p.c.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED) << message;
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[1].source, GCERT_SOURCE_STORE);
}

/* The check parses the path, and a parsed ECDSA certificate holds its
 * signature's bytes, which TLS 1.3 protected; that parse and certificate's
 * own working memory reach no freed block unwiped. The marker is the tail of
 * the leaf's signature (the end of its DER), which a parse copies. */
TEST(Revocation13Stream, TheParsedPathAndTheChecksMemoryAreWipedBeforeTheyAreFreed) {
  Fixtures f;
  std::unique_ptr<Cred> cred = f.cred();
  revb::Store store;
  int64_t now = f.now();
  store.ocsp(f.leaf_good, now);
  store.crl(f.crl_empty, now);
  TestAlloc alloc;
  std::vector<Bytes> freed;
  const Bytes & leaf = cred->chain[0];
  const Bytes marker(leaf.end() - 16, leaf.end());
  {
    Pair p(*cred);
    p.now = now;
    p.allocator = &alloc.a;
    p.ccfg.revocation_store = store.store;
    ASSERT_EQ(p.build(), GTLS_OK);
    alloc.on_free = [&freed](const unsigned char * b, size_t n) { freed.emplace_back(b, b + n); };
    p.run();
    ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn));
    EXPECT_EQ(report_of(p.c.conn).summary, GTLS_REVOCATION_CHECKED);
    gtls_conn_free(p.c.conn);
    p.c.conn = nullptr;
    gtls_conn_free(p.s.conn);
    p.s.conn = nullptr;
    alloc.on_free = nullptr;
  }
  int found = 0;
  for (const Bytes & b : freed) {
    found += b.size() >= marker.size() &&
        std::search(b.begin(), b.end(), marker.begin(), marker.end()) != b.end() ? 1 : 0;
  }
  EXPECT_EQ(found, 0) << "the leaf's signature was in a block when it was freed";
}

TEST(Revocation13Stream, OpenSslsEvidenceInTheStoreChecksThePathUnderHardFail) {
  store_decides<Pair>(false);
}

TEST(Revocation13Stream, TheMessageInterfaceAgainstTheRealServerToo) {
  store_decides<MessagePair>(true);
}

TEST(Revocation13Stream, OpenSslsRevokedResponseInTheStoreRefuses) {
  Fixtures f;
  std::unique_ptr<Cred> cred = f.cred();
  revb::Store store;
  int64_t now = f.now();
  store.ocsp(f.leaf_revoked, now);
  Pair p(*cred);
  p.now = now;
  p.ccfg.revocation_store = store.store;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  expect_failed(p.c.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  EXPECT_EQ(gtls_conn_peer_alert(p.s.conn), GTLS_ALERT_CERTIFICATE_REVOKED) << "the server was told";
  GTLS_RevocationReport r = report_of(p.c.conn);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].reason_code, 1) << "keyCompromise";
}

TEST(Revocation13Stream, LeafScopeLeavesTheRevokedIntermediateNotCheckedAndPathScopeRefuses) {
  Fixtures f;
  std::unique_ptr<Cred> cred = f.cred();
  for (GTLS_RevocationScope scope : {GTLS_REVOCATION_SCOPE_LEAF, GTLS_REVOCATION_SCOPE_PATH}) {
    revb::Store store;
    int64_t now = f.now();
    store.ocsp(f.leaf_good, now);
    store.crl(f.crl_revokes_inter, now);
    Pair p(*cred);
    p.now = now;
    p.ccfg.revocation_store = store.store;
    p.ccfg.revocation_scope = scope;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    GTLS_RevocationReport r = report_of(p.c.conn);
    ASSERT_EQ(r.count, 3u);
    if (scope == GTLS_REVOCATION_SCOPE_LEAF) {
      ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn));
      EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_NOT_CHECKED);
    } else {
      expect_failed(p.c.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_REVOKED);
    }
  }
}

/* A server without a status store staples nothing, so a must-staple leaf
 * from it is refused whatever the client's store says; with the fresh
 * staple in its status store, the same handshake completes on it. */
TEST(Revocation13Stream, AMustStapleLeafFromAServerThatStaplesNothingIsRefused) {
  Fixtures f;
  std::unique_ptr<Cred> cred = f.cred("staple-leaf");
  revb::Store store;
  int64_t now = f.now();
  store.ocsp(f.staple_leaf_good, now);
  store.crl(f.crl_empty, now);
  Pair p(*cred);
  p.now = now;
  p.ccfg.revocation_store = store.store;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  expect_failed(p.c.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
  EXPECT_EQ(report_of(p.c.conn).must_staple, 1);

  GTLS_StatusStore * statuses = nullptr;
  ASSERT_EQ(gtls_status_store_new(nullptr, &statuses), GTLS_OK);
  ASSERT_EQ(gtls_status_store_set(statuses, cred->chain[0].data(), cred->chain[0].size(),
      f.inter.data(), f.inter.size(), f.staple_leaf_good.data(), f.staple_leaf_good.size(),
      nullptr, now, nullptr), GTLS_OK);
  Pair q(*cred);
  q.now = now;
  q.ccfg.revocation_store = store.store;
  q.scfg.status_store = statuses;
  ASSERT_EQ(q.build(), GTLS_OK);
  q.run();
  EXPECT_TRUE(q.connected()) << result_name(gtls_conn_failure(q.c.conn));
  GTLS_RevocationReport r = report_of(q.c.conn);
  EXPECT_EQ(r.must_staple, 1);
  EXPECT_EQ(r.outcome[0].stapled, 1);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
  gtls_status_store_free(statuses);
}

TEST(Revocation13Stream, AResumedConnectionReportsResumedAndChecksNothing) {
  for (int message = 0; message < 2; message++) {
    std::unique_ptr<Cred> cred = ed_cred();
    std::unique_ptr<Pair> p(message ? new MessagePair(*cred) : new Pair(*cred));
    p->keys = {tkey(1)};
    p->ccfg.revocation_mode = GTLS_REVOCATION_SOFT;
    ASSERT_EQ(p->build(), GTLS_OK);
    if (message) {
      static_cast<MessagePair *>(p.get())->run();
    } else {
      p->run();
    }
    ASSERT_TRUE(p->connected());
    EXPECT_EQ(report_of(p->c.conn).summary, GTLS_REVOCATION_PARTLY);
    ASSERT_GE(gtls_conn_session_count(p->c.conn), 1u);
    GTLS_Session * s = nullptr;
    ASSERT_EQ(gtls_conn_session(p->c.conn, 0, &s), GTLS_OK);
    ASSERT_EQ(p->again(s), GTLS_OK);
    if (message) {
      static_cast<MessagePair *>(p.get())->run();
    } else {
      p->run();
    }
    gtls_session_free(s);
    ASSERT_TRUE(p->connected());
    ASSERT_EQ(gtls_conn_resumed(p->c.conn), 1);
    GTLS_RevocationReport r = report_of(p->c.conn);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_RESUMED) << message;
    EXPECT_EQ(r.count, 0u);
    GTLS_PeerChain chain;
    ASSERT_EQ(gtls_conn_peer_chain(p->c.conn, &chain), GTLS_OK);
    EXPECT_EQ(chain.revocation, nullptr);
  }
}

/* ------------------------------------------------------------- TLS 1.2 */

/** A TLS 1.2 client and the scripted 1.2 server presenting OpenSSL's chain. */
struct Rev12 {
  Fixtures f;
  std::unique_ptr<Cred> cred;
  Client12 c;
  Sim12Options o;
  revb::Store store;
  std::unique_ptr<Sim12Server> server;
  explicit Rev12(const std::string & leaf = "leaf") : cred(f.cred(leaf)), c(cred->root, cred->name) {
    o.chain = cred->chain;
    o.key = cred->key;
    o.suite = 0xC02B;
    o.scheme = 0x0403;
    c.now = f.now();
  }
  void echo() { o.sh_extras = {SimServer::ext(GTLS_EXT_STATUS_REQUEST, Bytes())}; }
  void staple(const Bytes & response) {
    o.status_body = Bytes{1};
    SimServer::put24(o.status_body, response.size());
    o.status_body.insert(o.status_body.end(), response.begin(), response.end());
  }
  GTLS_Result go(bool use_store = false) {
    if (use_store) {
      c.cfg.revocation_store = store.store;
    }
    GTLS_Result r = c.build();
    if (r != GTLS_OK) return r;
    server.reset(new Sim12Server(o));
    return c.handshake(*server);
  }
};

TEST(Revocation12, AnEchoAndAGoodCertificateStatusConnect) {
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_good);
  t.store.crl(t.f.crl_empty, t.c.now);
  ASSERT_EQ(t.go(true), GTLS_OK) << result_name(gtls_conn_failure(t.c.conn));
  GTLS_RevocationReport r = report_of(t.c.conn);
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.outcome[0].stapled, 1);
  EXPECT_EQ(r.outcome[1].source, GCERT_SOURCE_STORE);
}

TEST(Revocation12, ARevokedCertificateStatusIsCertificateRevoked) {
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_revoked);
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_REVOKED);
  expect_failed(t.c.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
}

/* A staple read before its thisUpdate (beyond the skew) is as
 * unsatisfactory as a stale one: the fixtures' responses outlive their
 * certificates, so the clock is set before them rather than after. */
TEST(Revocation12, ACertificateStatusNotYetValidIsBadCertificateStatusInEveryMode) {
  for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
    Rev12 t;
    t.c.cfg.revocation_mode = mode;
    t.echo();
    t.staple(t.f.leaf_good);
    t.c.now = t.f.now() - 2 * kDay;
    EXPECT_EQ(t.go(), GTLS_ERR_CERT_STATUS) << mode;
    expect_failed(t.c.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    GTLS_RevocationReport r = report_of(t.c.conn);
    ASSERT_EQ(r.count, 3u);
    EXPECT_EQ(r.outcome[0].bad_staple, 1);
    EXPECT_EQ(r.outcome[0].staple_reason, GCERT_REVOCATION_NOT_YET_VALID);
  }
}

TEST(Revocation12, AnEchoWithNoStatusAndNoStoreIsUncheckedUnderSoftAndRefusedUnderHard) {
  for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
    Rev12 t;
    t.c.cfg.revocation_mode = mode;
    t.echo();
    GTLS_Result r = t.go();
    GTLS_RevocationReport rep = report_of(t.c.conn);
    ASSERT_EQ(rep.count, 3u);
    EXPECT_EQ(rep.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
    if (mode == GTLS_REVOCATION_SOFT) {
      EXPECT_EQ(r, GTLS_OK);
      EXPECT_EQ(rep.summary, GTLS_REVOCATION_PARTLY);
    } else {
      EXPECT_EQ(r, GTLS_ERR_CERT_UNCHECKED);
      expect_failed(t.c.conn, GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    }
  }
}

TEST(Revocation12, ACertificateStatusWithoutAnEchoIsUnexpected) {
  Rev12 t;
  t.staple(t.f.leaf_good);
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  expect_failed(t.c.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Revocation12, ACertificateStatusAfterTheServerKeyExchangeIsUnexpected) {
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_good);
  t.o.status_at = 2;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  expect_failed(t.c.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Revocation12, ACertificateStatusBeforeTheCertificateIsUnexpected) {
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_good);
  t.o.status_at = 3;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  expect_failed(t.c.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Revocation12, ASecondCertificateStatusIsUnexpected) {
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_good);
  t.o.mut_cert = [&t](Bytes & m) {
    /* The Certificate, then a CertificateStatus inside the same message slot. */
    Bytes extra = SimServer::wrap(GTLS_HS_CERTIFICATE_STATUS, t.o.status_body);
    m.insert(m.end(), extra.begin(), extra.end());
  };
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  expect_failed(t.c.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Revocation12, AMalformedCertificateStatusIsADecodeError) {
  Rev12 t;
  t.echo();
  t.o.status_body = Bytes{2, 0, 0, 1, 0x30};
  EXPECT_EQ(t.go(), GTLS_ERR_CORRUPT);
  expect_failed(t.c.conn, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
}

TEST(Revocation12, AMustStapleLeafWithoutAStatusIsRefusedEvenWithAGoodStore) {
  Rev12 t("staple-leaf");
  t.echo();
  t.store.ocsp(t.f.staple_leaf_good, t.c.now);
  t.store.crl(t.f.crl_empty, t.c.now);
  EXPECT_EQ(t.go(true), GTLS_ERR_CERT_STATUS);
  expect_failed(t.c.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);

  Rev12 u("staple-leaf");
  u.echo();
  u.staple(u.f.staple_leaf_good);
  ASSERT_EQ(u.go(), GTLS_OK) << result_name(gtls_conn_failure(u.c.conn));
  EXPECT_EQ(report_of(u.c.conn).must_staple, 1);
}

TEST(Revocation12, ThePolicyCallbackSeesTheOutcomeAtTheServerHelloDone) {
  Policy policy;
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_good);
  t.c.cfg.peer_policy = Policy::fn;
  t.c.cfg.peer_policy_user = &policy;
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(policy.calls, 1);
  ASSERT_NE(policy.seen.revocation, nullptr);
  EXPECT_EQ(policy.seen.revocation->outcome[0].source, GCERT_SOURCE_STAPLE);
}

/* ------------------------- OpenSSL's other evidence, through TLS 1.2 */

/* The intermediate's own CRL decides the leaf, the root's the intermediate. */
TEST(Revocation12, TheIntermediatesCrlInTheStoreDecidesTheLeafAndCanRevokeIt) {
  for (int revoked : {0, 1}) {
    Rev12 t;
    t.c.cfg.revocation_mode = GTLS_REVOCATION_HARD;
    t.store.crl(revoked ? t.f.inter_crl_revokes_leaf : t.f.inter_crl_empty, t.c.now);
    t.store.crl(t.f.crl_empty, t.c.now);
    GTLS_Result res = t.go(true);
    GTLS_RevocationReport r = report_of(t.c.conn);
    ASSERT_EQ(r.count, 3u) << revoked;
    EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
    if (revoked) {
      EXPECT_EQ(res, GTLS_ERR_CERT_REVOKED);
      expect_failed(t.c.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
      EXPECT_EQ(r.outcome[0].reason_code, 1) << "keyCompromise";
    } else {
      EXPECT_EQ(res, GTLS_OK) << result_name(gtls_conn_failure(t.c.conn));
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
      EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
    }
  }
}

/* A staple without nextUpdate is fresh for the policy's max_age, and
 * unsatisfactory when the policy requires nextUpdate. */
TEST(Revocation12, AStapleWithoutNextUpdateIsUsedUnlessThePolicyRequiresOne) {
  for (int require : {0, 1}) {
    Rev12 t;
    GCERT_RevocationPolicy policy;
    std::memset(&policy, 0, sizeof policy);
    policy.require_next_update = require;
    t.c.cfg.revocation_policy = &policy;
    t.echo();
    t.staple(t.f.leaf_no_next_update);
    t.store.crl(t.f.crl_empty, t.c.now);
    GTLS_Result res = t.go(true);
    GTLS_RevocationReport r = report_of(t.c.conn);
    ASSERT_EQ(r.count, 3u) << require;
    if (require) {
      EXPECT_EQ(res, GTLS_ERR_CERT_STATUS);
      EXPECT_EQ(r.outcome[0].bad_staple, 1);
      EXPECT_EQ(r.summary, GTLS_REVOCATION_BAD_STAPLE);
    } else {
      EXPECT_EQ(res, GTLS_OK) << result_name(gtls_conn_failure(t.c.conn));
      EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
    }
  }
}

/* A delegated responder (OCSPSigning, its certificate in the response, and
 * nocheck) satisfies must-staple on its own. */
TEST(Revocation12, AMustStapleLeafsStapleFromADelegatedResponderConnects) {
  Rev12 t("staple-leaf");
  t.c.cfg.revocation_mode = GTLS_REVOCATION_HARD;
  t.echo();
  t.staple(t.f.staple_leaf_delegated);
  t.store.crl(t.f.crl_empty, t.c.now);
  ASSERT_EQ(t.go(true), GTLS_OK) << result_name(gtls_conn_failure(t.c.conn));
  GTLS_RevocationReport r = report_of(t.c.conn);
  EXPECT_EQ(r.must_staple, 1);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
}

TEST(Revocation12, AMustStapleLeafsRevokedStapleIsCertificateRevoked) {
  Rev12 t("staple-leaf");
  t.echo();
  t.staple(t.f.staple_leaf_revoked);
  EXPECT_EQ(t.go(), GTLS_ERR_CERT_REVOKED);
  expect_failed(t.c.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  GTLS_RevocationReport r = report_of(t.c.conn);
  EXPECT_EQ(r.must_staple, 1);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
}

/* OpenSSL's response fresh for a minute is stale an hour later: refused as a
 * bad staple even with a good answer in the store, in both modes. */
TEST(Revocation12, AMustStapleLeafsStaleStapleIsBadStatusBesideAGoodStore) {
  for (GTLS_RevocationMode mode : {GTLS_REVOCATION_SOFT, GTLS_REVOCATION_HARD}) {
    Rev12 t("staple-leaf");
    t.c.cfg.revocation_mode = mode;
    t.echo();
    t.staple(t.f.staple_leaf_stale);
    t.store.ocsp(t.f.staple_leaf_good, t.c.now);
    t.store.crl(t.f.crl_empty, t.c.now);
    EXPECT_EQ(t.go(true), GTLS_ERR_CERT_STATUS) << mode;
    expect_failed(t.c.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    GTLS_RevocationReport r = report_of(t.c.conn);
    ASSERT_EQ(r.count, 3u);
    EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD) << "the store vouched";
    EXPECT_EQ(r.outcome[0].bad_staple, 1);
    EXPECT_EQ(r.outcome[0].staple_reason, GCERT_REVOCATION_STALE);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_BAD_STAPLE);
  }
}

/* Under TLS 1.2 the check runs at the ServerHelloDone, before the handshake
 * completes: the accessor still says NOT_RUN there, and the policy callback
 * sees the outcome through GTLS_PeerChain::revocation, which points at the
 * report the accessor copies out once connected. */
struct AskDuringPolicy {
  GTLS_RevocationSummary asked = GTLS_REVOCATION_CHECKED;
  size_t asked_count = 99;
  const GTLS_RevocationReport * seen = nullptr;
  static int fn(void * user, const GTLS_Conn * conn, const GTLS_PeerChain * peer) {
    AskDuringPolicy * self = static_cast<AskDuringPolicy *>(user);
    GTLS_RevocationReport r;
    EXPECT_EQ(gtls_conn_revocation(conn, &r), GTLS_OK);
    self->asked = r.summary;
    self->asked_count = r.count;
    self->seen = peer->revocation;
    return 1;
  }
};

TEST(Revocation12, TheAccessorSaysNotRunUntilConnectedThoughThePolicySawTheCheck) {
  AskDuringPolicy ask;
  Rev12 t;
  t.echo();
  t.staple(t.f.leaf_good);
  t.c.cfg.peer_policy = AskDuringPolicy::fn;
  t.c.cfg.peer_policy_user = &ask;
  ASSERT_EQ(t.go(), GTLS_OK);
  EXPECT_EQ(ask.asked, GTLS_REVOCATION_NOT_RUN);
  EXPECT_EQ(ask.asked_count, 0u);
  ASSERT_NE(ask.seen, nullptr);
  GTLS_RevocationReport r = report_of(t.c.conn);
  EXPECT_EQ(r.summary, ask.seen->summary);
  EXPECT_EQ(r.count, ask.seen->count);
  GTLS_PeerChain chain;
  ASSERT_EQ(gtls_conn_peer_chain(t.c.conn, &chain), GTLS_OK);
  EXPECT_EQ(chain.revocation, ask.seen) << "the connection's own report, not a copy";
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
