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
 * The key a TLS 1.3 client's alert goes under once it has read the server's
 * Finished (RFC 8446 appendix A.1): the client handshake key, which is what
 * the server reads the client's records with until the client's Finished,
 * whatever refused the handshake there. Each case opens the client's last
 * record with the server's own handshake read secret and expects the alert
 * in it: a refusal by the revocation check (a revoked entry in the store,
 * and a fetched revoked answer after the handshake resumes), by the peer
 * policy, and by a bad record in the Finished's read, in a full handshake, a
 * resumed one, after a HelloRetryRequest, and with early data accepted
 * (EndOfEarlyData first, under the early key, section 4.5) or rejected.
 * With and without middlebox compatibility mode, which sends the dummy
 * change_cipher_spec once and only once (appendix D.4). And when a step
 * towards the handshake key cannot be written (EndOfEarlyData, the dummy
 * record), the alert goes under the key in use.
 */

#include "clientauth.h"

#include "fetch_pki.h"
#include "fetcher.h"
#include "loop.h"
#include "revocation_build.h"

#include <memory>

using namespace gtlstest;

namespace {

Bytes take(GTLS_Conn * c) {
  Bytes out = stream_out(c);
  EXPECT_EQ(gtls_conn_stream_consume(c, out.size()), GTLS_OK);
  return out;
}

GTLS_Result give(GTLS_Conn * c, const Bytes & b) {
  size_t u = 0;
  return gtls_conn_stream_feed(c, b.data(), b.size(), kNow, &u);
}

struct Rec {
  unsigned type;
  Bytes header, body;
};

std::vector<Rec> records(const Bytes & wire) {
  std::vector<Rec> out;
  size_t at = 0;
  while (at + 5 <= wire.size()) {
    size_t n = (static_cast<size_t>(wire[at + 3]) << 8) | wire[at + 4];
    if (at + 5 + n > wire.size()) {
      break;
    }
    out.push_back(Rec{wire[at], Bytes(wire.begin() + static_cast<std::ptrdiff_t>(at),
                                     wire.begin() + static_cast<std::ptrdiff_t>(at + 5)),
        Bytes(wire.begin() + static_cast<std::ptrdiff_t>(at + 5),
            wire.begin() + static_cast<std::ptrdiff_t>(at + 5 + n))});
    at += 5 + n;
  }
  EXPECT_EQ(at, wire.size()) << "a record cut short";
  return out;
}

size_t ccs_count(const Bytes & wire) {
  size_t n = 0;
  for (const Rec & r : records(wire)) {
    n += r.type == GTLS_CT_CHANGE_CIPHER_SPEC ? 1u : 0u;
  }
  return n;
}

/** The server's read secret for @p epoch, taken now (it is wiped when its work is done). */
Bytes read_secret(GTLS_Conn * s, GTLS_Epoch epoch) {
  Bytes sec(GTLS_HASH_MAX);
  size_t n = 0;
  EXPECT_EQ(gtls_conn_secret(s, epoch, GTLS_DIR_READ, sec.data(), sec.size(), &n), GTLS_OK);
  sec.resize(n);
  return sec;
}

/** Open @p r, the record numbered @p seq under @p secret and @p suite; the inner type and the plaintext, or false. */
bool open_rec(const Rec & r, uint32_t suite, const Bytes & secret, unsigned & inner, Bytes & pt,
    uint64_t seq = 0) {
  if (r.type != GTLS_CT_APPLICATION_DATA || secret.empty()) {
    return false;
  }
  GTLS_RecordKeys k;
  if (gtls_record_keys_from_secret(&k, suite, secret.data(), 0) != GTLS_OK) {
    return false;
  }
  k.seq = seq;
  pt.assign(r.body.size(), 0);
  size_t n = 0;
  if (gtls_record_open(&k, r.header.data(), r.body.data(), r.body.size(), 0, pt.data(), &n, &inner) != GTLS_OK) {
    return false;
  }
  pt.resize(n);
  return true;
}

/**
 * The client's last record is @p alert under the server's handshake read
 * secret @p hs; @p sent is everything the client sent, whose dummy records
 * are counted.
 */
void expect_alert_under_handshake_key(GTLS_Conn * c, GTLS_Conn * s, const Bytes & out, const Bytes & hs,
    unsigned alert, bool compat, const Bytes & sent) {
  EXPECT_EQ(gtls_conn_alert(c), alert);
  std::vector<Rec> recs = records(out);
  ASSERT_FALSE(recs.empty()) << "no alert went out";
  unsigned inner = 0;
  Bytes pt;
  ASSERT_TRUE(open_rec(recs.back(), gtls_conn_suite(s), hs, inner, pt))
      << "the server's handshake read key does not open the alert (type " << recs.back().type << ")";
  EXPECT_EQ(inner, static_cast<unsigned>(GTLS_CT_ALERT));
  EXPECT_EQ(pt, (Bytes{2, static_cast<unsigned char>(alert)}));
  EXPECT_EQ(ccs_count(sent), compat ? 1u : 0u) << "the dummy change_cipher_spec, once in compatibility mode";
}

/** A protected record that opens under no key the client has. */
Bytes bad_record() {
  Bytes bad{GTLS_CT_APPLICATION_DATA, 3, 3, 0, 20};
  bad.resize(25, 0x5a);
  return bad;
}

/** The leaf of FetchPki revoked by the intermediate's list, and the root's list empty. */
void revoked_store(revb::Store & store, const FetchPki & pki) {
  store.crl(revb::crl("inter", 2, {revb::serial_of(pki.server_cred->chain[0])}, kNow - 3600, kNow + kDay));
  store.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
}

const FetchPki & pki() {
  static const FetchPki k;
  return k;
}

enum class Refuse { RevokedInStore, FetchedRevoked, Policy };

const char * refuse_name(Refuse r) {
  return r == Refuse::RevokedInStore ? "a revoked entry in the store"
      : r == Refuse::FetchedRevoked ? "a fetched revoked answer, after the resume" : "the peer policy";
}

/*
 * A full handshake refused after the server's Finished by the revocation
 * check or the peer policy, with and without a HelloRetryRequest first.
 */
TEST(AlertKey, ARefusalAfterTheServersFinishedIsSealedUnderTheClientHandshakeKey) {
  for (Refuse how : {Refuse::RevokedInStore, Refuse::FetchedRevoked, Refuse::Policy}) {
    for (int compat = 0; compat < 2; compat++) {
      for (int retry = 0; retry < 2; retry++) {
        SCOPED_TRACE(std::string(refuse_name(how)) + (compat ? ", compatibility mode" : "") +
            (retry ? ", after a HelloRetryRequest" : ""));
        Pair p(*pki().server_cred);
        revb::Store store;
        Fetcher f;
        Policy policy;
        GTLS_Group want = GTLS_GROUP_SECP256R1;
        p.ccfg.middlebox_compat = compat;
        if (retry) {
          p.scfg.groups = &want;
          p.scfg.group_count = 1;
        }
        unsigned alert = GTLS_ALERT_CERTIFICATE_REVOKED;
        if (how == Refuse::RevokedInStore) {
          revoked_store(store, pki());
          p.ccfg.revocation_store = store.store;
        } else if (how == Refuse::FetchedRevoked) {
          serve(f, pki(), GCERT_OCSP_REVOKED);
          p.ccfg.revocation_store = store.store;
          p.ccfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
        } else {
          policy.verdict = 0;
          p.ccfg.peer_policy = Policy::fn;
          p.ccfg.peer_policy_user = &policy;
          alert = GTLS_ALERT_ACCESS_DENIED;
        }
        ASSERT_EQ(p.build(), GTLS_OK);
        Bytes sent = take(p.c.conn);
        ASSERT_EQ(give(p.s.conn, sent), GTLS_OK);
        Bytes flight = take(p.s.conn);
        if (retry) {
          ASSERT_TRUE(gtls_conn_retried(p.s.conn));
          ASSERT_EQ(give(p.c.conn, flight), GTLS_OK);
          const Bytes second = take(p.c.conn);
          sent = cat(sent, second);
          ASSERT_EQ(give(p.s.conn, second), GTLS_OK);
          flight = take(p.s.conn);
        }
        const Bytes hs = read_secret(p.s.conn, GTLS_EPOCH_HANDSHAKE);
        Bytes out;
        if (how == Refuse::FetchedRevoked) {
          ASSERT_EQ(give(p.c.conn, flight), GTLS_OK);
          ASSERT_GT(f.fetch(p.c.conn), 0u) << "the handshake waits for the fetch";
          out = take(p.c.conn);
          EXPECT_EQ(ccs_count(out), records(out).size()) << "nothing protected while it waits";
          EXPECT_EQ(gtls_conn_revocation_resume(p.c.conn, kNow), GTLS_ERR_CERT_REVOKED);
          out = cat(out, take(p.c.conn));
        } else {
          EXPECT_NE(give(p.c.conn, flight), GTLS_OK);
          out = take(p.c.conn);
        }
        sent = cat(sent, out);
        EXPECT_FALSE(gtls_conn_is_connected(p.c.conn));
        expect_alert_under_handshake_key(p.c.conn, p.s.conn, out, hs, alert, compat, sent);
      }
    }
  }
}

/*
 * A resumed handshake (PSK, no certificate) has nothing for the check or the
 * policy to refuse, so a bad record in the Finished's read refuses it.
 */
TEST(AlertKey, ARefusalInAResumedHandshakeIsSealedUnderTheClientHandshakeKey) {
  for (int compat = 0; compat < 2; compat++) {
    SCOPED_TRACE(compat ? "compatibility mode" : "");
    std::unique_ptr<Cred> cred = ed_cred();
    Pair p(*cred);
    p.keys = {tkey(1)};
    p.ccfg.middlebox_compat = compat;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    GTLS_Session * session = nullptr;
    ASSERT_GT(gtls_conn_session_count(p.c.conn), 0u);
    ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &session), GTLS_OK);
    ASSERT_EQ(p.again(session), GTLS_OK);
    Bytes sent = take(p.c.conn);
    ASSERT_EQ(give(p.s.conn, sent), GTLS_OK);
    ASSERT_TRUE(gtls_conn_resumed(p.s.conn));
    const Bytes flight = take(p.s.conn);
    const Bytes hs = read_secret(p.s.conn, GTLS_EPOCH_HANDSHAKE);
    EXPECT_EQ(give(p.c.conn, cat(flight, bad_record())), GTLS_ERR_MISMATCH);
    const Bytes out = take(p.c.conn);
    sent = cat(sent, out);
    expect_alert_under_handshake_key(p.c.conn, p.s.conn, out, hs, GTLS_ALERT_BAD_RECORD_MAC, compat, sent);
    gtls_session_free(session);
  }
}

GTLS_TicketKey ekey(unsigned seed) {
  GTLS_TicketKey k = tkey(seed);
  return k;
}

struct Replay {
  int verdict = 1;
  static int fn(void * user, const unsigned char id[32], int64_t issued, uint32_t age) {
    (void)id;
    (void)issued;
    (void)age;
    return static_cast<Replay *>(user)->verdict;
  }
};

/*
 * Early data: accepted, the server reads the client's records under the
 * early key until EndOfEarlyData and only application data and that message
 * there (section 4.5), so the alert goes after EndOfEarlyData, under the
 * handshake key; rejected, the server skips what it cannot open under the
 * handshake key, so the alert goes under that key and nothing ends the
 * early data.
 */
TEST(AlertKey, ARefusalWithEarlyDataEndsItAndIsSealedUnderTheClientHandshakeKey) {
  for (int accept = 0; accept < 2; accept++) {
    for (int compat = 0; compat < 2; compat++) {
      SCOPED_TRACE(std::string(accept ? "accepted" : "rejected") + (compat ? ", compatibility mode" : ""));
      std::unique_ptr<Cred> cred = ed_cred();
      Replay rp;
      Pair p(*cred);
      p.keys = {ekey(1)};
      p.scfg.max_early_data = 4096;
      p.scfg.anti_replay = &Replay::fn;
      p.scfg.anti_replay_user = &rp;
      p.ccfg.max_early_data = 4096;
      p.ccfg.middlebox_compat = compat;
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      ASSERT_TRUE(p.connected());
      GTLS_Session * session = nullptr;
      ASSERT_GT(gtls_conn_session_count(p.c.conn), 0u);
      ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &session), GTLS_OK);
      rp.verdict = accept;
      ASSERT_EQ(p.again(session), GTLS_OK);
      const Bytes early = pattern(100, 7);
      size_t w = 0;
      ASSERT_EQ(gtls_conn_write_early(p.c.conn, early.data(), early.size(), &w), GTLS_OK);
      Bytes sent = take(p.c.conn);
      ASSERT_EQ(give(p.s.conn, sent), GTLS_OK);
      GTLS_EarlyStatus st = GTLS_EARLY_NONE;
      (void)gtls_conn_early_status(p.s.conn, &st);
      ASSERT_EQ(st, accept ? GTLS_EARLY_ACCEPTED : GTLS_EARLY_REJECTED);
      const Bytes flight = take(p.s.conn);
      const Bytes hs = read_secret(p.s.conn, GTLS_EPOCH_HANDSHAKE);
      const Bytes es = accept ? read_secret(p.s.conn, GTLS_EPOCH_EARLY) : Bytes();
      EXPECT_EQ(give(p.c.conn, cat(flight, bad_record())), GTLS_ERR_MISMATCH);
      const Bytes out = take(p.c.conn);
      sent = cat(sent, out);
      expect_alert_under_handshake_key(p.c.conn, p.s.conn, out, hs, GTLS_ALERT_BAD_RECORD_MAC, compat, sent);
      std::vector<Rec> recs = records(out);
      ASSERT_EQ(recs.size(), accept ? 2u : 1u) << "EndOfEarlyData and the alert, or the alert alone";
      if (accept) {
        unsigned inner = 0;
        Bytes pt;
        ASSERT_TRUE(open_rec(recs[0], gtls_conn_suite(p.s.conn), es, inner, pt, 1))
            << "the server's early read key opens what comes first, after the one early record";
        EXPECT_EQ(inner, static_cast<unsigned>(GTLS_CT_HANDSHAKE));
        EXPECT_EQ(pt, (Bytes{5, 0, 0, 0})) << "EndOfEarlyData";
      }
      gtls_session_free(session);
    }
  }
}

/*
 * The steps to the handshake key are taken without failing the connection,
 * and one that cannot be taken leaves the alert under the key in use. With
 * early data accepted, the client's output is left unread and sized by the
 * early data so that EndOfEarlyData's record (26 bytes) and the alert's (24)
 * both pass its capacity, and the growth for EndOfEarlyData is refused: the
 * message stays queued, nothing of it is written, and the alert, whose
 * growth succeeds, goes under the early key the server still reads with.
 */
TEST(AlertKey, WhenEndOfEarlyDataCannotBeWrittenTheAlertGoesUnderTheEarlyKey) {
  std::unique_ptr<Cred> cred = ed_cred();
  Replay rp;
  TestAlloc alloc;
  Pair p(*cred);
  p.keys = {ekey(1)};
  p.scfg.max_early_data = 4096;
  p.scfg.anti_replay = &Replay::fn;
  p.scfg.anti_replay_user = &rp;
  p.ccfg.max_early_data = 4096;
  p.allocator = &alloc.a;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  GTLS_Session * session = nullptr;
  ASSERT_GT(gtls_conn_session_count(p.c.conn), 0u);
  ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &session), GTLS_OK);
  size_t cap = 0;
  for (size_t n = 1; n <= 2048 && cap == 0; n++) {
    ASSERT_EQ(p.again(session), GTLS_OK);
    const Bytes early = pattern(n, 7);
    size_t w = 0;
    ASSERT_EQ(gtls_conn_write_early(p.c.conn, early.data(), early.size(), &w), GTLS_OK);
    ASSERT_EQ(w, n);
    const GTLS_Buf & wire = p.c.conn->wire;
    if (wire.len + 24u > wire.cap) {
      cap = wire.cap;
    }
  }
  ASSERT_NE(cap, 0u) << "no early data brings the output within an alert of its capacity";
  const Bytes sent = stream_out(p.c.conn);
  ASSERT_EQ(give(p.s.conn, sent), GTLS_OK);
  GTLS_EarlyStatus st = GTLS_EARLY_NONE;
  (void)gtls_conn_early_status(p.s.conn, &st);
  ASSERT_EQ(st, GTLS_EARLY_ACCEPTED);
  const Bytes flight = take(p.s.conn);
  const Bytes es = read_secret(p.s.conn, GTLS_EPOCH_EARLY);
  alloc.fail_size = 2u * cap;
  alloc.fail_size_hits = 0;
  EXPECT_EQ(give(p.c.conn, cat(flight, bad_record())), GTLS_ERR_MISMATCH);
  EXPECT_EQ(alloc.fail_size_hits, 1);
  EXPECT_EQ(gtls_conn_alert(p.c.conn), static_cast<unsigned>(GTLS_ALERT_BAD_RECORD_MAC));
  const GTLS_Buf & q = p.c.conn->out[GTLS_EPOCH_EARLY];
  ASSERT_EQ(q.len, 4u) << "EndOfEarlyData stays queued";
  EXPECT_EQ(q.data[0], GTLS_HS_END_OF_EARLY_DATA);
  const Bytes out = stream_out(p.c.conn);
  ASSERT_GT(out.size(), sent.size());
  EXPECT_EQ(Bytes(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(sent.size())), sent)
      << "what was written before stays";
  std::vector<Rec> recs = records(Bytes(out.begin() + static_cast<std::ptrdiff_t>(sent.size()), out.end()));
  ASSERT_EQ(recs.size(), 1u) << "the alert alone";
  unsigned inner = 0;
  Bytes pt;
  ASSERT_TRUE(open_rec(recs[0], gtls_conn_suite(p.s.conn), es, inner, pt, 1))
      << "the server's early read key opens the alert, after the one early record";
  EXPECT_EQ(inner, static_cast<unsigned>(GTLS_CT_ALERT));
  EXPECT_EQ(pt, (Bytes{2, GTLS_ALERT_BAD_RECORD_MAC}));
  gtls_session_free(session);
}

/** A peer policy that refuses, and arms @p alloc to refuse the next allocation of @p size as it does. */
struct RefuseAndArm {
  TestAlloc * alloc = nullptr;
  size_t size = 0;
  int calls = 0;
  static int fn(void * user, const GTLS_Conn * conn, const GTLS_PeerChain * peer) {
    RefuseAndArm * self = static_cast<RefuseAndArm *>(user);
    (void)conn;
    (void)peer;
    self->calls++;
    self->alloc->fail_size = self->size;
    self->alloc->fail_size_hits = 0;
    return 0;
  }
};

/*
 * The same in compatibility mode in a full handshake, where the step is the
 * dummy change_cipher_spec: the ClientHello is left unread, sized by an
 * application protocol's name so that the dummy record (6 bytes) passes the
 * output's capacity, and the peer policy refuses the server's chain after
 * its Finished, refusing as it does the growth the dummy record asks for.
 * The dummy record is not written, and not tried again, and the alert goes
 * in the clear after the ClientHello.
 */
TEST(AlertKey, WhenTheDummyChangeCipherSpecCannotBeWrittenTheAlertGoesInTheClear) {
  TestAlloc alloc;
  RefuseAndArm policy;
  std::unique_ptr<Pair> p;
  std::string proto;
  size_t cap = 0;
  for (size_t n = 1; n <= 255 && cap == 0; n++) {
    proto.assign(n, 'p');
    p.reset(new Pair(*pki().server_cred));
    p->ccfg.middlebox_compat = 1;
    /* The ECDH groups alone: a hybrid share passes the output's first capacity by itself. */
    static const GTLS_Group ecdh[3] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
    p->ccfg.groups = ecdh;
    p->ccfg.group_count = 3;
    p->ccfg.peer_policy = RefuseAndArm::fn;
    p->ccfg.peer_policy_user = &policy;
    p->calpn = {proto.c_str()};
    p->allocator = &alloc.a;
    ASSERT_EQ(p->build(), GTLS_OK);
    (void)stream_out(p->c.conn); /* flushed into the output */
    const GTLS_Buf & wire = p->c.conn->wire;
    if (wire.len + 6u > wire.cap) {
      cap = wire.cap;
    }
  }
  ASSERT_NE(cap, 0u) << "no protocol name brings the ClientHello within a dummy record of the capacity";
  const Bytes hello = stream_out(p->c.conn);
  ASSERT_EQ(give(p->s.conn, hello), GTLS_OK);
  const Bytes flight = take(p->s.conn);
  policy.alloc = &alloc;
  policy.size = 2u * cap;
  EXPECT_EQ(give(p->c.conn, flight), GTLS_ERR_POLICY);
  EXPECT_EQ(policy.calls, 1);
  EXPECT_EQ(alloc.fail_size_hits, 1);
  EXPECT_EQ(p->c.conn->ccs_sent, 1) << "tried once";
  EXPECT_EQ(gtls_conn_alert(p->c.conn), static_cast<unsigned>(GTLS_ALERT_ACCESS_DENIED));
  const Bytes out = stream_out(p->c.conn);
  ASSERT_GT(out.size(), hello.size());
  EXPECT_EQ(Bytes(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(hello.size())), hello)
      << "the ClientHello stays";
  EXPECT_EQ(Bytes(out.begin() + static_cast<std::ptrdiff_t>(hello.size()), out.end()),
      (Bytes{GTLS_CT_ALERT, 3, 3, 0, 2, 2, GTLS_ALERT_ACCESS_DENIED}))
      << "the alert alone, in the clear: no dummy record";
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
