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
 * The revocation paths under allocation failure, and their memory at the end
 * of its life. Every allocation is failed in turn across a handshake that
 * suspends for a fetch (both roles, both versions, the record stream and the
 * message interface, with data held while it waits), across a resumption
 * whose ticket or session sealed a revocation, and across the status store's
 * own life; each failure is GTLS_ERR_OOM and nothing leaks. Then the bytes a
 * suspension holds, the answers it copies in, and the status store's entries
 * are each looked for in every block freed: none is freed unwiped. Each scan
 * has its control, the marker seen in a live block first.
 */

#include "clientauth.h"

#include "fetch_pki.h"
#include "fetcher.h"
#include "loop.h"
#include "revocation_build.h"

#include <ghoti.io/tls/status.h>

#include <algorithm>
#include <functional>
#include <memory>

using namespace gtlstest;

namespace {

GTLS_RevocationReport report_of(const GTLS_Conn * conn) {
  GTLS_RevocationReport r;
  std::memset(&r, 0x5a, sizeof r);
  EXPECT_EQ(gtls_conn_revocation(conn, &r), GTLS_OK);
  return r;
}

bool holds(const unsigned char * p, size_t n, const Bytes & marker) {
  return n >= marker.size() && std::search(p, p + n, marker.begin(), marker.end()) != p + n;
}

/** Whether a block @p alloc has given and not had back holds @p marker. */
bool live_holds(const TestAlloc & alloc, const Bytes & marker) {
  for (const auto & b : alloc.blocks) {
    if (holds(static_cast<const unsigned char *>(b.first), b.second, marker)) {
      return true;
    }
  }
  return false;
}

/** Sixteen bytes from the middle of @p b. */
Bytes middle(const Bytes & b) {
  const size_t at = b.size() / 2 - 8;
  return Bytes(b.begin() + static_cast<std::ptrdiff_t>(at), b.begin() + static_cast<std::ptrdiff_t>(at + 16));
}

enum class Way { Tls13, Message, Tls12 };

/** Which end checks the other, and how the two talk. */
struct SweepCase {
  const char * name;
  Way way;
  bool server_checks;
};

const SweepCase kCases[] = {
    {"Tls13ClientChecks", Way::Tls13, false},
    {"MessageClientChecks", Way::Message, false},
    {"Tls12ClientChecks", Way::Tls12, false},
    {"Tls13ServerChecks", Way::Tls13, true},
    {"MessageServerChecks", Way::Message, true},
    {"Tls12ServerChecks", Way::Tls12, true},
};

std::string case_name(const ::testing::TestParamInfo<SweepCase> & i) { return i.param.name; }

/**
 * This library on both ends, FetchPki's server (and, when the server checks,
 * its client), ticket keys, and on the checking end fetching on with an
 * empty evidence store and a counting peer policy: every handshake suspends
 * for the leaf's and the intermediate's evidence.
 */
/** One PKI for every run: making it signs four certificates, which would cost a sweep more than its runs. */
const FetchPki & shared_pki() {
  static const FetchPki pki;
  return pki;
}

struct Sx {
  SweepCase k;
  const FetchPki & pki = shared_pki();
  revb::Store store;
  Fetcher f;
  Policy policy;
  std::unique_ptr<Pair> p;
  std::unique_ptr<Trust> strust;
  ClientIds cids;

  explicit Sx(const SweepCase & c, bool fetching = true) : k(c) {
    p.reset(k.way == Way::Message ? new MessagePair(*pki.server_cred) : new Pair(*pki.server_cred));
    if (k.way == Way::Tls12) {
      p->ccfg.versions = GTLS_VERSION_TLS12;
      p->scfg.versions = GTLS_VERSION_TLS12;
    }
    p->keys = {tkey(1)};
    p->keys[0].not_after = kNow + 30 * kDay;
    serve(f, pki);
    if (k.server_checks) {
      p->scfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
      strust.reset(new Trust({pki.root}));
      p->scfg.trust = strust->store;
      cids.list(p->ccfg, {pki.client_cred.get()});
    }
    if (fetching) {
      checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    } else {
      store.crl(revb::crl("inter", 2, {}, kNow - 3600, kNow + kDay));
      store.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
    }
    checker().revocation_store = store.store;
    checker().peer_policy = Policy::fn;
    checker().peer_policy_user = &policy;
  }
  GTLS_ContextConfig & checker() { return k.server_checks ? p->scfg : p->ccfg; }
  GTLS_Conn * C() const { return p->c.conn; }
  GTLS_Conn * S() const { return p->s.conn; }
  GTLS_Conn * checking() const { return k.server_checks ? S() : C(); }
  /** Whether data the client writes can come while the server waits: a 1.3 client is connected then. */
  bool holds_data() const { return k.server_checks && k.way == Way::Tls13; }
  void run() {
    if (k.way == Way::Message) {
      static_cast<MessagePair *>(p.get())->run();
    } else {
      p->run();
    }
  }
  /** Carry what one end (0 the client, 1 the server) has to send to the other, every epoch. Returns the bytes. */
  size_t step(int dir) {
    Endpoint & from = dir == 0 ? p->c : p->s;
    Endpoint & to = dir == 0 ? p->s : p->c;
    if (k.way != Way::Message) {
      return p->carry(from, to, 0);
    }
    size_t moved = 0;
    for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
      Bytes b = MessagePair::pending(from, static_cast<GTLS_Epoch>(e));
      moved += b.size();
      if (!b.empty()) {
        GTLS_Result r = gtls_conn_feed(to.conn, static_cast<GTLS_Epoch>(e), b.data(), b.size(), p->now);
        if (r != GTLS_OK && to.feed_result == GTLS_OK) {
          to.feed_result = r;
        }
      }
    }
    return moved;
  }
  /**
   * Run as run() does, a direction at a time; @p mark is asked before each
   * step and, the first time it says yes after a step, the allocation count
   * from before that step is kept in @p at (when it is still -1).
   */
  void run_marking(const TestAlloc & alloc, const std::function<bool()> & mark, long & at) {
    for (int round = 0; round < 100; round++) {
      size_t moved = 0;
      for (int dir = 0; dir < 2; dir++) {
        const long before = alloc.count;
        moved += step(dir);
        if (at < 0 && mark()) {
          at = before;
        }
      }
      if (moved == 0) {
        return;
      }
    }
    ADD_FAILURE() << "the two ends were still talking";
  }
  /** Whether either end failed with @p r. */
  bool failed_with(GTLS_Result r) const {
    return (C() != nullptr && gtls_conn_failure(C()) == r) || (S() != nullptr && gtls_conn_failure(S()) == r);
  }
};

class RevSweep : public ::testing::TestWithParam<SweepCase> {};
INSTANTIATE_TEST_SUITE_P(Cases, RevSweep, ::testing::ValuesIn(kCases), case_name);

}  // namespace

/* ================================================== allocation failure */

/* Every allocation of a handshake that suspends for a fetch, has its
 * answers copied in (and, for a 1.3 server, the client's data held while it
 * waits), and resumes, failed in turn: whatever was being done when it
 * failed ends GTLS_ERR_OOM (an answer's copy leaves the want open and the
 * handshake suspended, as the header says), and nothing leaks. The sweep is
 * seen to reach the suspension, an answer's copy, the held data and the
 * resume. */
TEST_P(RevSweep, FailingEachAllocationAcrossAFetchIsOomAndLeaksNothing) {
  const SweepCase & k = GetParam();
  const Bytes data = pattern(3000, 9);
  /* The allocations before the step that ends in the suspension are a
   * handshake's, which the other sweeps fail; this one starts at that step,
   * which runs the check and builds the wants. */
  long base = -1;
  {
    TestAlloc alloc;
    Sx t(k);
    t.p->allocator = &alloc.a;
    ASSERT_EQ(t.p->build(), GTLS_OK);
    t.run_marking(alloc, [&t] { return Fetcher::wanted(t.checking()) != 0; }, base);
    ASSERT_GT(base, 0) << "it suspended";
  }
  bool completed = false;
  int suspended = 0;
  int in_answer = 0;
  int in_hold = 0;
  int in_resume = 0;
  for (long n = base; !completed && n < base + 20000; n++) {
    TestAlloc alloc;
    {
      Sx t(k);
      t.p->allocator = &alloc.a;
      alloc.fail_at = n;
      GTLS_Result r = t.p->build();
      if (r == GTLS_OK) {
        long unused = 0;
        t.run_marking(alloc, [] { return false; }, unused);
      }
      if (r == GTLS_OK && !gtls_conn_is_failed(t.checking()) && Fetcher::wanted(t.checking()) != 0) {
        suspended++;
        if (t.holds_data() && gtls_conn_is_connected(t.C())) {
          size_t w = 0;
          r = gtls_conn_write(t.C(), data.data(), data.size(), &w);
          if (r == GTLS_OK) {
            EXPECT_EQ(w, data.size());
            t.p->carry(t.p->c, t.p->s, 0);
            if (gtls_conn_failure(t.S()) == GTLS_ERR_OOM) {
              in_hold++;
              r = GTLS_ERR_OOM;
            }
          }
        }
        if (r == GTLS_OK) {
          t.f.fetch(t.checking());
          bool oom = false;
          for (GTLS_Result a : t.f.results) {
            if (a == GTLS_ERR_OOM) {
              oom = true;
            } else {
              EXPECT_EQ(a, GTLS_OK) << "allocation " << n;
            }
          }
          if (oom) {
            in_answer++;
            EXPECT_FALSE(gtls_conn_is_failed(t.checking())) << "allocation " << n;
            EXPECT_NE(Fetcher::wanted(t.checking()), 0u) << "allocation " << n << ": still suspended";
            r = GTLS_ERR_OOM;
          } else {
            r = gtls_conn_revocation_resume(t.checking(), t.p->now);
            if (r == GTLS_ERR_OOM) {
              in_resume++;
            } else if (r == GTLS_OK) {
              t.run();
              drain_reads(t.p->s);
            }
          }
        }
      }
      if (r == GTLS_OK && t.p->connected()) {
        completed = true;
        EXPECT_EQ(report_of(t.checking()).summary, GTLS_REVOCATION_CHECKED);
        if (t.holds_data()) {
          EXPECT_EQ(t.p->s.got, data) << "the data held while suspended was read after the resume";
        }
      } else {
        EXPECT_TRUE(r == GTLS_ERR_OOM || t.failed_with(GTLS_ERR_OOM))
            << "allocation " << n << ": " << result_name(r) << ", client "
            << result_name(gtls_conn_failure(t.C())) << ", server " << result_name(gtls_conn_failure(t.S()));
      }
    }
    EXPECT_EQ(alloc.live, 0) << "allocation " << n;
  }
  EXPECT_TRUE(completed);
  EXPECT_GT(suspended, 10);
  EXPECT_GE(in_answer, 1) << "the sweep failed an answer's copy";
  EXPECT_GE(in_resume, 1) << "the sweep reached inside the resume";
  if (GetParam().server_checks && GetParam().way == Way::Tls13) {
    EXPECT_GE(in_hold, 1) << "the sweep failed the hold of the client's data";
  }
}

/* Every allocation of a full handshake whose ticket or session seals the
 * revocation that let the path through, of taking that session, and of the
 * resumption that opens it, failed in turn: each is GTLS_ERR_OOM and nothing
 * leaks; the run that completes resumes and reports RESUMED. */
TEST_P(RevSweep, FailingEachAllocationAcrossASealedRevocationAndItsResumptionLeaksNothing) {
  const SweepCase & k = GetParam();
  /* From the step in which the checking end runs its check: what comes
   * before is a handshake's, which the other sweeps fail. */
  long base = -1;
  {
    TestAlloc alloc;
    Sx t(k, false);
    t.p->allocator = &alloc.a;
    ASSERT_EQ(t.p->build(), GTLS_OK);
    t.run_marking(alloc, [&t] { return report_of(t.checking()).summary != GTLS_REVOCATION_NOT_RUN; }, base);
    ASSERT_GT(base, 0) << "the check ran";
  }
  bool completed = false;
  int first_done = 0;
  for (long n = base; !completed && n < base + 20000; n++) {
    TestAlloc alloc;
    {
      Sx t(k, false);
      t.p->allocator = &alloc.a;
      alloc.fail_at = n;
      GTLS_Result r = t.p->build();
      GTLS_Session * s = nullptr;
      if (r == GTLS_OK) {
        long unused = 0;
        t.run_marking(alloc, [] { return false; }, unused);
        if (!t.p->connected()) {
          r = GTLS_ERR_OOM;
          EXPECT_TRUE(t.failed_with(GTLS_ERR_OOM)) << "allocation " << n;
        } else if (gtls_conn_session_count(t.C()) == 0) {
          /* A ticket the server could not make (it says so in its report) or a session the client could not
           * keep: an allocation failed in the issue, which is not a failure of the connection. */
          r = GTLS_ERR_OOM;
        } else {
          first_done++;
          EXPECT_EQ(report_of(t.checking()).summary, GTLS_REVOCATION_CHECKED);
          r = gtls_conn_session(t.C(), gtls_conn_session_count(t.C()) - 1, &s);
          if (r == GTLS_OK) {
            r = t.p->again(s, kNow + 60);
            t.p->now = kNow + 60;
            if (r == GTLS_OK) {
              t.run();
              if (t.p->connected()) {
                completed = gtls_conn_resumed(t.S()) == 1;
                EXPECT_TRUE(completed) << "allocation " << n;
                EXPECT_EQ(report_of(t.checking()).summary, GTLS_REVOCATION_RESUMED);
              } else {
                r = GTLS_ERR_OOM;
                EXPECT_TRUE(t.failed_with(GTLS_ERR_OOM)) << "allocation " << n;
              }
            }
          }
        }
      }
      if (!completed) {
        EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n << ": " << result_name(r);
      }
      gtls_session_free(s);
    }
    EXPECT_EQ(alloc.live, 0) << "allocation " << n;
  }
  EXPECT_TRUE(completed);
  EXPECT_GT(first_done, 10) << "the sweep reached the resumption";
}

/* Every allocation of a status store's life failed in turn: making it, a
 * first response, a replacement, a second certificate's, and a removal.
 * Each failure is GTLS_ERR_OOM, what was held before it is still held and
 * reported as it was, and freeing the store leaks nothing. */
TEST(RevSweepStatusStore, FailingEachAllocationKeepsWhatWasHeldAndLeaksNothing) {
  FetchPki k;
  const Bytes good = revb::ocsp(k.inter, "inter", 2, k.leaf, GCERT_OCSP_GOOD, kNow - 3600, kNow + kDay);
  const Bytes revoked = revb::ocsp(k.inter, "inter", 2, k.leaf, GCERT_OCSP_REVOKED, kNow - 1800, kNow + kDay);
  const Bytes client = revb::ocsp(k.inter, "inter", 2, k.client, GCERT_OCSP_GOOD, kNow - 3600, kNow + kDay);
  auto status = [](GTLS_StatusStore * s, const Bytes & cert) {
    GTLS_StatusSetReport r;
    std::memset(&r, 0x5a, sizeof r);
    EXPECT_EQ(gtls_status_store_get_report(s, cert.data(), cert.size(), kNow, &r), GTLS_OK);
    return r.held ? static_cast<int>(r.status) : -1;
  };
  bool completed = false;
  int failed_steps[4] = {0, 0, 0, 0};
  for (long n = 0; !completed && n < 1000; n++) {
    TestAlloc alloc;
    alloc.fail_at = n;
    GTLS_StatusStore * s = nullptr;
    GTLS_Result r = gtls_status_store_new(&alloc.a, &s);
    if (r != GTLS_OK) {
      EXPECT_EQ(r, GTLS_ERR_OOM);
      EXPECT_EQ(s, nullptr);
      EXPECT_EQ(alloc.live, 0);
      continue;
    }
    struct Step {
      const Bytes * cert;
      const Bytes * response;
    } steps[3] = {{&k.leaf, &good}, {&k.leaf, &revoked}, {&k.client, &client}};
    bool stopped = false;
    for (int i = 0; i < 3 && !stopped; i++) {
      const int leaf_before = status(s, k.leaf);
      const int client_before = status(s, k.client);
      r = gtls_status_store_set(s, steps[i].cert->data(), steps[i].cert->size(), k.inter.data(), k.inter.size(),
          steps[i].response->data(), steps[i].response->size(), nullptr, kNow, nullptr);
      if (r != GTLS_OK) {
        EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n << ", step " << i;
        EXPECT_EQ(status(s, k.leaf), leaf_before) << "allocation " << n << ", step " << i;
        EXPECT_EQ(status(s, k.client), client_before) << "allocation " << n << ", step " << i;
        failed_steps[i]++;
        stopped = true;
      }
    }
    if (!stopped) {
      EXPECT_EQ(status(s, k.leaf), static_cast<int>(GCERT_REVOCATION_REVOKED));
      EXPECT_EQ(status(s, k.client), static_cast<int>(GCERT_REVOCATION_GOOD));
      r = gtls_status_store_remove(s, k.leaf.data(), k.leaf.size());
      if (r != GTLS_OK) {
        EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n;
        failed_steps[3]++;
      } else {
        EXPECT_EQ(status(s, k.leaf), -1);
        completed = true;
      }
    }
    gtls_status_store_free(s);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n;
  }
  EXPECT_TRUE(completed);
  EXPECT_GE(failed_steps[0], 1) << "the sweep failed a first response";
  EXPECT_GE(failed_steps[1], 1) << "the sweep failed a replacement";
  EXPECT_GE(failed_steps[2], 1) << "the sweep failed a second certificate's response";
}

/* ======================================================= wipes */

/* Records that came while a 1.3 server waited for a fetch are held as they
 * came, and the data in them is read after the resume: neither the records
 * nor the data they carry reach a freed block unwiped, whether the resume
 * reads them or the connection is freed still waiting. The controls: the
 * records are in the held buffer while it waits. */
TEST(RevSweepWipe, RecordsHeldWhileSuspendedAndTheirDataAreWiped) {
  for (int resumed = 0; resumed < 2; resumed++) {
    SCOPED_TRACE(resumed);
    TestAlloc alloc;
    std::vector<Bytes> freed;
    const Bytes data = pattern(3000, 11);
    const Bytes plain(data.begin() + 1000, data.begin() + 1032);
    Bytes sealed;
    {
      Sx t(kCases[3]);
      t.p->allocator = &alloc.a;
      t.p->auto_read = false;
      ASSERT_EQ(t.p->build(), GTLS_OK);
      t.run();
      ASSERT_NE(Fetcher::wanted(t.S()), 0u);
      ASSERT_TRUE(gtls_conn_is_connected(t.C()));
      alloc.on_free = [&freed](const unsigned char * p, size_t n) { freed.emplace_back(p, p + n); };
      size_t w = 0;
      ASSERT_EQ(gtls_conn_write(t.C(), data.data(), data.size(), &w), GTLS_OK);
      ASSERT_EQ(w, data.size());
      const Bytes wire = stream_out(t.C());
      ASSERT_GT(wire.size(), 2048u);
      sealed = middle(wire);
      t.p->carry(t.p->c, t.p->s, 100);
      ASSERT_EQ(t.p->s.feed_result, GTLS_OK);
      EXPECT_TRUE(holds(t.S()->held_rec.data, t.S()->held_rec.len, sealed)) << "the control: the records are held";
      EXPECT_GT(t.S()->held_rec.cap, 256u) << "the hold grew";
      if (resumed) {
        t.f.fetch(t.S());
        ASSERT_EQ(gtls_conn_revocation_resume(t.S(), t.p->now), GTLS_OK);
        EXPECT_EQ(t.S()->held_rec.data, nullptr) << "the held records were let go at the resume";
        /* The control for the plaintext scan: opened at the resume, the
         * data is in a live block until it is read. (Never resumed, the
         * server never opens it, and only the sealed scan says anything.) */
        EXPECT_TRUE(live_holds(alloc, plain)) << "the control: the data a held record carried is in a live block";
        drain_reads(t.p->s);
        ASSERT_EQ(t.p->s.got, data);
      }
      gtls_conn_free(t.p->c.conn);
      t.p->c.conn = nullptr;
      gtls_conn_free(t.p->s.conn);
      t.p->s.conn = nullptr;
      alloc.on_free = nullptr;
    }
    int found_sealed = 0;
    int found_plain = 0;
    for (const Bytes & b : freed) {
      found_sealed += holds(b.data(), b.size(), sealed) ? 1 : 0;
      found_plain += holds(b.data(), b.size(), plain) ? 1 : 0;
    }
    EXPECT_EQ(found_sealed, 0) << "a held record was in a block when it was freed";
    EXPECT_EQ(found_plain, 0) << "the data a held record carried was in a block when it was freed";
  }
}

/* What the message interface holds while the client waits (here a
 * NewSessionTicket, fed in pieces so the hold grows) is wiped when it is
 * replayed and when the connection is freed: no freed block holds it. The
 * control: it is in the held buffer while the client waits. */
TEST(RevSweepWipe, MessagesHeldWhileSuspendedAreWiped) {
  for (int replayed = 0; replayed < 2; replayed++) {
    SCOPED_TRACE(replayed);
    TestAlloc alloc;
    std::vector<Bytes> freed;
    const Bytes ticket = pattern(600, 13);
    Bytes body = {0, 0, 0x0e, 0x10, 1, 2, 3, 4, 1, 9, static_cast<unsigned char>(ticket.size() >> 8),
        static_cast<unsigned char>(ticket.size())};
    body.insert(body.end(), ticket.begin(), ticket.end());
    body.push_back(0);
    body.push_back(0);
    Bytes nst = {GTLS_HS_NEW_SESSION_TICKET, 0, static_cast<unsigned char>(body.size() >> 8),
        static_cast<unsigned char>(body.size())};
    nst.insert(nst.end(), body.begin(), body.end());
    const Bytes marker = middle(ticket);
    {
      World w;
      w.allocator = &alloc.a;
      w.cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      FetchPki k;
      Fetcher f;
      serve(f, k);
      SimOptions o = w.server_options();
      o.chain = {k.leaf, k.inter};
      w.build();
      SimServer server(o);
      ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
      Bytes ch = w.out(GTLS_EPOCH_INITIAL);
      w.drain(GTLS_EPOCH_INITIAL);
      server.accept_hello(ch);
      ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, server.sh_msg), GTLS_OK);
      for (const Bytes * m : {&server.ee_wire, &server.cert_msg, &server.cv_msg, &server.fin_msg}) {
        ASSERT_EQ(w.feed(GTLS_EPOCH_HANDSHAKE, *m), GTLS_OK);
      }
      ASSERT_EQ(Fetcher::wanted(w.conn), 2u);
      alloc.on_free = [&freed](const unsigned char * p, size_t n) { freed.emplace_back(p, p + n); };
      ASSERT_EQ(w.feed(GTLS_EPOCH_APPLICATION, nst, 100), GTLS_OK);
      ASSERT_GT(w.conn->held_msg.cap, 256u) << "the hold grew";
      EXPECT_TRUE(holds(w.conn->held_msg.data, w.conn->held_msg.len, marker)) << "the control: it is held";
      if (replayed) {
        f.fetch(w.conn);
        ASSERT_EQ(gtls_conn_revocation_resume(w.conn, w.now), GTLS_OK) << result_name(gtls_conn_failure(w.conn));
        EXPECT_EQ(w.conn->held_msg.data, nullptr) << "let go once replayed";
        EXPECT_EQ(gtls_conn_session_count(w.conn), 1u);
      }
      gtls_conn_free(w.conn);
      w.conn = nullptr;
      alloc.on_free = nullptr;
    }
    int found = 0;
    for (const Bytes & b : freed) {
      found += holds(b.data(), b.size(), marker) ? 1 : 0;
    }
    EXPECT_EQ(found, 0) << "a held message was in a block when it was freed";
  }
}

/* The answers a fetcher hands in are copied into the connection and judged
 * at the resume: whether the resume judges them or the connection is freed
 * still waiting, no copy reaches a freed block unwiped. The control: the
 * copy is in a live block before the resume. */
TEST(RevSweepWipe, CopiedAnswersAreWiped) {
  for (int resumed = 0; resumed < 2; resumed++) {
    SCOPED_TRACE(resumed);
    TestAlloc alloc;
    std::vector<Bytes> freed;
    Bytes marker;
    {
      Sx t(kCases[0]);
      t.p->allocator = &alloc.a;
      ASSERT_EQ(t.p->build(), GTLS_OK);
      t.run();
      ASSERT_EQ(Fetcher::wanted(t.C()), 2u);
      const Bytes answer = revb::ocsp(t.pki.inter, "inter", 2, t.pki.leaf, GCERT_OCSP_GOOD, kNow - 3600, kNow + kDay);
      marker = Bytes(answer.end() - 16, answer.end());   /* its signature's tail: nothing else holds it */
      EXPECT_FALSE(live_holds(alloc, marker)) << "nothing holds the answer before it is handed in";
      alloc.on_free = [&freed](const unsigned char * p, size_t n) { freed.emplace_back(p, p + n); };
      t.f.fetch(t.C());
      EXPECT_TRUE(live_holds(alloc, marker)) << "the control: the answer was copied in";
      ASSERT_EQ(alloc.expect_zero_holding(marker), 1) << "the copy's own block";
      /* The table of answers, and the report on the peer's path. */
      ASSERT_NE(t.C()->revocation, nullptr);
      const unsigned char * copy = nullptr;
      for (const auto & b : alloc.blocks) {
        const unsigned char * p = static_cast<const unsigned char *>(b.first);
        if (holds(p, b.second, marker)) {
          copy = p;
        }
      }
      ASSERT_NE(copy, nullptr);
      Bytes address(sizeof copy);
      std::memcpy(address.data(), &copy, sizeof copy);
      ASSERT_EQ(alloc.expect_zero_holding(address), 1) << "the table of answers";
      alloc.expect_zero(t.C()->revocation);
      if (resumed) {
        ASSERT_EQ(gtls_conn_revocation_resume(t.C(), t.p->now), GTLS_OK);
        t.run();
        ASSERT_TRUE(t.p->connected());
        EXPECT_EQ(report_of(t.C()).summary, GTLS_REVOCATION_CHECKED);
      }
      gtls_conn_free(t.p->c.conn);
      t.p->c.conn = nullptr;
      gtls_conn_free(t.p->s.conn);
      t.p->s.conn = nullptr;
      alloc.on_free = nullptr;
    }
    int found = 0;
    for (const Bytes & b : freed) {
      found += holds(b.data(), b.size(), marker) ? 1 : 0;
    }
    EXPECT_EQ(found, 0) << "a copied answer was in a block when it was freed";
    EXPECT_EQ(alloc.zero_seen, 3);
    EXPECT_EQ(alloc.zero_dirty, 0) << "part of a copied answer was in its block when it was freed";
  }
}

/* A status store's entry is wiped whenever it is let go: replaced, removed,
 * and when the store itself is freed. The controls: each response is in a
 * live block while it is held. */
TEST(RevSweepWipe, StatusStoreEntriesAreWipedWhenReplacedRemovedAndFreed) {
  FetchPki k;
  const Bytes first = revb::ocsp(k.inter, "inter", 2, k.leaf, GCERT_OCSP_GOOD, kNow - 3600, kNow + kDay);
  const Bytes second = revb::ocsp(k.inter, "inter", 2, k.leaf, GCERT_OCSP_REVOKED, kNow - 1800, kNow + kDay);
  const Bytes third = revb::ocsp(k.inter, "inter", 2, k.client, GCERT_OCSP_GOOD, kNow - 3600, kNow + kDay);
  const Bytes m1 = middle(first), m2 = middle(second), m3 = middle(third);
  ASSERT_NE(m1, m2);
  TestAlloc alloc;
  std::vector<Bytes> freed;
  alloc.on_free = [&freed](const unsigned char * p, size_t n) { freed.emplace_back(p, p + n); };
  GTLS_StatusStore * s = nullptr;
  ASSERT_EQ(gtls_status_store_new(&alloc.a, &s), GTLS_OK);
  auto set = [&s, &k](const Bytes & cert, const Bytes & response) {
    return gtls_status_store_set(s, cert.data(), cert.size(), k.inter.data(), k.inter.size(), response.data(),
        response.size(), nullptr, kNow, nullptr);
  };
  ASSERT_EQ(set(k.leaf, first), GTLS_OK);
  EXPECT_TRUE(live_holds(alloc, m1)) << "the control: the first response is held";
  ASSERT_EQ(alloc.expect_zero_holding(m1), 1) << "its entry's block";
  ASSERT_EQ(set(k.leaf, second), GTLS_OK);   /* replaces the first */
  EXPECT_TRUE(live_holds(alloc, m2)) << "the control: the second response is held";
  ASSERT_EQ(alloc.expect_zero_holding(m2), 1) << "its entry's block";
  ASSERT_EQ(set(k.client, third), GTLS_OK);
  EXPECT_TRUE(live_holds(alloc, m3)) << "the control: the third response is held";
  /* The two responses share bytes, so the second's block may hold this marker
   * too; zero_seen == 3 below still requires three different blocks. */
  ASSERT_GE(alloc.expect_zero_holding(m3), 1) << "its entry's block";
  ASSERT_EQ(gtls_status_store_remove(s, k.leaf.data(), k.leaf.size()), GTLS_OK);   /* drops the second */
  gtls_status_store_free(s);   /* drops the third */
  alloc.on_free = nullptr;
  EXPECT_EQ(alloc.live, 0);
  EXPECT_EQ(alloc.zero_seen, 3);
  EXPECT_EQ(alloc.zero_dirty, 0) << "part of a response was in its block when it was freed";
  for (const Bytes * m : {&m1, &m2, &m3}) {
    int found = 0;
    for (const Bytes & b : freed) {
      found += holds(b.data(), b.size(), *m) ? 1 : 0;
    }
    EXPECT_EQ(found, 0) << "a status store's response was in a block when it was freed";
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
