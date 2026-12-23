/**
 * @file
 *
 * The thread contract (documentation/design.md, "Threads"): a context is
 * read-only once it is made, so connections from one context may run on as
 * many threads as the caller likes, each connection on one thread at a time;
 * a session is read-only once made, so one session may be offered by
 * connections on several threads at once; and a callback is called on the
 * thread of the connection it is about, so callbacks of different
 * connections run at once.
 *
 * Here several threads each run handshakes, full and resumed, between
 * connections made from one client context and one server context, in both
 * versions, with the server requiring a client certificate, tickets from one
 * keyring, and a peer policy and identity selection the threads share. Run
 * plain, it shows the outcome of each handshake is what one thread alone
 * would see. Run under ThreadSanitizer (make test-tsan), it is the test that
 * finds a write to shared state; tools/tsan/check-tsan-plants.sh plants such
 * a write and shows the gate reports it.
 *
 * The server staples from a status store that another thread replaces and
 * removes the leaf's response in while the handshakes run, and a third
 * reads it the way a handshake does; a reader must only ever see a whole
 * response, one of the two it was given.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"
#include "revocation_build.h"

extern "C" {
#include "../src/status/status_internal.h"
}

#include <atomic>
#include <memory>
#include <sstream>
#include <thread>

using namespace gtlstest;

namespace {

const unsigned kThreads = 4;
const unsigned kRounds = 6;   /* per thread: full handshakes and resumptions in turn */

/** A peer policy and an identity selection that count their calls, safe to call from any thread. */
std::atomic<unsigned> policy_calls{0};
std::atomic<unsigned> select_calls{0};
/** Handshakes whose client found the server's leaf stapled: the store was read across the threads. */
std::atomic<unsigned> stapled_handshakes{0};
/** Full handshakes whose client decided the intermediate from the evidence store: the store was read. */
std::atomic<unsigned> store_checked_handshakes{0};

int count_policy(void * user, const GTLS_Conn * conn, const GTLS_PeerChain * peer) {
  (void)user;
  (void)conn;
  policy_calls.fetch_add(1, std::memory_order_relaxed);
  return peer->count != 0 ? 1 : 0;
}

int count_select(void * user, const GTLS_Conn * conn, const GTLS_CertRequestInfo * info, size_t * choice) {
  (void)user;
  (void)conn;
  (void)info;
  select_calls.fetch_add(1, std::memory_order_relaxed);
  *choice = 0;
  return 1;
}

/** Carry what @p from has to send into @p to; the bytes carried, or SIZE_MAX on an error. */
size_t carry(GTLS_Conn * from, GTLS_Conn * to, int64_t now) {
  const unsigned char * p = nullptr;
  size_t n = 0;
  if (gtls_conn_stream_output(from, &p, &n) != GTLS_OK) {
    return SIZE_MAX;
  }
  size_t at = 0;
  while (at < n) {
    size_t used = 0;
    if (gtls_conn_stream_feed(to, p + at, n - at, now, &used) != GTLS_OK || used == 0) {
      break;
    }
    at += used;
  }
  if (gtls_conn_stream_consume(from, n) != GTLS_OK) {
    return SIZE_MAX;
  }
  return n;
}

/** Read what @p c has for the application into @p got. */
void drain(GTLS_Conn * c, Bytes & got) {
  unsigned char buf[1024];
  for (;;) {
    size_t n = 0;
    if (gtls_conn_read(c, buf, sizeof buf, &n) != GTLS_OK || n == 0) {
      return;
    }
    got.insert(got.end(), buf, buf + n);
  }
}

/**
 * One handshake between new connections from the shared contexts, the
 * client offering @p offer (or nothing), then a message each way. Returns
 * what went wrong, or an empty string.
 */
std::string one(const GTLS_Context * cctx, const GTLS_Context * sctx, const std::string & host,
    const GTLS_Session * offer, int64_t now, unsigned tag) {
  GTLS_Conn * c = nullptr;
  GTLS_Conn * s = nullptr;
  std::ostringstream why;
  if (gtls_conn_new(cctx, host.data(), host.size(), &c) != GTLS_OK ||
      gtls_conn_new_server(sctx, &s) != GTLS_OK) {
    why << "new connections";
  } else if (offer != nullptr && gtls_conn_set_session(c, offer, now) != GTLS_OK) {
    why << "offering the session";
  } else if (gtls_conn_start(c) != GTLS_OK || gtls_conn_start(s) != GTLS_OK) {
    why << "starting";
  } else {
    Bytes cgot, sgot;
    for (int i = 0; i < 64; i++) {
      size_t a = carry(c, s, now);
      size_t b = carry(s, c, now);
      if (a == SIZE_MAX || b == SIZE_MAX) {
        why << "carrying";
        break;
      }
      drain(s, sgot);
      drain(c, cgot);
      if (a == 0 && b == 0) {
        break;
      }
    }
    GTLS_ClientAuthStatus st = GTLS_CLIENT_AUTH_NOT_REQUESTED;
    const Bytes ping = pattern(300, tag);
    const Bytes pong = pattern(200, tag + 1000u);
    size_t w = 0;
    if (!why.str().empty()) {
    } else if (!gtls_conn_is_connected(c) || !gtls_conn_is_connected(s)) {
      why << "not connected: client " << result_name(gtls_conn_failure(c)) << ", server "
          << result_name(gtls_conn_failure(s));
    } else if (gtls_conn_client_auth(s, &st, nullptr) != GTLS_OK || st != GTLS_CLIENT_AUTH_AUTHENTICATED) {
      why << "the server's client-auth status is " << static_cast<int>(st);
    } else if ((gtls_conn_resumed(c) != 0) != (offer != nullptr) || (gtls_conn_resumed(s) != 0) != (offer != nullptr)) {
      why << "resumed " << gtls_conn_resumed(c) << "/" << gtls_conn_resumed(s) << " with "
          << (offer != nullptr ? "an offer" : "no offer");
    } else if (gtls_conn_write(c, ping.data(), ping.size(), &w) != GTLS_OK || w != ping.size() ||
        gtls_conn_write(s, pong.data(), pong.size(), &w) != GTLS_OK || w != pong.size()) {
      why << "writing";
    } else {
      carry(c, s, now);
      carry(s, c, now);
      drain(s, sgot);
      drain(c, cgot);
      if (sgot != ping || cgot != pong) {
        why << "the messages arrived as " << sgot.size() << " and " << cgot.size() << " bytes";
      }
      GTLS_RevocationReport rev;
      if (gtls_conn_revocation(c, &rev) == GTLS_OK && rev.count != 0 && rev.outcome[0].stapled) {
        stapled_handshakes.fetch_add(1, std::memory_order_relaxed);
      }
      if (offer == nullptr && gtls_conn_revocation(c, &rev) == GTLS_OK && rev.count >= 2u &&
          rev.outcome[0].status == GCERT_OUTCOME_GOOD && rev.outcome[1].status == GCERT_OUTCOME_GOOD &&
          rev.outcome[1].source == GCERT_SOURCE_STORE) {
        store_checked_handshakes.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }
  gtls_conn_free(c);
  gtls_conn_free(s);
  return why.str();
}

struct Shared {
  ClientCa ca{"client", 11};
  std::unique_ptr<Cred> leaf = ca.leaf();
  Mtls<Pair> m{GTLS_CLIENT_AUTH_REQUIRE, {ca.root}};
  GTLS_Session * session = nullptr;   /* from the first handshake: offered by every thread */
  GTLS_StatusStore * store = nullptr;
  Bytes good, other;                  /* two good responses about the server's leaf, a client reads either */
  /* One evidence store both contexts check against: the intermediate's list
   * of the server's leaf and the root's of the intermediate, loaded, and
   * room for four entries, so the fetched responses a thread adds while the
   * handshakes run are evicted. Nothing staples the intermediate, so its
   * outcome comes from the store. */
  GCERT_RevocationStore * evidence = nullptr;
  const void * crl_issuer = nullptr;
  size_t crl_issuer_len = 0;

  explicit Shared(bool v12) {
    EXPECT_EQ(gtls_status_store_new(nullptr, &store), GTLS_OK);
    good = revb::ocsp(m.server_cred->chain[1], "inter", 2, m.server_cred->chain[0]);
    other = revb::ocsp(m.server_cred->chain[1], "inter", 2, m.server_cred->chain[0], GCERT_OCSP_GOOD,
        kNow - 7200);
    EXPECT_EQ(set(good), GTLS_OK);
    m.p.scfg.status_store = store;
    GCERT_Limits lim;
    gcert_limits_default(&lim);
    lim.max_store_entries = 4;
    EXPECT_EQ(gcert_revstore_new(&lim, nullptr, &evidence), GCERT_OK);
    const Bytes list = revb::crl("inter", 2, {});
    EXPECT_EQ(gcert_revstore_add_crl(evidence, list.data(), list.size(), GCERT_STORE_LOADED, kNow, nullptr),
        GCERT_OK);
    const Bytes roots = revb::crl("root", 1, {});
    EXPECT_EQ(gcert_revstore_add_crl(evidence, roots.data(), roots.size(), GCERT_STORE_LOADED, kNow, nullptr),
        GCERT_OK);
    m.p.ccfg.revocation_store = evidence;
    m.p.scfg.revocation_store = evidence;
    /* Every check reads the context's copy of these. */
    crl_issuer = m.server_cred->chain[1].data();
    crl_issuer_len = m.server_cred->chain[1].size();
    for (GTLS_ContextConfig * cfg : {&m.p.ccfg, &m.p.scfg}) {
      cfg->revocation_crl_issuers = &crl_issuer;
      cfg->revocation_crl_issuer_lens = &crl_issuer_len;
      cfg->revocation_crl_issuer_count = 1;
    }
    if (v12) {
      m.p.ccfg.versions = GTLS_VERSION_TLS12;
      m.p.scfg.versions = GTLS_VERSION_TLS12;
    }
    m.identities({leaf.get()});
    m.p.keys = {tkey(1)};
    m.p.scfg.peer_policy = &count_policy;
    m.p.ccfg.select_identity = &count_select;
  }
  ~Shared() {
    gtls_session_free(session);
    gtls_status_store_free(store);
    gcert_revstore_free(evidence);
  }
  GTLS_Result set(const Bytes & response, GTLS_StatusSetReport * out = nullptr) {
    const Bytes & leaf = m.server_cred->chain[0];
    const Bytes & inter = m.server_cred->chain[1];
    return gtls_status_store_set(store, leaf.data(), leaf.size(), inter.data(), inter.size(),
        response.data(), response.size(), nullptr, kNow, out);
  }
  Shared(const Shared &) = delete;
  Shared & operator=(const Shared &) = delete;
};

class Threads : public ::testing::TestWithParam<bool> {};

TEST_P(Threads, ConnectionsFromSharedContextsHandshakeAndResumeOnSeveralThreadsAtOnce) {
  Shared sh(GetParam());
  ASSERT_EQ(sh.m.go(), GTLS_OK);
  ASSERT_TRUE(sh.m.p.connected()) << sh.m.why();
  ASSERT_GT(gtls_conn_session_count(sh.m.p.c.conn), 0u);
  ASSERT_EQ(gtls_conn_session(sh.m.p.c.conn, 0, &sh.session), GTLS_OK);
  const unsigned policy_before = policy_calls.load();
  const unsigned select_before = select_calls.load();
  const unsigned stapled_before = stapled_handshakes.load();
  const unsigned checked_before = store_checked_handshakes.load();

  std::vector<std::string> errors(kThreads);
  std::vector<std::thread> threads;
  const GTLS_Context * cctx = sh.m.p.c.ctx;
  const GTLS_Context * sctx = sh.m.p.s.ctx;
  const std::string host = sh.m.p.host;
  const int64_t now = sh.m.p.now;
  const GTLS_Session * offer = sh.session;
  for (unsigned t = 0; t < kThreads; t++) {
    threads.emplace_back([&, t] {
      for (unsigned r = 0; r < kRounds && errors[t].empty(); r++) {
        std::string e = one(cctx, sctx, host, (r & 1u) != 0 ? offer : nullptr, now, t * 100u + r);
        if (!e.empty()) {
          errors[t] = "round " + std::to_string(r) + ": " + e;
        }
      }
    });
  }
  /* While they run, one thread replaces and removes the leaf's response and
   * another reads it as a handshake does, under a reference. */
  std::atomic<bool> done{false};
  std::string store_error;
  std::thread writer([&] {
    for (unsigned r = 0; !done.load() && store_error.empty(); r++) {
      /* The other response is the older: it is taken only when nothing is
       * held (after a removal), and refused as older over the good one. */
      GTLS_StatusSetReport rep;
      const GTLS_Result res = sh.set((r & 1u) != 0 ? sh.other : sh.good, &rep);
      if (res != GTLS_OK && !(res == GTLS_ERR_MISMATCH && rep.older == 1 && (r & 1u) != 0)) {
        store_error = "set";
      }
      if (r % 3u == 2u) {
        const Bytes & leaf = sh.m.server_cred->chain[0];
        gtls_status_store_remove(sh.store, leaf.data(), leaf.size());
      }
    }
  });
  /* And one adds fetched responses about the server's leaf to the evidence
   * store the handshakes read, which evicts the ones before them, and drops
   * what has expired; at least kMinAdds of them, whenever the handshakes
   * end, so that it has evicted whatever the scheduling. */
  std::string evidence_error;
  std::thread fetcher([&] {
    const Bytes & leaf = sh.m.server_cred->chain[0];
    const Bytes & inter = sh.m.server_cred->chain[1];
    GCERT_X509 path[2];
    if (gcert_x509_parse(leaf.data(), leaf.size(), &path[0]) != GCERT_OK ||
        gcert_x509_parse(inter.data(), inter.size(), &path[1]) != GCERT_OK) {
      evidence_error = "parse";
      return;
    }
    const unsigned kMinAdds = 16;   /* each distinct, two loaded entries in four: evictions */
    for (unsigned r = 0; (!done.load() || r < kMinAdds) && evidence_error.empty(); r++) {
      const Bytes answer = revb::ocsp(inter, "inter", 2, leaf, GCERT_OCSP_GOOD, kNow - 3600 - (int64_t)(r % 64u));
      GCERT_RevocationAnswer fetched;
      std::memset(&fetched, 0, sizeof fetched);
      fetched.kind = GCERT_EVIDENCE_OCSP;
      fetched.der = answer.data();
      fetched.len = answer.size();
      GCERT_RevocationCheck in;
      std::memset(&in, 0, sizeof in);
      in.path = path;
      in.path_len = 2;
      in.store = sh.evidence;
      in.fetched = &fetched;
      in.fetched_count = 1;
      size_t held = 0;
      if (gcert_revstore_add_fetched(&in, now, &held) != GCERT_OK || held != 1) {
        evidence_error = "add";
      }
      if (r % 8u == 7u) {
        (void)gcert_revstore_expire(sh.evidence, now);
      }
    }
  });
  std::string reader_error;
  std::thread reader([&] {
    const Bytes & leaf = sh.m.server_cred->chain[0];
    while (!done.load() && reader_error.empty()) {
      GTLS_StatusEntry * e = gtls_status_acquire(sh.store, leaf.data(), leaf.size());
      if (e == nullptr) {
        continue;
      }
      const Bytes seen(e->der, e->der + e->len);
      const int64_t tu = seen == sh.good ? kNow - 3600 : kNow - 7200;
      if (seen != sh.good && seen != sh.other) {
        reader_error = "a response that is neither of the two";
      } else if (e->this_update != tu || e->status != GCERT_REVOCATION_GOOD) {
        reader_error = "times or a status that are not its response's";
      }
      gtls_status_release(sh.store, e);
      GTLS_StatusSetReport rep;
      gtls_status_store_get_report(sh.store, leaf.data(), leaf.size(), now, &rep);
    }
  });
  for (std::thread & th : threads) {
    th.join();
  }
  done.store(true);
  writer.join();
  reader.join();
  fetcher.join();
  EXPECT_EQ(evidence_error, "");
  GCERT_RevocationStoreStats stats;
  ASSERT_EQ(gcert_revstore_stats(sh.evidence, &stats), GCERT_OK);
  EXPECT_GT(stats.evicted, 0u) << "the fetched responses were never evicted";
  EXPECT_EQ(stats.loaded, 2u) << "a loaded list was evicted";
  EXPECT_EQ(store_error, "");
  EXPECT_EQ(reader_error, "");
  for (unsigned t = 0; t < kThreads; t++) {
    EXPECT_EQ(errors[t], "") << "thread " << t;
  }
  /* Every handshake, full or resumed, ran the server's policy once; every
   * full one asked the client which identity to send. */
  EXPECT_EQ(policy_calls.load() - policy_before, kThreads * kRounds);
  EXPECT_EQ(select_calls.load() - select_before, kThreads * ((kRounds + 1u) / 2u));
  /* Some full handshake was stapled: the store was read, not only written. */
  EXPECT_GT(stapled_handshakes.load() - stapled_before, 0u);
  /* Every full handshake's client decided the server's leaf (from the staple
   * or the store) and the intermediate from the evidence store. */
  EXPECT_EQ(store_checked_handshakes.load() - checked_before, kThreads * ((kRounds + 1u) / 2u));
}

INSTANTIATE_TEST_SUITE_P(BothVersions, Threads, ::testing::Values(false, true),
    [](const ::testing::TestParamInfo<bool> & i) { return std::string(i.param ? "Tls12" : "Tls13"); });

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
