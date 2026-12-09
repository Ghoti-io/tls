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
 * @file fetcher.h
 *
 * A test fetcher for a handshake suspended for revocation evidence: it does
 * what documentation/design.md asks of an HTTP adapter, with fixtures in
 * place of the network. For each want it takes the URLs in order, skips
 * one not marked fetchable (and an OCSP URL when the want has no request),
 * and for an OCSP URL decides GET or POST by the length of the GET URL
 * (RFC 5019 section 5) and asks the responder registered for the URL; for a
 * CRL URL it serves the CRL registered for it. A URL on the failing list
 * fails as a timeout or an error status would, and a body over the want's
 * bound is given up on as the contract says, before anything is handed in;
 * either way the next URL is tried. A want nothing answers is marked
 * unavailable. What it did is logged, and the time it took is a delay the
 * caller adds to its clock before resuming. It has no HTTP, so status codes
 * and redirects are not shown here.
 */

#ifndef GHOTI_IO_GTLS_TEST_FETCHER_H
#define GHOTI_IO_GTLS_TEST_FETCHER_H

#include "sim.h"

#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/tls/conn.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace gtlstest {

struct Fetcher {
  /** Answers an OCSP request sent to a responder URL; it may read the want (its nonce, say). */
  using Responder = std::function<Bytes(const GTLS_RevocationWant &)>;

  std::map<std::string, Responder> ocsp;   /* by the responder's URL, as the certificate wrote it */
  std::map<std::string, Bytes> crl;        /* by URL */
  std::set<std::string> failing;           /* URLs that fail or time out */
  int64_t delay = 0;                       /* seconds the fetches take */
  std::vector<std::string> log;            /* "GET <url>", "POST <url>", "FAIL <url>", "SKIP <url>", "OVER <url>" */
  std::vector<GTLS_Result> results;        /* what each answer or unavailable call returned, by want */
  size_t answered = 0;
  size_t unavailable = 0;

  /** The GET URL for @p request at @p url (gcert_ocsp_request_url), or empty when it does not fit. */
  static std::string get_url(const GTLS_RevocationUrl & url, const GTLS_RevocationWant & w) {
    std::vector<char> out(4096);
    size_t n = 0;
    if (gcert_ocsp_request_url(url.url, url.len, w.request, w.request_len, out.data(), out.size(),
            &n) != GCERT_OK) {
      return std::string();
    }
    return std::string(out.data(), n);
  }

  /** Fetch for every want of @p conn, in order, and hand in each answer. Returns the want count. */
  size_t fetch(GTLS_Conn * conn) {
    const GTLS_RevocationWant * wants = nullptr;
    size_t count = 0;
    EXPECT_EQ(gtls_conn_revocation_wanted(conn, &wants, &count), GTLS_OK);
    results.assign(count, GTLS_OK);
    for (size_t i = 0; i < count; i++) {
      const GTLS_RevocationWant & w = wants[i];
      bool done = false;
      for (size_t k = 0; k < w.url_count && !done; k++) {
        const GTLS_RevocationUrl & u = w.urls[k];
        const std::string url(u.url, u.len);
        if (!u.fetchable) {
          log.push_back("SKIP " + url);
          continue;
        }
        if (failing.count(url) != 0) {
          log.push_back("FAIL " + url);
          continue;
        }
        if (u.kind == GCERT_URL_OCSP) {
          if (w.request == nullptr) {
            log.push_back("SKIP " + url);
            continue;
          }
          const std::string get = get_url(u, w);
          /* RFC 5019 section 5: GET when the whole URL is 255 octets or fewer. */
          log.push_back(!get.empty() && get.size() <= 255 ? "GET " + get : "POST " + url);
          auto it = ocsp.find(url);
          if (it == ocsp.end()) {
            continue;
          }
          const Bytes body = it->second(w);
          if (body.size() > w.max_ocsp_bytes) {
            log.push_back("OVER " + url);
            continue;
          }
          results[i] = gtls_conn_revocation_answer(conn, i, GCERT_EVIDENCE_OCSP, body.data(),
              body.size());
          done = true;
        } else {
          log.push_back("GET " + url);
          auto it = crl.find(url);
          if (it == crl.end()) {
            continue;
          }
          if (it->second.size() > w.max_crl_bytes) {
            log.push_back("OVER " + url);
            continue;
          }
          results[i] = gtls_conn_revocation_answer(conn, i, GCERT_EVIDENCE_CRL, it->second.data(),
              it->second.size());
          done = true;
        }
      }
      if (done) {
        answered++;
      } else {
        results[i] = gtls_conn_revocation_unavailable(conn, i);
        unavailable++;
      }
    }
    return count;
  }

  /** How many wants @p conn has: nonzero exactly while it is suspended. */
  static size_t wanted(const GTLS_Conn * conn) {
    const GTLS_RevocationWant * wants = nullptr;
    size_t count = 0;
    EXPECT_EQ(gtls_conn_revocation_wanted(conn, &wants, &count), GTLS_OK);
    return count;
  }

  /** The wants of @p conn, copied out of the connection. */
  static std::vector<GTLS_RevocationWant> wants_of(const GTLS_Conn * conn) {
    const GTLS_RevocationWant * wants = nullptr;
    size_t count = 0;
    EXPECT_EQ(gtls_conn_revocation_wanted(conn, &wants, &count), GTLS_OK);
    return std::vector<GTLS_RevocationWant>(wants, wants + count);
  }
};

}  // namespace gtlstest

#endif /* GHOTI_IO_GTLS_TEST_FETCHER_H */
